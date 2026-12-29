//! The tree: listings, and creating, removing and renaming entries.

use std::{collections::HashMap, ffi::OsStr, os::unix::ffi::OsStrExt, path::Path, sync::Arc, time::Duration};

use fuser::{FileAttr, FileType};
use rosefs_proto::{Attr, ErrorKind, FileKind, path::{escape, is_within, join, rebase}};

use crate::{remote::{RResult, RemoteError}, cache::{Cache, Entry, JournalOp, NodeKind, synthetic_attr}};
use super::{
    Inner, Res, handles::LastState, inodes::ROOT_INO, io_errno, online, parent_path,
    attributes::{MAX_STALE_ANSWERS, file_type},
};

/// How long a new hard link waits for the upload of the file.
const LINK_PATIENCE: Duration = Duration::from_secs(20);

pub(super) type DirList = Arc<Vec<(u64, FileType, String)>>;

impl Inner {
    pub(super) fn do_mkdir(&self, parent: u64, name: &OsStr, mode: u32, umask: u32) -> Res<FileAttr> {
        let path = self.child_path(parent, name)?;
        let perm = (mode & !umask & 0o7777) as u16;
        self.writable()?;
        let shared = &self.shared;
        let _range = shared.ranges.lock(&[&path]);
        let mut done = false;
        let ask_server = !self.local_only(&[&path]);
        if ask_server {
            if let Some(attr) = online(shared.remote.mkdir(&path, perm))? {
                let mut cache = shared.cache();
                cache.note_change(&path);
                cache.update_attr(&path, attr);
                cache.set_empty_dir(&path);
                done = true;
            }
        }
        let mut cache = shared.cache();
        if !done {
            if cache.get(&path).is_some() {
                return Err(libc::EEXIST);
            }
            if cache.get(parent_path(&path)).is_none() {
                return Err(libc::ENOENT);
            }
            cache.create_data_dir(&path).map_err(io_errno)?;
            let mut e = Entry::empty_dir(synthetic_attr(FileKind::Dir, perm, 0));
            e.local_only = true;
            e.xattrs = Some(Box::default());
            cache.insert(&path, e);
            shared.enqueue(&mut cache, JournalOp::Mkdir { path: path.clone(), perm });
            if ask_server {
                cache.note_unconfirmed(&path);
            }
            let _ = cache.save();
        }
        let attr = cache.effective_attr(&path).ok_or(libc::EIO)?;
        drop(cache);
        let ino = self.inodes.lock().unwrap().lookup(&path);
        Ok(self.fuse_attr(ino, &attr))
    }

    pub(super) fn do_remove(&self, pid: u32, parent: u64, name: &OsStr, dir: bool) -> Res<()> {
        let path = self.child_path(parent, name)?;
        self.check_sharing(&path, pid)?;
        self.writable()?;
        let shared = &self.shared;
        if dir && self.local_only(&[&path]) {
            // If it stays unknown whether it is empty, that is noticed below.
            let _ = self.refresh_listing(&path);
        }
        let _range = shared.ranges.lock(&[&path]);
        let _moving = self.moving.lock(&[&path]);
        let mut done = false;
        if !self.local_only(&[&path]) && !self.unknown_to_server(&path) {
            if dir && shared.cache().has_local_changes(&path) {
                // Files being written that the server does not have any more.
                return Err(libc::ENOTEMPTY);
            }
            let r = if dir { shared.remote.rmdir(&path) } else { shared.remote.unlink(&path, None) };
            done = online(r)?.is_some();
        }
        let naming = self.naming.lock().unwrap();
        let mut cache = shared.cache();
        if !done {
            self.queue_removal(&mut cache, &path, dir)?;
        }
        let last = LastState::of(&cache, &path);
        cache.remove_and_save(&path);
        drop(cache);
        let leases = self.detach_handles(&path, last);
        self.inodes.lock().unwrap().unlink(&path, dir);
        drop(naming);
        self.release_leases(leases);
        Ok(())
    }

    /// Queue the removal of `path`, whose entry the caller removes then.
    fn queue_removal(&self, cache: &mut Cache, path: &str, dir: bool) -> Res<()> {
        let shared = &self.shared;
        let entry = cache.get(path).cloned().ok_or(libc::ENOENT)?;
        match (dir, entry.is_dir()) {
            (true, false) => return Err(libc::ENOTDIR),
            (false, true) => return Err(libc::EISDIR),
            _ => {}
        }
        if dir {
            require_empty(cache, path)?;
        }
        if entry.local_only {
            cache.drop_ops_within(path);
            shared.enqueue_own_removal(cache, path);
        } else if dir {
            shared.enqueue(cache, JournalOp::Rmdir { path: path.to_string() });
        } else {
            cache.drop_data_ops_within(path);
            shared.enqueue_own_removal(cache, path);
            shared.enqueue(cache, JournalOp::Unlink { path: path.to_string(), base: entry.removal_base() });
        }
        Ok(())
    }

    pub(super) fn do_rename(&self, pid: u32, parent: u64, name: &OsStr, newparent: u64, newname: &OsStr, flags: u32) -> Res<()> {
        let from = self.child_path(parent, name)?;
        let to = self.child_path(newparent, newname)?;
        if flags & libc::RENAME_EXCHANGE != 0 {
            return Err(libc::EINVAL);
        }
        if is_within(&to, &from) && to != from {
            return Err(libc::EINVAL);
        }
        let noreplace = flags & libc::RENAME_NOREPLACE != 0;
        if from == to {
            return if noreplace { Err(libc::EEXIST) } else { Ok(()) };
        }
        self.check_sharing(&from, pid)?;
        self.check_sharing(&to, pid)?;
        self.writable()?;
        let shared = &self.shared;
        if self.local_only(&[&from, &to]) && shared.cache().get(&to).is_some_and(Entry::is_dir) {
            let _ = self.refresh_listing(&to);
        }
        let _range = shared.ranges.lock(&[&from, &to]);
        let _moving = self.moving.lock(&[&from, &to]);
        // The server has not got the new content of `from` yet (it may even
        // still be open): renaming there would replace `to` by old data.
        let unsent = {
            let cache = shared.cache();
            cache.get(&from).is_some_and(|e| e.dirty && e.has_local_copy()) && cache.get(&to).is_some()
        };
        let mut renamed = None;
        if !unsent && !self.local_only(&[&from, &to]) && !self.unknown_to_server(&from) {
            renamed = online(shared.remote.rename(&from, &to, noreplace))?;
        }
        let naming = self.naming.lock().unwrap();
        let mut cache = shared.cache();
        let last = LastState::of(&cache, &to);
        // Unknown counts as a directory: something may be below it.
        let dir = cache.get(&from).is_none_or(Entry::is_dir) || cache.get(&to).is_some_and(Entry::is_dir);
        let queued = renamed.is_none();
        if let Some(attr) = renamed {
            cache.rename_tree(&from, &to).map_err(io_errno)?;
            cache.follow_rename(&from, &to);
            cache.update_attr(&to, attr);
        } else {
            self.queue_rename(&mut cache, &from, &to, noreplace)?;
        }
        match cache.save() {
            Ok(()) => cache.discard_replaced(),
            Err(e) => tracing::error!("saving cache state: {e}"),
        }
        drop(cache);
        if queued {
            shared.kick();
        }
        let leases = self.detach_handles(&to, last);
        self.inodes.lock().unwrap().rename(&from, &to, dir);
        self.rename_open_files(&from, &to);
        drop(naming);
        self.release_leases(leases);
        Ok(())
    }

    /// Rename `from` in the cache and queue what has to be done on the server.
    fn queue_rename(&self, cache: &mut Cache, from: &str, to: &str, noreplace: bool) -> Res<()> {
        let shared = &self.shared;
        let src = cache.get(from).cloned().ok_or(libc::ENOENT)?;
        let dst = cache.get(to).cloned();
        if let Some(dst) = &dst {
            if noreplace {
                return Err(libc::EEXIST);
            }
            if dst.is_dir() != src.is_dir() {
                return Err(if dst.is_dir() { libc::EISDIR } else { libc::ENOTDIR });
            }
            if dst.is_dir() {
                require_empty(cache, to)?;
            }
        }
        // First, while nothing else has changed: see there.
        cache.move_data(from, to).map_err(io_errno)?;
        let replaced = match dst {
            Some(dst) => self.queue_replacement(cache, from, to, &src, &dst)?,
            None => false,
        };
        let mut on_server = false;
        if !replaced {
            on_server = cache.journal_rename(from, to, src.local_only);
            cache.rename_tree(from, to).map_err(io_errno)?;
        }
        if on_server {
            cache.move_sent(from, to);
        } else {
            // Uploaded to `to` instead of renamed on the server.
            shared.enqueue_own_removal(cache, from);
        }
        Ok(())
    }

    /// Make room for `from` (`src`) at the name `to`, which `dst` has now.
    /// Returns whether that was the whole rename: the content is uploaded to `to`.
    fn queue_replacement(&self, cache: &mut Cache, from: &str, to: &str, src: &Entry, dst: &Entry) -> Res<bool> {
        let shared = &self.shared;
        let changed = src.dirty || dst.dirty || cache.has_pending_put(to);
        if dst.local_only {
            cache.drop_ops_within(to);
            if !src.local_only {
                shared.enqueue_own_removal(cache, to);
            }
        } else if src.attr.kind == FileKind::File && src.has_data && changed {
            cache.replace_file(from, to).map_err(io_errno)?;
            return Ok(true);
        } else {
            cache.drop_data_ops_within(to);
            shared.enqueue_own_removal(cache, to);
            let path = to.to_string();
            let op = if dst.is_dir() {
                JournalOp::Rmdir { path }
            } else {
                JournalOp::Unlink { path, base: dst.removal_base() }
            };
            shared.enqueue(cache, op);
        }
        Ok(false)
    }

    /// Everything known about open files goes by their names. `naming` is held.
    fn rename_open_files(&self, from: &str, to: &str) {
        for h in self.handles.lock().unwrap().values() {
            let mut p = h.path.lock().unwrap();
            if is_within(&p, from) {
                *p = rebase(&p, from, to);
            }
        }
        rekey(&mut self.shared.writers.lock().unwrap(), from, to);
        rekey(&mut self.shared.held_leases.lock().unwrap(), from, to);
        rekey(&mut self.shared.open_files.lock().unwrap(), from, to);
    }

    /// Make sure that all children of directory `path` are known, and ask the
    /// server again when that is outdated. While queued changes involve the
    /// directory the server is only asked if it was never listed. Fails with
    /// `EIO` if the children are not known: an incomplete listing must not pass
    /// for a complete one. The caller holds no `RangeLocks`.
    fn refresh_listing(&self, path: &str) -> Res<()> {
        let shared = &self.shared;
        let ttl = shared.effective_ttl();
        for attempt in 0..=MAX_STALE_ANSWERS {
            let mut _range = None;
            if attempt == MAX_STALE_ANSWERS {
                if shared.cache().knows_children(path) {
                    break;
                }
                // Changes here all the time: keep them out.
                _range = Some(shared.ranges.lock(&[path]));
            }
            if !shared.remote.is_online() {
                break;
            }
            let (asked, queued, server_path, children) = {
                let cache = shared.cache();
                let queued = cache.journal_touches(path);
                if cache.listing_fresh(path, ttl) || queued && cache.knows_children(path) {
                    break;
                }
                let Some(server_path) = cache.server_path(path) else { break };
                let children = cache.queued_children(&server_path);
                (cache.moment(), queued, server_path, children)
            };
            match shared.remote.read_dir(&server_path) {
                Ok(entries) => {
                    if shared.cache().get(path).is_none() {
                        self.stat_path(path, true)?;
                    }
                    let mut cache = shared.cache();
                    if cache.changed_since(asked, path, true) {
                        continue;
                    }
                    cache.merge_listing(path, entries, &children);
                    cache.check_answer(asked, path, true);
                }
                Err(RemoteError::Offline) => {}
                // Perhaps a queued rename was applied just now.
                Err(RemoteError::Server(ErrorKind::NotFound, _)) if queued => continue,
                // What was changed here is still there.
                Err(RemoteError::Server(ErrorKind::NotFound, _)) if shared.cache().has_local_changes(path) => {}
                Err(e) => return Err(e.errno()),
            }
            break;
        }
        let cache = shared.cache();
        match cache.get(path) {
            None => Err(libc::ENOENT),
            Some(e) if !e.is_dir() => Err(libc::ENOTDIR),
            Some(_) if !cache.knows_children(path) => {
                tracing::warn!(path, "directory is not available offline (never listed)");
                Err(libc::EIO)
            }
            Some(_) => Ok(()),
        }
    }

    /// `stat_path` for a name that need not be known yet.
    pub(super) fn lookup_path(&self, path: &str) -> Res<Attr> {
        let result = self.stat_path(path, false);
        if result != Err(libc::ENOENT) || !self.shared.remote.is_online() {
            return result;
        }
        let parent = parent_path(path);
        let unlisted = {
            let cache = self.shared.cache();
            cache.journal_touches(path) && cache.get(parent).is_some_and(Entry::is_dir) && !cache.knows_children(parent)
        };
        if unlisted && self.refresh_listing(parent).is_ok() {
            // Below a directory with a queued rename the server was not asked.
            return self.shared.cache().effective_attr(path).ok_or(libc::ENOENT);
        }
        result
    }

    pub(super) fn list_dir(&self, ino: u64) -> Res<DirList> {
        let path = self.path_of(ino)?;
        let shared = &self.shared;
        self.refresh_listing(&path)?;
        let children: Vec<(String, FileKind, Option<u64>)> = {
            let cache = shared.cache();
            match cache.get(&path) {
                Some(e) if !e.is_dir() => return Err(libc::ENOTDIR),
                None => return Err(libc::ENOENT),
                _ => {}
            }
            cache.children(&path).into_iter().map(|(n, e)| (n, e.attr.kind, e.shared_inode())).collect()
        };
        let mut inodes = self.inodes.lock().unwrap();
        let parent_ino = if path.is_empty() { ROOT_INO } else { inodes.listed(parent_path(&path)) };
        let mut out = Vec::with_capacity(children.len() + 2);
        out.push((ino, FileType::Directory, ".".to_string()));
        out.push((parent_ino, FileType::Directory, "..".to_string()));
        for (name, kind, shared) in children {
            let ino = shared.unwrap_or_else(|| inodes.listed(&join(&path, &name)));
            out.push((ino, file_type(kind), name));
        }
        Ok(Arc::new(out))
    }

    pub(super) fn readlink(&self, ino: u64) -> Res<String> {
        let path = self.path_of(ino)?;
        if let Some(link) = self.shared.cache().get(&path).and_then(|e| e.link.clone()) {
            return Ok(link);
        }
        let link = self.ask_by_server_name(&path, |name| self.shared.remote.read_link(name)).map_err(|e| e.errno())?;
        if let Some(e) = self.shared.cache().get_mut(&path) {
            e.link = Some(link.clone());
        }
        Ok(link)
    }

    pub(super) fn symlink(&self, parent: u64, link_name: &OsStr, target: &Path) -> Res<FileAttr> {
        let path = self.child_path(parent, link_name)?;
        let target = escape(target.as_os_str().as_bytes()).into_owned();
        let op = JournalOp::Symlink { path: path.clone(), target: target.clone() };
        let mut entry = Entry::local_only(synthetic_attr(FileKind::Symlink, 0o777, target.len() as u64));
        entry.link = Some(target.clone());
        self.create_object(&path, op, entry, || self.shared.remote.symlink(&path, &target))
    }

    /// Create a FIFO, a socket or, if a program does that without opening it, a file.
    pub(super) fn make_node(&self, pid: u32, parent: u64, name: &OsStr, mode: u32, umask: u32) -> Res<FileAttr> {
        let kind = match mode & libc::S_IFMT {
            libc::S_IFIFO => NodeKind::Fifo,
            libc::S_IFSOCK => NodeKind::Socket,
            0 | libc::S_IFREG => {
                let (attr, fh) = self.do_create(pid, parent, name, mode, umask, libc::O_RDONLY | libc::O_EXCL)?;
                self.release(fh);
                return Ok(attr);
            }
            // The server does not make devices for its clients.
            _ => return Err(libc::EPERM),
        };
        let path = self.child_path(parent, name)?;
        let perm = (mode & !umask & 0o7777) as u16;
        let op = JournalOp::MakeNode { path: path.clone(), kind, perm };
        let entry = Entry::local_only(synthetic_attr(kind.into(), perm, 0));
        self.create_object(&path, op, entry, || self.shared.remote.make_node(&path, kind.into(), perm))
    }

    /// Create something without content: with `on_server`, or if that is not
    /// possible now, here as `entry` and later with `op`.
    fn create_object(&self, path: &str, op: JournalOp, entry: Entry, on_server: impl FnOnce() -> RResult<Attr>) -> Res<FileAttr> {
        self.writable()?;
        let shared = &self.shared;
        let _range = shared.ranges.lock(&[path]);
        let mut created = None;
        let ask_server = !self.local_only(&[path]);
        if ask_server {
            created = online(on_server())?;
        }
        let mut cache = shared.cache();
        if let Some(attr) = created {
            cache.note_change(path);
            cache.update_attr(path, attr);
            if let Some(e) = cache.get_mut(path).filter(|e| e.attr.kind == entry.attr.kind) {
                e.link = entry.link;
            }
        } else {
            if cache.get(path).is_some() {
                return Err(libc::EEXIST);
            }
            if cache.get(parent_path(path)).is_none() {
                return Err(libc::ENOENT);
            }
            cache.insert(path, entry);
            shared.enqueue(&mut cache, op);
            if ask_server {
                cache.note_unconfirmed(path);
            }
            let _ = cache.save();
        }
        let attr = cache.effective_attr(path).ok_or(libc::EIO)?;
        drop(cache);
        let ino = self.inodes.lock().unwrap().lookup(path);
        Ok(self.fuse_attr(ino, &attr))
    }

    /// Give the file `ino` another name. Only on the server, with everything
    /// that was written: a copy that is made a link later could be one of
    /// another version by then. Programs that prefer links do without them if
    /// that is `EPERM`, as on file systems that have none.
    pub(super) fn link(&self, ino: u64, newparent: u64, newname: &OsStr) -> Res<FileAttr> {
        let from = self.path_of(ino)?;
        let to = self.child_path(newparent, newname)?;
        self.writable()?;
        let shared = &self.shared;
        // Just written, as a rule.
        shared.wait_uploaded(&from, LINK_PATIENCE);
        let _range = shared.ranges.lock(&[&from, &to]);
        if shared.cache().get(&from).is_some_and(|e| e.dirty && !e.local_only) && shared.remote.is_online() {
            // Being written: the server only has the old content.
            return Err(libc::EBUSY);
        }
        if self.local_only(&[&from, &to]) || self.unknown_to_server(&from) {
            tracing::info!(from, to, "hard links can only be created on the server, and not while changes are queued");
            return Err(libc::EPERM);
        }
        let attr = match shared.remote.link(&from, &to) {
            Ok(attr) => attr,
            Err(RemoteError::Offline | RemoteError::Server(ErrorKind::Unsupported, _)) => return Err(libc::EPERM),
            Err(e) => return Err(e.errno()),
        };
        let mut cache = shared.cache();
        cache.note_change(&to);
        cache.update_attr(&from, attr.clone());
        cache.update_attr(&to, attr);
        if let Err(e) = cache.append() {
            tracing::error!("saving cache state: {e}");
        }
        let attr = cache.effective_attr(&to).ok_or(libc::EIO)?;
        drop(cache);
        let ino = self.inodes.lock().unwrap().lookup(&to);
        Ok(self.fuse_attr(ino, &attr))
    }
}

/// Fail unless directory `path` is known to be empty.
fn require_empty(cache: &Cache, path: &str) -> Res<()> {
    if !cache.children(path).is_empty() {
        return Err(libc::ENOTEMPTY);
    }
    if cache.knows_children(path) { Ok(()) } else { Err(libc::EIO) }
}

fn rekey<V>(map: &mut HashMap<String, V>, from: &str, to: &str) {
    let moved: Vec<String> = map.keys().filter(|p| is_within(p, from)).cloned().collect();
    for p in moved {
        let v = map.remove(&p).unwrap();
        map.insert(rebase(&p, from, to), v);
    }
}
