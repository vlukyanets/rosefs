//! Reading and changing attributes, including the size.

use std::{time::{Duration, SystemTime}, fs::{self, FileTimes, OpenOptions}, sync::{Arc, atomic::Ordering}};

use fuser::{FileAttr, FileType, TimeOrNow};
use rosefs_proto::{ACL_ACCESS, Attr, ErrorKind, FileKind, Timestamp, Version};

use crate::{
    remote::RemoteError, sync,
    blocks::{BLOCK_SIZE, BlockSet, MAX_FILE_SIZE},
    cache::{Entry, JournalOp, synthetic_attr},
};
use super::{Inner, Res, handles::Handle, io_errno, online, tgid, xattrs::acl_after_chmod};

/// How often to ask the server again when we changed the path meanwhile
/// (after that what we know ourselves is used).
pub(super) const MAX_STALE_ANSWERS: usize = 5;

/// What a `setattr` request asks for.
pub(super) struct NewAttr {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<TimeOrNow>,
    pub mtime: Option<TimeOrNow>,
    /// The handle it was asked through (`ftruncate`).
    pub fh: Option<u64>,
}

fn to_ts(t: TimeOrNow) -> Timestamp {
    match t {
        TimeOrNow::SpecificTime(t) => Timestamp::from_system_time(t),
        TimeOrNow::Now => Timestamp::now(),
    }
}

pub(super) fn file_type(kind: FileKind) -> FileType {
    match kind {
        FileKind::File => FileType::RegularFile,
        FileKind::Dir => FileType::Directory,
        FileKind::Symlink => FileType::Symlink,
        FileKind::Fifo => FileType::NamedPipe,
        FileKind::Socket => FileType::Socket,
        FileKind::CharDevice => FileType::CharDevice,
        FileKind::BlockDevice => FileType::BlockDevice,
    }
}

impl Inner {
    /// `a` as it is told to the kernel.
    /// For the kernel to know the inode as `ino`: see `shown_attr`.
    pub(super) fn fuse_attr(&self, ino: u64, a: &Attr) -> FileAttr {
        if a.kind == FileKind::File {
            self.inodes.lock().unwrap().tell_size(ino, a.size);
        }
        let mtime = a.mtime.to_system_time();
        FileAttr {
            ino,
            size: a.size,
            blocks: a.size.div_ceil(512),
            atime: a.atime.to_system_time(),
            mtime,
            ctime: a.ctime.to_system_time(),
            crtime: mtime,
            kind: file_type(a.kind),
            perm: a.perm,
            nlink: a.nlink.max(1),
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: BLOCK_SIZE as u32,
            flags: 0,
        }
    }

    /// The attributes of `path` as programs are to see them: all names of a file
    /// have the same inode number. The kernel, for which they are different
    /// inodes, takes that only from replies to GETATTR and SETATTR; in others it
    /// is the number to ask by (see `Inner::entry_ttl`).
    fn shown_attr(&self, ino: u64, path: &str, a: &Attr) -> FileAttr {
        let shared = self.shared.cache().get(path).and_then(Entry::shared_inode);
        let attr = self.fuse_attr(ino, a);
        FileAttr { ino: shared.unwrap_or(ino), ..attr }
    }

    /// How long the kernel may use `attr` from the reply to a lookup or the
    /// like. Not at all if programs are to see another inode number: then it
    /// has to ask for the attributes.
    pub(super) fn entry_ttl(&self, attr: &FileAttr) -> Duration {
        if attr.kind == FileType::RegularFile && attr.nlink > 1 { Duration::ZERO } else { self.ttl }
    }

    /// Current attributes of `path`, refreshed from the server when stale.
    pub(super) fn stat_path(&self, path: &str, force: bool) -> Res<Attr> {
        let shared = &self.shared;
        let ttl = shared.effective_ttl();
        for _ in 0..MAX_STALE_ANSWERS {
            let asked = {
                let cache = shared.cache();
                if !force && cache.is_fresh(path, ttl) || cache.journal_touches(path) {
                    break;
                }
                cache.moment()
            };
            if !shared.remote.is_online() {
                break;
            }
            let answer = shared.remote.stat(path);
            let mut cache = shared.cache();
            if cache.changed_since(asked, path, false) {
                continue;
            }
            match answer {
                Ok(a) => {
                    cache.update_attr(path, a);
                    cache.check_answer(asked, path, false);
                }
                Err(RemoteError::Server(ErrorKind::NotFound, _)) => {
                    // Changes in a directory that is gone must not go with it.
                    if !cache.has_local_changes(path) {
                        if cache.get(path).is_some() {
                            cache.remove_tree(path);
                        }
                        return Err(libc::ENOENT);
                    }
                }
                Err(RemoteError::Offline) => {}
                Err(e) => return Err(e.errno()),
            }
            break;
        }
        shared.cache().effective_attr(path).ok_or(libc::ENOENT)
    }

    /// Attributes of a file that has no name any more but is still open.
    fn detached_attr(&self, ino: u64) -> Res<FileAttr> {
        let h = self.detached_handles(ino).into_iter().next().ok_or(libc::ENOENT)?;
        let md = h.file.metadata().map_err(io_errno)?;
        let mut attr = synthetic_attr(FileKind::File, h.perm.load(Ordering::Relaxed), md.len());
        let time = |t: std::io::Result<SystemTime>| t.map(Timestamp::from_system_time).map_err(io_errno);
        attr.mtime = time(md.modified())?;
        attr.atime = time(md.accessed())?;
        attr.ctime = attr.mtime;
        Ok(FileAttr { nlink: 0, ..self.fuse_attr(ino, &attr) })
    }

    /// `do_setattr` for a file that has no name any more but is still open:
    /// only its local file changes.
    fn set_detached_attr(&self, ino: u64, change: NewAttr) -> Res<FileAttr> {
        let NewAttr { mode, size, atime, mtime, .. } = change;
        let handles = self.detached_handles(ino);
        let h = handles.iter().find(|h| h.write).or(handles.first()).ok_or(libc::ENOENT)?;
        if let Some(size) = size {
            if !h.write {
                return Err(libc::EBADF);
            }
            h.file.set_len(size).map_err(io_errno)?;
        }
        if let Some(mode) = mode {
            for h in &handles {
                h.perm.store((mode & 0o7777) as u16, Ordering::Relaxed);
            }
        }
        if atime.is_some() || mtime.is_some() {
            let mut times = FileTimes::new();
            if let Some(t) = atime {
                times = times.set_accessed(to_ts(t).to_system_time());
            }
            if let Some(t) = mtime {
                times = times.set_modified(to_ts(t).to_system_time());
            }
            h.file.set_times(times).map_err(io_errno)?;
        }
        self.detached_attr(ino)
    }

    /// `fstat` must describe the open file, not one that is just taking its
    /// name, and must not fail while the name goes away.
    pub(super) fn do_getattr(&self, ino: u64) -> Res<FileAttr> {
        let is_open = || self.handles.lock().unwrap().values().any(|h| h.ino == ino);
        while let Ok(path) = self.path_of(ino) {
            let result = self.stat_path(&path, false);
            if is_open() {
                // Wait for a rename or removal under way: the attributes may
                // already be those of the new file.
                drop(self.moving.lock(&[&path]));
            }
            if self.path_of(ino).as_deref() == Ok(&path) {
                return result.map(|a| self.shown_attr(ino, &path, &a));
            }
        }
        self.detached_attr(ino)
    }

    /// Change the attributes of `ino` as program `pid` asks for.
    pub(super) fn do_setattr(&self, pid: u32, ino: u64, change: NewAttr) -> Res<FileAttr> {
        if change.uid.is_some_and(|u| u != self.uid) || change.gid.is_some_and(|g| g != self.gid) {
            return Err(libc::EPERM);
        }
        if change.size.is_some_and(|s| s > MAX_FILE_SIZE) {
            return Err(libc::EFBIG);
        }
        let Ok(path) = self.path_of(ino) else {
            return self.set_detached_attr(ino, change);
        };
        let NewAttr { mode, size, atime, mtime, fh, .. } = change;
        if mode.is_none() && size.is_none() && atime.is_none() && mtime.is_none() {
            let attr = self.stat_path(&path, false)?;
            return Ok(self.shown_attr(ino, &path, &attr));
        }
        self.writable()?;
        let shared = &self.shared;
        let _range = shared.ranges.lock(&[&path]);
        let _file_lock = shared.locks.lock(&path);
        let ask_server = !self.local_only(&[&path]);

        if let Some(size) = size {
            self.change_size(&path, size, fh, pid, ask_server)?;
        }
        let entry = shared.cache().get(&path).cloned().ok_or(libc::ENOENT)?;
        let handle_dirty = self.handles.lock().unwrap().values().any(|h| h.is_at(&path) && h.state.lock().unwrap().dirty);
        let changed_here = entry.dirty || entry.local_only || handle_dirty;
        if let Some(mode) = mode {
            self.change_mode(&path, (mode & 0o7777) as u16, &entry, changed_here, ask_server)?;
        }
        if atime.is_some() || mtime.is_some() {
            self.change_times(&path, atime.map(to_ts), mtime.map(to_ts), &entry, changed_here, ask_server)?;
        }

        let mut cache = shared.cache();
        let _ = cache.save();
        let attr = cache.effective_attr(&path).ok_or(libc::ENOENT)?;
        drop(cache);
        Ok(self.shown_attr(ino, &path, &attr))
    }

    /// Truncate or extend `path`: through a handle if it is open for writing,
    /// else on the server, else (offline, or with unsent changes) in the cache.
    fn change_size(&self, path: &str, size: u64, fh: Option<u64>, pid: u32, ask_server: bool) -> Res<()> {
        let shared = &self.shared;
        // Who has opened the file for writing may change its size. The file
        // may have been passed on, so that is not a matter of the process.
        if !fh.and_then(|f| self.handle(f).ok()).is_some_and(|h| h.write) {
            self.check_sharing(path, tgid(pid))?;
        }
        if let Some(h) = self.write_handle(path, fh) {
            if self.resize_in_place(path, &h.file, size)? {
                h.state.lock().unwrap().dirty = true;
                return Ok(());
            }
            self.before_change(&h)?;
            h.file.set_len(size).map_err(io_errno)?;
            h.state.lock().unwrap().dirty = true;
            if let Some(e) = shared.cache().get_mut(path) {
                e.dirty = true;
                e.limit_kept(size);
            }
            return Ok(());
        }
        let changed_here = shared.cache().get(path).is_some_and(|e| e.dirty || e.local_only);
        if ask_server && !changed_here && self.truncate_on_server(path, size)? {
            return Ok(());
        }
        let _opening = shared.start_opening(path);
        let file = self.prepare_content(path, None, true, size == 0)?.file;
        if !self.resize_in_place(path, &file, size)? {
            // As in `queue_handle`: data before journal.
            file.set_len(size).and_then(|()| file.sync_data()).map_err(io_errno)?;
        }
        let mut cache = shared.cache();
        if let Some(e) = cache.get_mut(path) {
            if !e.dirty {
                e.dirty_blocks = Some(BlockSet::new());
            }
            e.dirty = true;
            e.limit_kept(size);
        }
        shared.enqueue(&mut cache, JournalOp::Put { path: path.to_string() });
        Ok(())
    }

    /// The handle `fh` if it may write, else any other of `path` that may.
    fn write_handle(&self, path: &str, fh: Option<u64>) -> Option<Arc<Handle>> {
        let handles = self.handles.lock().unwrap();
        fh.and_then(|f| handles.get(&f).filter(|h| h.write).cloned())
            .or_else(|| handles.values().find(|h| h.write && h.is_at(path)).cloned())
    }

    /// Returns `false` if the server is not reachable.
    fn truncate_on_server(&self, path: &str, size: u64) -> Res<bool> {
        let shared = &self.shared;
        let lease = self.valid_lease(path);
        let cached = if size > 0 { self.resizable_version(path) } else { None };
        // Asked first, as an older server does not check what we expect.
        let mut expect = cached.filter(|v| shared.remote.stat(path).is_ok_and(|a| a.version == *v));
        let mut answer = shared.remote.truncate(path, size, lease, expect);
        if expect.is_some() && matches!(answer, Err(RemoteError::Conflict(_))) {
            expect = None;
            answer = shared.remote.truncate(path, size, lease, None);
        }
        let Some(attr) = online(answer)? else { return Ok(false) };
        if let Some(v) = expect {
            match self.resize_cached(path, size, v, &attr) {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(e) => tracing::warn!(path, "resizing the local copy: {e}"),
            }
        }
        let mut cache = shared.cache();
        if size == 0 {
            cache.set_empty(path, attr).map_err(io_errno)?;
        } else {
            // It was not the version cached here, or that is not complete or open.
            let data = cache.data_path(path);
            let _ = fs::remove_file(data);
            cache.update_attr(path, attr);
            if let Some(e) = cache.get_mut(path) {
                e.drop_content();
            }
        }
        Ok(true)
    }

    /// The version of `path` that is cached completely, unless it is open: who
    /// reads it must not see it while it does not count as cached.
    fn resizable_version(&self, path: &str) -> Option<Version> {
        if self.handles.lock().unwrap().values().any(|h| h.is_at(path)) {
            return None;
        }
        self.shared.cache().get(path).filter(|e| e.has_data && !e.is_local())?.content
    }

    /// The server has changed the size of version `v` of `path`, which made it
    /// `attr`. Do the same to the local copy. Returns `false` if there is none.
    /// The caller holds the path lock.
    fn resize_cached(&self, path: &str, size: u64, v: Version, attr: &Attr) -> std::io::Result<bool> {
        let _opening = self.shared.start_opening(path);
        let Some(file) = self.shared.cache().start_resize(path, v)? else { return Ok(false) };
        file.set_len(size)?;
        file.sync_data()?;
        Ok(self.shared.cache().finish_resize(path, &file, attr))
    }

    fn change_mode(&self, path: &str, perm: u16, entry: &Entry, changed_here: bool, ask_server: bool) -> Res<()> {
        let shared = &self.shared;
        if ask_server && !changed_here {
            if let Some(attr) = online(shared.remote.set_attr(path, Some(perm), None, None, None))? {
                shared.cache().update_attr(path, attr);
                return Ok(());
            }
        }
        let mut cache = shared.cache();
        let e = cache.get_mut(path).ok_or(libc::ENOENT)?;
        if let Some(acl) = e.xattrs.as_mut().and_then(|x| x.list.get_mut(ACL_ACCESS)) {
            *acl = acl_after_chmod(acl, perm);
        }
        // Uploads carry the permission bits of files; everything else is queued.
        if changed_here && entry.attr.kind == FileKind::File {
            e.set_own_perm(perm);
            if cache.may_be_uploaded(path) {
                // Then the upload is not repeated.
                shared.enqueue(&mut cache, JournalOp::SetAttr { path: path.to_string(), perm: Some(perm), mtime: None });
            }
        } else {
            e.attr.perm = perm;
            shared.enqueue(&mut cache, JournalOp::SetAttr { path: path.to_string(), perm: Some(perm), mtime: None });
        }
        Ok(())
    }

    fn change_times(
        &self,
        path: &str,
        atime: Option<Timestamp>,
        mtime: Option<Timestamp>,
        entry: &Entry,
        changed_here: bool,
        ask_server: bool,
    ) -> Res<()> {
        let shared = &self.shared;
        let is_file = entry.attr.kind == FileKind::File;
        if entry.has_any_data() && is_file {
            let data = shared.cache().data_path(path);
            if let (Some(mtime), Ok(f)) = (mtime, OpenOptions::new().write(true).open(data)) {
                let _ = f.set_times(FileTimes::new().set_modified(mtime.to_system_time()));
            }
        }
        if changed_here && is_file {
            // The upload carries the time of the local file.
            return Ok(());
        }
        if ask_server {
            if let Some(attr) = online(sync::set_attr(shared, path, None, atime, mtime))? {
                shared.cache().update_attr(path, attr);
                return Ok(());
            }
        }
        if let Some(mtime) = mtime {
            let mut cache = shared.cache();
            cache.get_mut(path).ok_or(libc::ENOENT)?.attr.mtime = mtime;
            shared.enqueue(&mut cache, JournalOp::SetAttr { path: path.to_string(), perm: None, mtime: Some(mtime) });
        }
        Ok(())
    }
}
