//! Opening and creating files, reading and writing.

use std::{ffi::OsStr, fs::File, os::unix::fs::FileExt, sync::atomic::Ordering, time::{Duration, Instant}};

use fuser::FileAttr;
use rosefs_proto::{Attr, CHUNK_SIZE, ErrorKind, FileKind, LeaseId, Timestamp, Version};

use crate::{
    remote::{RResult, RemoteError}, sync,
    blocks::{BLOCK_SIZE, BlockSet, MAX_FILE_SIZE, block_range, blocks_for},
    cache::{self, Entry, JournalOp, same_file, synthetic_attr},
};
use super::{Inner, Res, attributes::MAX_STALE_ANSWERS, handles::Handle, io_errno, parent_path, tgid};

/// How long to wait until the server can keep another file open.
const BUSY_PATIENCE: Duration = Duration::from_secs(5);

/// A lease and the generation of the connection it belongs to.
pub(super) type Lease = (LeaseId, u64);

pub(super) struct Opened {
    /// The local copy.
    pub(super) file: File,
    pub(super) complete: bool,
    pub(super) version: Option<Version>,
}

/// Whether a file opened with `flags` is opened for writing. Truncating it is a
/// change, whatever is done after.
fn is_writer(flags: i32) -> bool {
    flags & libc::O_ACCMODE != libc::O_RDONLY || flags & libc::O_TRUNC != 0
}

/// Byte ranges of block runs, clipped to `size`.
fn byte_ranges(runs: &[std::ops::Range<u64>], size: u64) -> Vec<(u64, u64)> {
    runs.iter()
        .map(|r| (r.start * BLOCK_SIZE, (r.end * BLOCK_SIZE).min(size) - r.start * BLOCK_SIZE))
        .filter(|r| r.1 > 0)
        .collect()
}

impl Inner {
    pub(super) fn valid_lease(&self, path: &str) -> Option<LeaseId> {
        let generation = self.shared.remote.generation();
        let w = self.shared.writers.lock().unwrap().get(path).and_then(|w| w.lease);
        let held = || self.shared.held_leases.lock().unwrap().get(path).copied();
        w.or_else(held).filter(|(_, g)| *g == generation).map(|(l, _)| l)
    }

    /// Acquire the server write lease. `Locked` is retried briefly because the
    /// kernel sends FUSE RELEASE asynchronously after close(), so a writer that
    /// just closed the file may still hold the lease for a moment. `Busy`: the
    /// server cannot keep more files open. Uploads that are under way end the
    /// leases of closed files, so this takes longer.
    fn acquire_lease(&self, path: &str) -> Result<(Lease, Attr), RemoteError> {
        let start = Instant::now();
        let mut delay = Duration::from_millis(25);
        loop {
            let generation = self.shared.remote.generation();
            let result = self.shared.remote.acquire_lease(path);
            let patience = match &result {
                Err(RemoteError::Server(ErrorKind::Locked, _)) => Duration::from_millis(750),
                Err(RemoteError::Server(ErrorKind::Busy, _)) => BUSY_PATIENCE,
                Err(_) => Duration::ZERO,
                Ok((lease, _)) if self.shared.remote.generation() != generation => {
                    // Reconnected meanwhile: of which connection is it?
                    let _ = self.shared.remote.release_lease(*lease);
                    continue;
                }
                Ok(_) => Duration::ZERO,
            };
            if start.elapsed() >= patience {
                return result.map(|(lease, attr)| ((lease, generation), attr));
            }
            std::thread::sleep(delay);
            delay = (delay * 2).min(Duration::from_millis(400));
        }
    }

    /// Enforce the cache size limit. Open files are kept.
    pub(super) fn enforce_limit(&self) {
        if self.cache_max_size == 0 {
            return;
        }
        let st = self.shared.evict(|cache, pinned| {
            cache.evict(self.cache_max_size, self.cache_low_watermark, self.eviction_policy, pinned)
        });
        if st.evicted > 0 {
            tracing::debug!(files = st.evicted, freed = st.freed, remaining = st.remaining, "cache eviction");
        }
        let mut last = self.last_limit_warning.lock().unwrap();
        if st.remaining > self.cache_max_size && last.is_none_or(|t| t.elapsed() > Duration::from_secs(300)) {
            *last = Some(Instant::now());
            tracing::warn!(
                size = st.remaining,
                limit = self.cache_max_size,
                "cache over its size limit: the rest is open or has unsynced changes"
            );
        }
    }

    /// Ask the server about `path`, which has another name there as long as
    /// queued renames are not applied.
    pub(super) fn ask_by_server_name<T>(&self, path: &str, ask: impl Fn(&str) -> RResult<T>) -> RResult<T> {
        let mut attempt = 0;
        loop {
            let (name, queued) = {
                let cache = self.shared.cache();
                (cache.server_path(path), cache.journal_touches(path))
            };
            let Some(name) = name else {
                return Err(RemoteError::Server(ErrorKind::NotFound, "it does not exist on the server yet".into()));
            };
            let answer = ask(&name);
            attempt += 1;
            let same_name = self.shared.cache().server_path(path) == Some(name);
            // A rename that is just being applied is still queued.
            let missed = matches!(answer, Err(RemoteError::Conflict(_) | RemoteError::Server(ErrorKind::NotFound, _)));
            if same_name && !(queued && missed) || attempt == MAX_STALE_ANSWERS {
                return answer;
            }
            if same_name {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    /// The server's attributes of the file `path`, which queued changes
    /// involve, if its content has to be fetched and can be. What was changed
    /// here of the attributes stays.
    fn queued_file_attr(&self, path: &str) -> Option<Attr> {
        let to_fetch = |e: &Entry| e.attr.kind == FileKind::File && !e.has_data && !e.is_local();
        if !self.shared.cache().get(path).is_some_and(to_fetch) || !self.shared.remote.is_online() {
            return None;
        }
        let attr = self.ask_by_server_name(path, |name| self.shared.remote.stat(name)).ok()?;
        let mut cache = self.shared.cache();
        let e = cache.get_mut(path).filter(|e| to_fetch(e) && attr.kind == FileKind::File)?;
        if e.attr.version != attr.version {
            if e.attr.mtime == e.attr.version.mtime {
                e.attr.mtime = attr.mtime;
            }
            e.attr.size = attr.size;
            e.attr.version = attr.version;
        }
        Some(attr)
    }

    /// Fetch the blocks of version `v` of `path` in `blocks` that are not
    /// cached yet into `file`. The caller holds the path lock.
    fn fetch_missing(&self, path: &str, v: Version, file: &File, blocks: std::ops::Range<u64>) -> Res<()> {
        let max_run = CHUNK_SIZE as u64 / BLOCK_SIZE;
        let (v, runs, tracked) = {
            let cache = self.shared.cache();
            let Some(e) = cache.get(path) else { return Err(libc::ESTALE) };
            let ours = same_file(file, &cache.data_path(path));
            if ours && e.has_data {
                // Even if that is a newer version: it was changed here, in place.
                return Ok(());
            }
            // An upload makes a new version of the same file.
            let v = e.content.filter(|_| ours).unwrap_or(v);
            let tracked = ours && e.content == Some(v);
            let nb = blocks_for(if tracked { e.kept_size() } else { v.size });
            let blocks = blocks.start.min(nb)..blocks.end.min(nb);
            let runs = if tracked { e.present.missing_runs(blocks, max_run) } else { BlockSet::new().missing_runs(blocks, max_run) };
            (v, runs, tracked)
        };
        if runs.is_empty() {
            return Ok(());
        }
        if !self.shared.remote.is_online() {
            tracing::warn!(path, "part of the file is not cached and the server is unreachable");
            return Err(libc::EIO);
        }
        let modified = file.metadata().and_then(|m| m.modified());
        match self.ask_by_server_name(path, |name| self.shared.remote.fetch(name, &byte_ranges(&runs, v.size), v, file)) {
            Ok(_) => {}
            Err(RemoteError::Conflict(_)) => {
                tracing::info!(path, "file changed on the server while open; reopen it");
                if let Some(e) = self.shared.cache().get_mut(path) {
                    e.refreshed_ms = 0;
                }
                return Err(libc::ESTALE);
            }
            Err(e) => {
                tracing::warn!(path, "fetching blocks failed: {e}");
                return Err(e.errno());
            }
        }
        if tracked {
            let mut cache = self.shared.cache();
            if let (true, Ok(t)) = (cache.get(path).is_some_and(|e| e.dirty), modified) {
                // That is when the user changed it.
                let _ = file.set_modified(t);
            }
            let complete = match cache.get_mut(path) {
                Some(e) if e.content == Some(v) && !e.has_data => {
                    e.note_unsynced();
                    for r in runs {
                        e.present.insert_range(r);
                    }
                    // Not before the upload if it is being changed: what was
                    // fetched is not synced.
                    if !e.is_local() && e.present.covers(0..blocks_for(v.size)) {
                        e.has_data = true;
                        e.present = BlockSet::new();
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            };
            if complete {
                cache.record_cached(path);
            }
        }
        Ok(())
    }

    /// Make the cache ready to open `path`. The caller holds the path lock and
    /// keeps the file from being evicted ([`Shared::start_opening`]).
    /// `fresh`: attributes just received from the server. `trunc`: opened for
    /// writing, and the content is discarded.
    pub(super) fn prepare_content(&self, path: &str, fresh: Option<Attr>, write: bool, trunc: bool) -> Res<Opened> {
        let shared = &self.shared;
        {
            let mut cache = shared.cache();
            let entry = cache.get(path).ok_or(libc::ENOENT)?;
            if entry.is_dir() {
                return Err(libc::EISDIR);
            }
            // Local changes are authoritative until uploaded. And a file being
            // written stays the same one for the writer and all others, even if
            // the server has another version by now.
            if entry.has_own_content() || entry.writing && entry.has_data && !trunc {
                let file = cache::open_data(&cache.data_path(path)).map_err(io_errno)?;
                if trunc {
                    file.set_len(0).map_err(io_errno)?;
                    if let Some(e) = cache.get_mut(path) {
                        e.keep_limit = Some(0);
                    }
                }
                return Ok(Opened { file, complete: true, version: None });
            }
            if entry.is_incomplete() && (entry.dirty || !trunc) {
                let version = entry.content;
                let file = cache::open_data(&cache.data_path(path)).map_err(io_errno)?;
                if !trunc {
                    return Ok(Opened { file, complete: false, version });
                }
                // Saved only when there are no holes any more.
                file.set_len(0).and_then(|()| file.sync_data()).map_err(io_errno)?;
                if let Some(e) = cache.get_mut(path) {
                    e.has_data = true;
                    e.present = BlockSet::new();
                    e.on_disk = None;
                    e.keep_limit = Some(0);
                }
                drop(cache);
                shared.save().map_err(io_errno)?;
                return Ok(Opened { file, complete: true, version: None });
            }
        }
        let attr = match fresh {
            Some(a) => {
                shared.cache().update_attr(path, a.clone());
                Some(a)
            }
            None if !self.local_only(&[path]) => Some(self.stat_path(path, true)?),
            None => None,
        };
        // From here on the file may be another one than above.
        if trunc {
            let mut cache = shared.cache();
            // Offline: what was replaced is the version last seen.
            let base = attr.map(|a| a.version).or_else(|| cache.get(path)?.removal_base());
            let file = cache.start_empty(path, base).map_err(io_errno)?;
            return Ok(Opened { file, complete: true, version: None });
        }
        if let Some(attr) = attr.or_else(|| self.queued_file_attr(path)) {
            if attr.size > MAX_FILE_SIZE {
                return Err(libc::EFBIG);
            }
            let v = attr.version;
            let file = shared.cache().open_content(path, v).map_err(io_errno)?;
            if write {
                let blocks = if self.is_written_in_place(path, v) { 0..0 } else { 0..blocks_for(v.size) };
                self.fetch_missing(path, v, &file, blocks)?;
                // From the first change on the whole file counts as local data.
                sync::sync_content(shared, path).map_err(io_errno)?;
            }
            let complete = shared.cache().get(path).is_some_and(|e| e.has_data);
            return Ok(Opened { file, complete, version: Some(v) });
        }
        let cache = shared.cache();
        let entry = cache.get(path).ok_or(libc::ENOENT)?;
        if entry.has_data || !write && entry.has_any_data() {
            if let Ok(file) = cache::open_data(&cache.data_path(path)) {
                return Ok(Opened { file, complete: entry.has_data, version: entry.content });
            }
        }
        tracing::warn!(path, "file is not available offline (not cached)");
        Err(libc::EIO)
    }

    /// Whether `path`, which is opened for writing, stays incomplete because too
    /// much of version `v` is missing here.
    fn is_written_in_place(&self, path: &str, v: Version) -> bool {
        if self.write_fetch_limit == 0 || !self.shared.remote.is_online() {
            return false;
        }
        let cache = self.shared.cache();
        let Some(e) = cache.get(path).filter(|e| !e.has_data) else { return false };
        let nblocks = blocks_for(v.size);
        let missing = (nblocks - e.present.iter_in(0..nblocks).count() as u64) * BLOCK_SIZE;
        missing.min(v.size) > self.write_fetch_limit
    }

    /// Register a handle for the prepared content. The caller holds the path
    /// lock.
    fn finish_open(
        &self,
        ino: u64,
        path: &str,
        opened: Opened,
        write: bool,
        pid: u32,
        lease: Option<Lease>,
    ) -> Res<u64> {
        let _naming = self.naming.lock().unwrap();
        if self.path_of(ino).as_deref() != Ok(path) {
            // Renamed or removed meanwhile: the kernel looks the name up again.
            return Err(libc::ESTALE);
        }
        let dirty = {
            let mut cache = self.shared.cache();
            cache.record_access(path);
            let e = cache.get_mut(path).ok_or(libc::ENOENT)?;
            if write && !e.dirty {
                // Track changes relative to the clean content from now on.
                e.dirty_blocks = Some(BlockSet::new());
                e.keep_limit = None;
            }
            e.writing |= write;
            write && e.dirty
        };
        let fh = self.add_handle(ino, path, opened, write, dirty);
        if write {
            self.register_writer(path, pid, lease);
        }
        Ok(fh)
    }

    /// Open a file with changes of our own for reading, if there is one. Its
    /// upload may be under way, which takes long: do not wait for that.
    fn open_local_copy(&self, ino: u64, path: &str) -> Res<Option<u64>> {
        let _naming = self.naming.lock().unwrap();
        if self.path_of(ino).as_deref() != Ok(path) {
            return Err(libc::ESTALE);
        }
        let opened = {
            // Kept until the file is open: once uploaded it may be replaced.
            let mut cache = self.shared.cache();
            if !cache.get(path).is_some_and(|e| e.attr.kind == FileKind::File && e.has_local_copy()) {
                return Ok(None);
            }
            let (complete, version) = cache.get(path).map_or((true, None), |e| (e.has_data, e.content));
            let Ok(file) = cache::open_data(&cache.data_path(path)) else { return Ok(None) };
            cache.record_access(path);
            Opened { file, complete, version: version.filter(|_| !complete) }
        };
        Ok(Some(self.add_handle(ino, path, opened, false, false)))
    }

    pub(super) fn do_open(&self, thread: u32, ino: u64, flags: i32) -> Res<u64> {
        let pid = tgid(thread);
        let path = self.path_of(ino)?;
        let trunc = flags & libc::O_TRUNC != 0;
        let write = is_writer(flags);
        if write {
            self.writable()?;
            self.check_sharing(&path, pid)?;
        } else if let Some(fh) = self.open_local_copy(ino, &path)? {
            return Ok(fh);
        }
        let result = {
            let _file_lock = self.shared.locks.lock(&path);
            let _opening = self.shared.start_opening(&path);
            let (lease, fresh) = if write { self.lease_for_open(&path)? } else { (None, None) };
            let known = |size: u64| match self.inodes.lock().unwrap().may_open(ino, size, write, thread) {
                true => Ok(()),
                false => Err(libc::ESTALE),
            };
            // If the lease is not new, nobody else can have changed the file.
            let result = match &fresh {
                Some(attr) if !trunc => {
                    // The name is looked up again if this fails. With changes of
                    // our own, that is the size of the local copy.
                    let mut cache = self.shared.cache();
                    cache.update_attr(&path, attr.clone());
                    let size = cache.effective_attr(&path).map_or(attr.size, |a| a.size);
                    drop(cache);
                    known(size)
                }
                _ => Ok(()),
            };
            let result = result.and_then(|()| self.prepare_content(&path, fresh, write, trunc)).and_then(|opened| {
                let incomplete = self.shared.cache().get(&path).is_some_and(Entry::is_incomplete);
                if let (false, Some(v)) = (write || incomplete, opened.version) {
                    known(v.size)?;
                }
                self.finish_open(ino, &path, opened, write, pid, lease)
            });
            match result {
                Ok(_) if trunc => self.inodes.lock().unwrap().tell_size(ino, 0),
                Ok(_) => {}
                Err(_) => self.return_lease(&path, lease),
            }
            result
        };
        self.enforce_limit();
        result
    }

    /// The lease for opening `path` for writing: that of a closed file whose
    /// upload is still queued or, unless we have one or the file only exists
    /// here, a new one, which comes with the file's attributes.
    fn lease_for_open(&self, path: &str) -> Res<(Option<Lease>, Option<Attr>)> {
        let shared = &self.shared;
        let generation = shared.remote.generation();
        {
            let mut held = shared.held_leases.lock().unwrap();
            if held.get(path).is_some_and(|l| l.1 == generation) {
                return Ok((held.remove(path), None));
            }
        }
        if self.valid_lease(path).is_some() || self.unknown_to_server(path) || self.local_only(&[path]) {
            return Ok((None, None));
        }
        match self.acquire_lease(path) {
            Ok((lease, attr)) => Ok((Some(lease), Some(attr))),
            Err(RemoteError::Server(ErrorKind::Locked | ErrorKind::Busy, m)) => {
                tracing::info!(path, "cannot open for writing: {m}");
                Err(libc::EBUSY)
            }
            Err(RemoteError::Offline) => Ok((None, None)),
            Err(e) => Err(e.errno()),
        }
    }

    /// `path` could not be opened: keep `lease` for a queued upload or give it
    /// back. The caller holds the path lock.
    fn return_lease(&self, path: &str, lease: Option<Lease>) {
        let Some(lease) = lease else { return };
        if self.shared.cache().has_pending_put(path) {
            self.shared.held_leases.lock().unwrap().insert(path.to_string(), lease);
        } else if lease.1 == self.shared.remote.generation() {
            let _ = self.shared.remote.release_lease(lease.0);
        }
    }

    pub(super) fn do_create(&self, pid: u32, parent: u64, name: &OsStr, mode: u32, umask: u32, flags: i32) -> Res<(FileAttr, u64)> {
        let path = self.child_path(parent, name)?;
        let perm = (mode & !umask & 0o7777) as u16;
        let write = is_writer(flags);
        self.writable()?;
        if write {
            self.check_sharing(&path, pid)?;
        }
        let shared = &self.shared;
        let _range = shared.ranges.lock(&[&path]);
        let _file_lock = shared.locks.lock(&path);
        let _opening = shared.start_opening(&path);
        let exclusive = flags & libc::O_EXCL != 0;
        let trunc = flags & libc::O_TRUNC != 0;
        let mut lease = None;
        let mut created = None;
        if !self.local_only(&[&path]) {
            // Tells our file from an empty one of somebody else.
            let mtime = Timestamp::now();
            match shared.remote.create(&path, perm, exclusive, mtime) {
                Ok(attr) => created = Some(attr),
                Err(RemoteError::Offline) => {
                    let mut cache = shared.cache();
                    if cache.get(&path).is_none() {
                        // Else we go on with the file we know.
                        cache.note_sent(&path, (0, mtime));
                    }
                }
                Err(e) => return Err(e.errno()),
            }
        }
        if let Some(attr) = &mut created {
            if write {
                let fresh;
                (lease, fresh) = self.lease_for_open(&path)?;
                *attr = fresh.unwrap_or(attr.clone());
            }
            let mut cache = shared.cache();
            cache.note_change(&path);
            cache.update_attr(&path, attr.clone());
        }
        let result = self.open_created(&path, created, perm, write, trunc, exclusive).and_then(|opened| {
            // Counted as looked up first, so a late `forget` cannot drop the inode.
            let ino = self.inodes.lock().unwrap().lookup(&path);
            let fh = self.finish_open(ino, &path, opened, write, pid, lease).inspect_err(|_| {
                self.inodes.lock().unwrap().forget(ino, 1);
            })?;
            Ok((ino, fh))
        });
        let (ino, fh) = result.inspect_err(|_| self.return_lease(&path, lease))?;
        let attr = {
            let mut cache = shared.cache();
            if !write && cache.get(&path).is_some_and(|e| e.local_only) {
                // Closing it will not do that.
                shared.enqueue(&mut cache, JournalOp::Put { path: path.clone() });
            }
            // Not synced: that happens when the file is closed.
            if let Err(e) = cache.append() {
                tracing::error!("saving cache state: {e}");
            }
            cache.effective_attr(&path).ok_or(libc::EIO)?
        };
        Ok((self.fuse_attr(ino, &attr), fh))
    }

    /// The content of the file that was `created` on the server, or else is to
    /// be created here only.
    fn open_created(&self, path: &str, created: Option<Attr>, perm: u16, write: bool, trunc: bool, exclusive: bool) -> Res<Opened> {
        if created.is_some() {
            return self.prepare_content(path, created, write, trunc);
        }
        let mut cache = self.shared.cache();
        if cache.get(path).is_some() {
            drop(cache);
            return if exclusive { Err(libc::EEXIST) } else { self.prepare_content(path, None, write, trunc) };
        }
        if cache.get(parent_path(path)).is_none() {
            return Err(libc::ENOENT);
        }
        let file = cache.create_file(path, synthetic_attr(FileKind::File, perm, 0)).map_err(io_errno)?;
        Ok(Opened { file, complete: true, version: None })
    }

    pub(super) fn read(&self, fh: u64, offset: u64, size: u32) -> Res<Vec<u8>> {
        let h = self.handle(fh)?;
        if !h.complete.load(Ordering::Relaxed) {
            if let Some(v) = h.version {
                let end = (offset + size as u64).min(v.size.max(h.file.metadata().map_or(0, |m| m.len())));
                if offset < end {
                    let path = h.path();
                    let need = block_range(offset, end - offset);
                    let held = h.holds(need.clone());
                    if held == Some(false) {
                        return Err(libc::ESTALE);
                    }
                    let ready = held == Some(true) || {
                        let cache = self.shared.cache();
                        match cache.get(&path) {
                            Some(e) if (e.has_data || e.content.is_some()) && same_file(&h.file, &cache.data_path(&path)) => {
                                if e.has_data {
                                    h.complete.store(true, Ordering::Relaxed);
                                    true
                                } else {
                                    !e.lacks(need.clone())
                                }
                            }
                            _ => false,
                        }
                    };
                    if !ready {
                        let sequential = h.state.lock().unwrap().last_end == offset && offset > 0;
                        let ahead = if sequential { self.readahead } else { 0 };
                        let want = block_range(offset, end + ahead - offset);
                        let fetched = {
                            let _file_lock = self.shared.locks.lock(&path);
                            self.fetch_missing(&path, v, &h.file, want)
                        };
                        if let Err(e) = fetched {
                            // If the file is just being removed, wait for that.
                            drop(self.moving.lock(&[&path]));
                            if h.holds(need) != Some(true) {
                                return Err(e);
                            }
                        }
                    }
                }
            }
        }
        let mut buf = vec![0u8; size as usize];
        let mut filled = 0;
        while filled < buf.len() {
            match h.file.read_at(&mut buf[filled..], offset + filled as u64) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io_errno(e)),
            }
        }
        buf.truncate(filled);
        h.state.lock().unwrap().last_end = offset + filled as u64;
        Ok(buf)
    }

    /// Whether a write may have to wait for the server.
    pub(super) fn may_have_to_fetch(&self, fh: u64) -> bool {
        self.handle(fh).is_ok_and(|h| h.write && !h.complete.load(Ordering::Relaxed))
    }

    /// Write to a file that is not complete here. Returns `false`, and does
    /// nothing, if it is by now.
    fn write_in_place(&self, h: &Handle, offset: u64, data: &[u8]) -> Res<bool> {
        for _ in 0..MAX_STALE_ANSWERS {
            let path = h.path();
            if let Some(held) = h.holds(block_range(offset, data.len() as u64)) {
                // Removed or replaced: nothing can be fetched any more.
                return if held { Ok(false) } else { Err(libc::ESTALE) };
            }
            let result = {
                let _file_lock = self.shared.locks.lock(&path);
                self.write_blocks(h, &path, offset, data)
            };
            if result != Err(libc::ESTALE) {
                return result;
            }
            // Perhaps it is just being renamed or removed.
            drop(self.moving.lock(&[&path]));
            if h.is_at(&path) {
                return result;
            }
        }
        Err(libc::ESTALE)
    }

    /// `write_in_place` under the lock of `path`: the blocks that are changed in
    /// part are fetched first, and all are noted.
    fn write_blocks(&self, h: &Handle, path: &str, offset: u64, data: &[u8]) -> Res<bool> {
        let end = offset + data.len() as u64;
        let blocks = block_range(offset, data.len() as u64);
        let (v, kept) = {
            let cache = self.shared.cache();
            let e = cache.get(path).filter(|_| same_file(&h.file, &cache.data_path(path))).ok_or(libc::ESTALE)?;
            if e.has_data {
                h.complete.store(true, Ordering::Relaxed);
                return Ok(false);
            }
            (e.content.ok_or(libc::ESTALE)?, e.kept_size())
        };
        // Sent with what is written behind it, see `Entry::is_incomplete`.
        let tail = (end > kept && kept % BLOCK_SIZE != 0).then_some(kept / BLOCK_SIZE);
        let whole = |b: u64| offset <= b * BLOCK_SIZE && end >= ((b + 1) * BLOCK_SIZE).min(kept);
        // Not just the second half of a write across pages.
        let sequential = {
            let st = h.state.lock().unwrap();
            st.last_end == offset && blocks.start >= 2 && st.blocks.covers(blocks.start - 2..blocks.start)
        };
        let ahead = if sequential { self.readahead / BLOCK_SIZE } else { 0 };
        for b in [Some(blocks.start), blocks.end.checked_sub(1), tail].into_iter().flatten() {
            if !whole(b) && self.shared.cache().get(path).is_some_and(|e| e.lacks(b..b + 1)) {
                self.fetch_missing(path, v, &h.file, b..b + 1 + ahead)?;
            }
        }
        // Nothing has changed if fetching failed.
        if !h.state.lock().unwrap().dirty {
            self.before_change(h)?;
        }
        let inode = std::os::unix::fs::MetadataExt::ino(&h.file.metadata().map_err(io_errno)?);
        // What is here must be noted before it is overwritten, else it would
        // pass for the server's. What is not must be written before: else a
        // hole would pass for our data.
        let (here, new): (Vec<u64>, Vec<u64>) = {
            let cache = self.shared.cache();
            let st = h.state.lock().unwrap();
            let e = cache.get(path).ok_or(libc::ESTALE)?;
            let changed = blocks.clone().chain(tail).filter(|b| !st.blocks.contains(*b));
            changed.partition(|b| !e.lacks(*b..*b + 1))
        };
        let note = |blocks: Vec<u64>| blocks.into_iter().try_for_each(|b| self.shared.cache().note_written(inode, b..b + 1));
        note(here).map_err(io_errno)?;
        h.file.write_all_at(data, offset).map_err(io_errno)?;
        note(new).map_err(io_errno)?;
        let _naming = self.naming.lock().unwrap();
        if h.holds(0..0).is_none() {
            if let Some(e) = self.shared.cache().get_mut(&h.path()) {
                e.present.insert_range(blocks.clone());
            }
        }
        let mut st = h.state.lock().unwrap();
        self.inodes.lock().unwrap().note_written(h.ino, end);
        st.written = true;
        st.dirty = true;
        st.last_end = end;
        blocks.chain(tail).for_each(|b| st.blocks.insert(b));
        Ok(true)
    }

    /// Give an incomplete file another size. The caller holds the path lock.
    /// Returns `false`, and does nothing, if it is complete.
    pub(super) fn resize_in_place(&self, path: &str, file: &File, size: u64) -> Res<bool> {
        let (v, cut) = {
            let cache = self.shared.cache();
            let e = cache.get(path).ok_or(libc::ENOENT)?;
            if e.has_data || e.content.is_none() {
                return Ok(false);
            }
            (e.content.ok_or(libc::ESTALE)?, e.kept_size().min(size))
        };
        // Cut or extended within a block: that has to be here from now on.
        let edge = (cut % BLOCK_SIZE != 0).then_some(cut / BLOCK_SIZE);
        if let Some(b) = edge {
            self.fetch_missing(path, v, file, b..b + 1)?;
        }
        let save = |change: &dyn Fn(&mut Entry)| {
            file.sync_data()?;
            if let Some(e) = self.shared.cache().get_mut(path) {
                change(e);
            }
            self.shared.save()
        };
        save(&|e| {
            if !e.dirty {
                e.dirty_blocks = Some(BlockSet::new());
            }
            e.dirty = true;
            if let (Some(b), Some(d)) = (edge, e.dirty_blocks.as_mut()) {
                d.insert(b);
            }
        })
        .and_then(|()| file.set_len(size))
        .and_then(|()| save(&|e| e.limit_kept(size)))
        .map_err(io_errno)?;
        Ok(true)
    }

    pub(super) fn write(&self, fh: u64, offset: u64, data: &[u8]) -> Res<u32> {
        let h = self.handle(fh)?;
        if !h.write {
            return Err(libc::EBADF);
        }
        if offset.saturating_add(data.len() as u64) > MAX_FILE_SIZE {
            return Err(libc::EFBIG);
        }
        if !h.complete.load(Ordering::Relaxed) && self.write_in_place(&h, offset, data)? {
            return Ok(data.len() as u32);
        }
        if !h.state.lock().unwrap().dirty {
            self.before_change(&h)?;
        }
        h.file.write_all_at(data, offset).map_err(io_errno)?;
        let mut st = h.state.lock().unwrap();
        self.inodes.lock().unwrap().note_written(h.ino, offset + data.len() as u64);
        st.written = true;
        st.dirty = true;
        st.blocks.insert_range(block_range(offset, data.len() as u64));
        Ok(data.len() as u32)
    }
}
