//! Open files: their handles, what becomes of these when the file is removed or
//! replaced, and closing.

use std::{
    os::unix::fs::MetadataExt,
    fs::{self, File, FileTimes},
    sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU16, Ordering}},
    time::{Duration, Instant},
};

use rosefs_proto::{Attr, LeaseId, Version, path::is_within};

use crate::{blocks::BlockSet, sync::Writer, cache::{Cache, JournalOp}};
use super::{Inner, Res, io_errno, content::{Lease, Opened}};

/// How long to wait for the end of a `release`, which syncs the file.
const CLOSING_PATIENCE: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct HandleState {
    /// Local data differs from the server (writes, O_TRUNC, ftruncate).
    pub(super) dirty: bool,
    /// Data was written since the last queueing. FLUSH (sent on *every*
    /// close of a duplicated fd) only queues then; truncate-only changes wait
    /// for RELEASE so that e.g. `> file` redirections don't publish an empty file.
    pub(super) written: bool,
    /// Blocks written through this handle since the last queueing.
    pub(super) blocks: BlockSet,
    /// End of the last read, to detect sequential reads (read-ahead).
    pub(super) last_end: u64,
}

pub(super) struct Handle {
    pub(super) ino: u64,
    pub(super) path: Mutex<String>,
    pub(super) file: File,
    pub(super) write: bool,
    /// Server version this handle reads (for fetching missing blocks).
    pub(super) version: Option<Version>,
    /// The local file holds all data: no block checks needed.
    pub(super) complete: AtomicBool,
    /// The file was removed or replaced while open: `path` is not ours any
    /// more, further changes are not uploaded (see `Inner::detach_handles`).
    detached: AtomicBool,
    /// The program has closed it, `Inner::release` is under way.
    pub(super) closing: AtomicBool,
    /// Permission bits, only maintained once `detached`.
    pub(super) perm: AtomicU16,
    /// Blocks the local file held when it was `detached` (unless `complete`).
    /// The others cannot be fetched any more.
    kept: Mutex<BlockSet>,
    pub(super) state: Mutex<HandleState>,
    /// Held while changes are being queued: who closes the file meanwhile must
    /// find them in the queue afterwards. Taken before all others.
    queueing: Mutex<()>,
}

impl Handle {
    pub(super) fn path(&self) -> String {
        self.path.lock().unwrap().clone()
    }

    /// Whether the local file has `blocks`, once `detached` (else `None`: ask
    /// the cache).
    pub(super) fn holds(&self, blocks: std::ops::Range<u64>) -> Option<bool> {
        self.detached
            .load(Ordering::Acquire)
            .then(|| self.complete.load(Ordering::Relaxed) || self.kept.lock().unwrap().covers(blocks))
    }

    pub(super) fn is_at(&self, path: &str) -> bool {
        !self.detached.load(Ordering::Relaxed) && *self.path.lock().unwrap() == path
    }
}

/// What was known of a file when it was removed or replaced.
pub(super) struct LastState {
    attr: Attr,
    /// Identity (device, inode) of the local file.
    file: Option<(u64, u64)>,
    complete: bool,
    present: BlockSet,
}

impl LastState {
    pub(super) fn of(cache: &Cache, path: &str) -> Option<Self> {
        let e = cache.get(path)?;
        Some(LastState {
            attr: cache.effective_attr(path)?,
            file: fs::metadata(cache.data_path(path)).ok().map(|m| (m.dev(), m.ino())),
            complete: e.has_data,
            present: e.blocks_here(cache.effective_attr(path)?.size),
        })
    }
}

impl Inner {
    pub(super) fn handle(&self, fh: u64) -> Res<Arc<Handle>> {
        self.handles.lock().unwrap().get(&fh).cloned().ok_or(libc::EBADF)
    }

    /// Fail with EBUSY if a different process writes `path` (or below) here. If
    /// that has closed the file already, wait until we have noticed: `close`
    /// does not wait for it, and the next command of a script must not fail.
    pub(super) fn check_sharing(&self, path: &str, tgid: u32) -> Res<()> {
        let deadline = Instant::now() + CLOSING_PATIENCE;
        let mut writers = self.shared.writers.lock().unwrap();
        loop {
            let Some((p, w)) = writers.iter().find(|(p, w)| is_within(p, path) && w.tgid != tgid) else { return Ok(()) };
            let closing = self.handles.lock().unwrap().values().filter(|h| h.write && h.is_at(p)).all(|h| h.closing.load(Ordering::Acquire));
            let left = deadline.saturating_duration_since(Instant::now());
            if !closing || left.is_zero() {
                tracing::info!(path, writer = w.tgid, requester = tgid, "sharing violation: file is open for writing");
                return Err(libc::EBUSY);
            }
            writers = self.writer_gone.wait_timeout(writers, left).unwrap().0;
        }
    }

    pub(super) fn add_handle(&self, ino: u64, path: &str, opened: Opened, write: bool, dirty: bool) -> u64 {
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        let h = Handle {
            ino,
            path: Mutex::new(path.to_string()),
            file: opened.file,
            write,
            version: opened.version,
            complete: AtomicBool::new(opened.complete),
            detached: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            perm: AtomicU16::new(0),
            kept: Mutex::default(),
            state: Mutex::new(HandleState { dirty, ..Default::default() }),
            queueing: Mutex::default(),
        };
        self.handles.lock().unwrap().insert(fh, Arc::new(h));
        *self.shared.open_files.lock().unwrap().entry(path.to_string()).or_insert(0) += 1;
        fh
    }

    pub(super) fn register_writer(&self, path: &str, tgid: u32, lease: Option<Lease>) {
        let mut writers = self.shared.writers.lock().unwrap();
        let w = writers.entry(path.to_string()).or_insert(Writer { tgid, handles: 0, lease: None });
        w.handles += 1;
        if lease.is_some() {
            w.lease = lease;
        }
    }

    /// The file at `path` (or the tree below it) was removed or replaced:
    /// open handles keep their data but no longer stand for that path, which
    /// may be a new file by now. `last` is the state the file had; from now
    /// on its local file stands for it (see `detached_attr`). Returns the
    /// leases to release. The caller holds `naming`.
    pub(super) fn detach_handles(&self, path: &str, last: Option<LastState>) -> Vec<LeaseId> {
        for h in self.handles.lock().unwrap().values() {
            if is_within(&h.path(), path) && !h.detached.load(Ordering::Relaxed) {
                if let Some(last) = &last {
                    h.perm.store(last.attr.perm, Ordering::Relaxed);
                    let _ = h.file.set_times(FileTimes::new().set_modified(last.attr.mtime.to_system_time()));
                    if h.file.metadata().is_ok_and(|m| Some((m.dev(), m.ino())) == last.file) {
                        *h.kept.lock().unwrap() = last.present.clone();
                        h.complete.fetch_or(last.complete, Ordering::Relaxed);
                    }
                }
                h.detached.store(true, Ordering::Release);
            }
        }
        self.shared.open_files.lock().unwrap().retain(|p, _| !is_within(p, path));
        let mut leases = Vec::new();
        self.shared.writers.lock().unwrap().retain(|p, w| {
            let gone = is_within(p, path);
            if gone {
                leases.extend(w.lease);
            }
            !gone
        });
        self.writer_gone.notify_all();
        self.shared.held_leases.lock().unwrap().retain(|p, l| {
            let gone = is_within(p, path);
            if gone {
                leases.push(*l);
            }
            !gone
        });
        let generation = self.shared.remote.generation();
        leases.into_iter().filter(|(_, g)| *g == generation).map(|(l, _)| l).collect()
    }

    /// Open handles of a file that was removed or replaced.
    pub(super) fn detached_handles(&self, ino: u64) -> Vec<Arc<Handle>> {
        let handles = self.handles.lock().unwrap();
        handles.values().filter(|h| h.ino == ino && h.detached.load(Ordering::Relaxed)).cloned().collect()
    }

    pub(super) fn release_leases(&self, leases: Vec<LeaseId>) {
        for l in leases {
            let _ = self.shared.remote.release_lease(l);
        }
    }

    /// The local copy is about to differ from the server's version. If the saved
    /// state calls it a clean copy of that, this has to be corrected first: a
    /// changed file would be taken for the server's version after a crash. If it
    /// does not know the content yet, it has to: else the change would be lost.
    pub(super) fn before_change(&self, h: &Handle) -> Res<()> {
        let claimed = {
            let _naming = self.naming.lock().unwrap();
            if h.detached.load(Ordering::Relaxed) {
                return Ok(());
            }
            let path = h.path();
            let mut cache = self.shared.cache();
            let Some(e) = cache.get_mut(&path) else { return Ok(()) };
            // Only the saved state says what the notes on written blocks are for.
            let incomplete = e.is_incomplete();
            if std::mem::replace(&mut e.dirty, true) {
                return Ok(());
            }
            let claimed = incomplete || cache.is_claimed(&path);
            if !claimed {
                cache.append().map_err(io_errno)?;
            }
            claimed
        };
        if claimed { self.shared.save().map_err(io_errno) } else { Ok(()) }
    }

    /// Queue a handle's changes for upload. With `only_if_written`,
    /// truncate-only changes are left for later.
    pub(super) fn queue_handle(&self, h: &Handle, only_if_written: bool) {
        let _queueing = h.queueing.lock().unwrap();
        let blocks = {
            let mut st = h.state.lock().unwrap();
            if !st.dirty || (only_if_written && !st.written) {
                return;
            }
            st.dirty = false;
            st.written = false;
            std::mem::take(&mut st.blocks)
        };
        // The data must be on disk before the journal says "upload it": after
        // a power loss an empty or partial file would replace the good version
        // on the server.
        if let Err(e) = h.file.sync_data() {
            tracing::error!(path = h.path(), "syncing cached data: {e}");
        }
        let naming = self.naming.lock().unwrap();
        if h.detached.load(Ordering::Relaxed) {
            return;
        }
        let path = h.path();
        let mut cache = self.shared.cache();
        let Some(e) = cache.get_mut(&path) else {
            tracing::error!(path, "a changed file is unknown to the cache, its changes are lost");
            return;
        };
        e.dirty = true;
        if let Some(d) = e.dirty_blocks.as_mut() {
            d.union(&blocks);
        }
        tracing::debug!(path, "change queued for upload");
        self.shared.enqueue(&mut cache, JournalOp::Put { path });
        drop(cache);
        drop(naming);
        if let Err(e) = self.shared.save() {
            tracing::error!("saving cache state: {e}");
        }
    }

    /// The file is synced: have the state say which blocks were written.
    pub(super) fn save_written(&self, h: &Handle) -> std::io::Result<()> {
        if h.write && !h.complete.load(Ordering::Relaxed) {
            let _naming = self.naming.lock().unwrap();
            if !h.detached.load(Ordering::Relaxed) {
                if let Some(d) = self.shared.cache().get_mut(&h.path()).and_then(|e| e.dirty_blocks.as_mut()) {
                    d.union(&h.state.lock().unwrap().blocks);
                }
            }
        }
        self.shared.save()
    }

    pub(super) fn release(&self, fh: u64) {
        let Ok(h) = self.handle(fh) else { return };
        self.queue_handle(&h, false);
        if h.write && !self.handles.lock().unwrap().iter().any(|(n, o)| *n != fh && o.write && o.ino == h.ino) {
            if let Ok(md) = h.file.metadata() {
                self.shared.cache().forget_written(md.ino());
            }
        }
        // Nobody may rename or replace the file while it is being closed.
        let naming = self.naming.lock().unwrap();
        self.handles.lock().unwrap().remove(&fh);
        if h.detached.load(Ordering::Relaxed) {
            return;
        }
        let path = h.path();
        let mut unused = None;
        {
            let mut open = self.shared.open_files.lock().unwrap();
            if let Some(n) = open.get_mut(&path) {
                *n -= 1;
                if *n == 0 {
                    open.remove(&path);
                }
            }
        }
        if h.write {
            let mut writers = self.shared.writers.lock().unwrap();
            let last = writers.get_mut(&path).map(|w| {
                w.handles = w.handles.saturating_sub(1);
                w.handles == 0
            });
            if last == Some(true) {
                let lease = writers.remove(&path).and_then(|w| w.lease);
                drop(writers);
                self.writer_gone.notify_all();
                if let Some(e) = self.shared.cache().get_mut(&path) {
                    e.writing = false;
                }
                if let Some((l, generation)) = lease {
                    if self.shared.cache().has_pending_put(&path) {
                        // The uploader releases it once the upload is done.
                        self.shared.held_leases.lock().unwrap().insert(path.clone(), (l, generation));
                    } else if generation == self.shared.remote.generation() {
                        unused = Some(l);
                    }
                }
                self.shared.kick();
            }
        }
        drop(naming);
        self.release_leases(unused.into_iter().collect());
        self.enforce_limit();
    }
}
