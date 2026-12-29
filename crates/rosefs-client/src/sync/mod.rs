//! Background synchronization: the upload queue, delta write-back, conflict
//! resolution, reconnects and server change notifications.
//!
//! The offline journal is also the upload queue: closing a modified file
//! only queues a [`JournalOp::Put`]; the uploader thread applies queued ops
//! in order whenever the server is reachable. While an op involving a path
//! is queued, that path is served from the cache only (the server does not
//! reflect the change yet), and namespace changes touching it are queued
//! behind it instead of being sent directly, which keeps their order.
//!
//! Locking (always in this order, never the other way round):
//! 1. [`RangeLocks`] — an op on paths P waits for in-flight ops whose paths
//!    overlap P (one contains the other). Namespace changes and queued ops
//!    hold it while they run; it is never nested.
//! 2. [`PathLocks`] — per-file mutex for content: opening, fetching
//!    blocks, truncating and uploading a file.
//! 3. `Shared::cache`, and the small maps next to it — held briefly, never
//!    across network round trips.

mod attributes;
mod background;
mod conflict;
mod locks;
mod queue;
mod objects;
mod upload;

use std::{
    io,
    collections::{HashMap, HashSet},
    sync::{Condvar, Mutex, MutexGuard, OnceLock, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime},
};

use rosefs_proto::{ErrorKind, LeaseId};

use crate::{
    cache::{Cache, EvictStats, JournalOp},
    config::{ConflictPolicy, MountSpec},
    remote::{Remote, RemoteError},
};

pub use attributes::set_attr;
pub use background::{Background, spawn_background, sync_content, sync_fetched, try_connect};
pub use conflict::{conflict_name, resolve_conflict};
pub use locks::{PathGuard, PathLocks, RangeGuard, RangeLocks};
pub use queue::process_queue;
pub use upload::{plan_upload, writeback};

/// The process currently writing a file through this mount.
pub struct Writer {
    pub tgid: u32,
    pub handles: u32,
    /// Lease id and the connection generation it belongs to.
    pub lease: Option<(LeaseId, u64)>,
}

/// Kernel cache invalidation, provided by the FUSE layer.
pub trait KernelInvalidator: Send + Sync {
    fn changed(&self, paths: &[String]);
    fn all(&self);
    /// `len` bytes at `offset` of inode `ino` are not what the kernel has.
    fn content(&self, ino: u64, offset: u64, len: u64);
}

#[derive(Default, Clone)]
pub struct SyncStatus {
    pub uploads: u64,
    pub last_upload: Option<SystemTime>,
    /// (path, message, when) of the last op that failed for good.
    pub last_error: Option<(String, String, SystemTime)>,
    pub conflicts: u64,
}

pub struct Shared {
    pub remote: Remote,
    pub cache: Mutex<Cache>,
    pub policy: ConflictPolicy,
    pub client_name: String,
    pub metadata_ttl: Duration,
    pub reconnect: Duration,
    pub shutdown: AtomicBool,
    pub ranges: RangeLocks,
    pub locks: PathLocks,
    /// Signalled (with `cache`) whenever the queue changes or we reconnect.
    pub queue_cv: Condvar,
    /// Processes writing files through this mount (single-writer rule).
    pub writers: Mutex<HashMap<String, Writer>>,
    /// Leases of closed files kept until their queued upload is done.
    pub held_leases: Mutex<HashMap<String, (LeaseId, u64)>>,
    /// Open handles per path (never evicted).
    pub open_files: Mutex<HashMap<String, u32>>,
    /// Files being opened, not in `open_files` yet (never evicted).
    opening: Mutex<HashMap<String, u32>>,
    pub status: Mutex<SyncStatus>,
    pub invalidator: OnceLock<Box<dyn KernelInvalidator>>,
    /// Held while the state log is synced: whoever waits for it will find that
    /// done for its own changes, too.
    syncing: Mutex<()>,
    /// Queue processing paused until this instant after a pass without progress.
    retry_at: Mutex<Option<Instant>>,
    /// Queued ops that have failed for a reason that may pass.
    failing: Mutex<HashMap<JournalOp, Failing>>,
}

/// See [`Shared::start_opening`].
pub struct Opening<'a> {
    shared: &'a Shared,
    path: String,
}

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        let mut opening = self.shared.opening.lock().unwrap();
        if let Some(n) = opening.get_mut(&self.path) {
            *n -= 1;
            if *n == 0 {
                opening.remove(&self.path);
            }
        }
    }
}

struct Failing {
    attempts: u32,
    retry_at: Instant,
}

/// Longest pause between two attempts to apply an op that fails. Each may send
/// a large file for nothing.
const MAX_RETRY_PAUSE: Duration = Duration::from_secs(300);

impl Shared {
    pub fn new(spec: &MountSpec, remote: Remote, mut cache: Cache) -> Self {
        cache.note_queued_as_sent();
        // Before a local copy may change.
        if let Err(e) = cache.save() {
            tracing::error!("saving cache state: {e}");
        }
        Shared {
            remote,
            cache: Mutex::new(cache),
            policy: spec.conflict_policy,
            client_name: spec.client_name.clone(),
            metadata_ttl: spec.metadata_ttl,
            reconnect: spec.reconnect,
            shutdown: AtomicBool::new(false),
            ranges: RangeLocks::default(),
            locks: PathLocks::default(),
            queue_cv: Condvar::new(),
            writers: Mutex::default(),
            held_leases: Mutex::default(),
            open_files: Mutex::default(),
            opening: Mutex::default(),
            status: Mutex::default(),
            invalidator: OnceLock::new(),
            syncing: Mutex::default(),
            retry_at: Mutex::new(None),
            failing: Mutex::default(),
        }
    }

    pub fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap()
    }

    /// [`Cache::save`] without keeping the cache locked while waiting for the
    /// disk. The caller must not hold it.
    pub fn save(&self) -> io::Result<()> {
        let n = {
            let mut cache = self.cache();
            cache.append()?;
            match cache.pending_sync() {
                Some((n, _)) => n,
                None => return Ok(()),
            }
        };
        let _syncing = self.syncing.lock().unwrap();
        let (n, file) = match self.cache().pending_sync_since(n) {
            Some(pending) => pending,
            None => return Ok(()),
        };
        let result = file.sync_data();
        let mut cache = self.cache();
        match result {
            Ok(()) => {
                cache.mark_synced(n);
                Ok(())
            }
            Err(e) => cache.sync_failed(e),
        }
    }

    /// How long cached metadata may be used without asking the server. With
    /// change notifications, the server tells us about changes anyway.
    pub fn effective_ttl(&self) -> Duration {
        if self.remote.notifications_active() { self.metadata_ttl.max(Duration::from_secs(30)) } else { self.metadata_ttl }
    }

    /// `path` (or the tree below it) is removed or moved away locally: also
    /// remove what an unconfirmed upload may have left there on the server.
    /// Other versions are not touched.
    pub fn enqueue_own_removal(&self, cache: &mut Cache, path: &str) {
        for (p, sent) in cache.take_sent(path) {
            for (size, mtime) in sent {
                self.enqueue(cache, JournalOp::unlink_own(&p, size, mtime));
            }
        }
    }

    /// Queue an op and wake the uploader.
    pub fn enqueue(&self, cache: &mut Cache, op: JournalOp) {
        cache.push_op(op);
        *self.retry_at.lock().unwrap() = None;
        self.queue_cv.notify_all();
    }

    /// Try everything that is queued now. The caller must not hold the cache.
    pub fn kick(&self) {
        for f in self.failing.lock().unwrap().values_mut() {
            f.retry_at = Instant::now();
        }
        *self.retry_at.lock().unwrap() = None;
        self.queue_cv.notify_all();
    }

    /// Keep the content of `path` in the cache while it is being opened.
    pub fn start_opening(&self, path: &str) -> Opening<'_> {
        *self.opening.lock().unwrap().entry(path.to_string()).or_insert(0) += 1;
        Opening { shared: self, path: path.to_string() }
    }

    /// Drop clean contents with `evict`, which gets the files that must stay:
    /// see [`Cache::evict`].
    pub fn evict(&self, evict: impl FnOnce(&mut Cache, &HashSet<String>) -> EvictStats) -> EvictStats {
        // Locked first: whoever starts to open a file later finds it as we leave it.
        let mut cache = self.cache();
        let mut pinned: HashSet<String> = self.open_files.lock().unwrap().keys().cloned().collect();
        pinned.extend(self.opening.lock().unwrap().keys().cloned());
        evict(&mut cache, &pinned)
    }

    /// Queued ops that have failed and are not to be tried yet.
    fn pausing_ops(&self) -> HashSet<JournalOp> {
        if self.failing.lock().unwrap().is_empty() {
            return HashSet::new();
        }
        // Never hold both: others lock them in the other order.
        let queued: HashSet<JournalOp> = self.cache().journal().iter().cloned().collect();
        let mut failing = self.failing.lock().unwrap();
        failing.retain(|op, _| queued.contains(op));
        let now = Instant::now();
        failing.iter().filter(|(_, f)| f.retry_at > now).map(|(op, _)| op.clone()).collect()
    }

    /// `op` has failed, but may succeed later. Returns when to try again.
    fn note_failure(&self, op: &JournalOp) -> Duration {
        let mut failing = self.failing.lock().unwrap();
        let attempts = failing.get(op).map_or(0, |f| f.attempts) + 1;
        let pause = Duration::from_secs(1 << attempts.min(16)).min(MAX_RETRY_PAUSE);
        failing.insert(op.clone(), Failing { attempts, retry_at: Instant::now() + pause });
        pause
    }

    /// `op` has been applied. If it had failed before, that is over.
    fn forget_failure(&self, op: &JournalOp, path: &str) {
        if self.failing.lock().unwrap().remove(op).is_some() {
            self.status.lock().unwrap().last_error.take_if(|(p, ..)| p == path);
        }
    }

    fn record_error(&self, path: &str, msg: String) {
        self.status.lock().unwrap().last_error = Some((path.to_string(), msg, SystemTime::now()));
    }

    /// Wait until no upload of `path` is queued (or we are offline, or
    /// `timeout` passed). Returns whether the upload is done.
    pub fn wait_uploaded(&self, path: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut cache = self.cache();
        loop {
            if !cache.has_pending_put(path) {
                return true;
            }
            let now = Instant::now();
            if !self.remote.is_online() || now >= deadline {
                return false;
            }
            cache = self.queue_cv.wait_timeout(cache, (deadline - now).min(Duration::from_millis(200))).unwrap().0;
        }
    }

    /// Wait until the whole queue is applied (`rosefs sync`).
    pub fn wait_drained(&self, timeout: Duration) -> usize {
        self.wait_drained_unless(timeout, || false)
    }

    /// [`Self::wait_drained`] that ends early once `stop` says so.
    pub fn wait_drained_unless(&self, timeout: Duration, stop: impl Fn() -> bool) -> usize {
        self.kick();
        let deadline = Instant::now() + timeout;
        let mut cache = self.cache();
        loop {
            let n = cache.journal().len();
            let now = Instant::now();
            if n == 0 || !self.remote.is_online() || now >= deadline || stop() {
                return n;
            }
            cache = self.queue_cv.wait_timeout(cache, (deadline - now).min(Duration::from_millis(200))).unwrap().0;
        }
    }
}

fn io_err(e: impl std::fmt::Display) -> RemoteError {
    RemoteError::Server(ErrorKind::Io, format!("local cache: {e}"))
}

#[cfg(test)]
mod tests;
