//! Single-writer enforcement.
//!
//! A *lease* is the exclusive right of one remote session to write one file.
//! While a lease is held the server also holds an `flock(LOCK_EX)` and an OFD
//! write lock (`F_OFD_SETLK`) on the file, so cooperating local programs on
//! the server (which use `flock`/`fcntl` locks) see the file as busy, and a
//! lease is refused if a local program already holds such a lock
//! (see [`crate::locks`]).
//!
//! Leases are bound to a session: they disappear when the connection drops
//! or when they are not renewed within the lease timeout.

use std::{
    collections::HashMap,
    fs::File,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rosefs_proto::{ErrorKind, LeaseId, path::is_within};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    limits::take,
    locks::{FileLock, locked_inodes},
    share::{FsError, Share},
};

pub type SessionId = u64;

struct Lease {
    share: String,
    path: String,
    session: SessionId,
    holder: String,
    expires: Instant,
    /// Every lease has one, on what is at `path`, unless a local program has
    /// replaced the file.
    lock: FileLock,
    /// Counts the open file.
    _slot: OwnedSemaphorePermit,
}

/// Leases of one session. A client keeps those of closed files until they are
/// uploaded, which may be many after copying a directory.
const MAX_PER_SESSION: usize = 4096;

#[derive(Default)]
struct Inner {
    next_id: LeaseId,
    leases: HashMap<LeaseId, Lease>,
    by_path: HashMap<(String, String), LeaseId>,
}

pub struct LeaseManager {
    inner: Mutex<Inner>,
    timeout: Duration,
    /// Files that may be kept open for clients.
    files: Arc<Semaphore>,
}

fn locked_err(holder: &str) -> FsError {
    FsError::new(ErrorKind::Locked, format!("file is being written by {holder}"))
}

impl LeaseManager {
    pub fn new(timeout: Duration, files: Arc<Semaphore>) -> Self {
        LeaseManager { inner: Mutex::new(Inner { next_id: 1, ..Default::default() }), timeout, files }
    }

    /// The lease on `key`, if there is one: that of `session` is renewed, that
    /// of another one is an error.
    fn existing(&self, inner: &mut Inner, key: &(String, String), session: SessionId) -> Result<Option<LeaseId>, FsError> {
        let Some(&id) = inner.by_path.get(key) else { return Ok(None) };
        let lease = inner.leases.get_mut(&id).expect("indexed lease");
        if lease.session == session {
            lease.expires = Instant::now() + self.timeout;
            return Ok(Some(id));
        }
        if lease.expires > Instant::now() {
            return Err(locked_err(&lease.holder));
        }
        Self::remove(inner, id);
        Ok(None)
    }

    /// Acquire (or re-enter) the write lease for `share/path`. `open` opens
    /// the file read-write (only called when a new lock is needed).
    pub fn acquire(
        &self,
        share: &str,
        path: &str,
        open: impl Fn() -> Result<File, FsError>,
        session: SessionId,
        holder: &str,
    ) -> Result<LeaseId, FsError> {
        /// Each time somebody else has replaced the file in the meantime.
        const ATTEMPTS: usize = 10;
        let key = (share.to_string(), path.to_string());
        for _ in 0..ATTEMPTS {
            let slot = {
                let mut inner = self.inner.lock().unwrap();
                if let Some(id) = self.existing(&mut inner, &key, session)? {
                    return Ok(id);
                }
                if inner.leases.values().filter(|l| l.session == session).count() >= MAX_PER_SESSION {
                    return Err(FsError::new(ErrorKind::Busy, "too many files open for writing"));
                }
                take(&self.files, 1, "files open for writing")?
            };
            // Not while others wait for `inner`: the file system may hang.
            let lock = FileLock::try_new(open()?)?;
            let mut inner = self.inner.lock().unwrap();
            // Another request may have been faster.
            if let Some(id) = self.existing(&mut inner, &key, session)? {
                return Ok(id);
            }
            let Some(lock) = lock else { return Err(locked_err("a local program on the server")) };
            drop(inner);
            // Locked is what was opened, which may have been replaced since.
            if !lock.is_on(&open()?) {
                continue;
            }
            let mut inner = self.inner.lock().unwrap();
            let id = inner.next_id;
            inner.next_id += 1;
            let expires = Instant::now() + self.timeout;
            let (share, path) = key.clone();
            inner.leases.insert(id, Lease { share, path, session, holder: holder.to_string(), expires, lock, _slot: slot });
            inner.by_path.insert(key, id);
            return Ok(id);
        }
        Err(locked_err("others all the time"))
    }

    fn remove(inner: &mut Inner, id: LeaseId) {
        if let Some(l) = inner.leases.remove(&id) {
            // After a rename over it the name may belong to another lease.
            let key = (l.share, l.path);
            if inner.by_path.get(&key) == Some(&id) {
                inner.by_path.remove(&key);
            }
        }
    }

    pub fn release(&self, id: LeaseId, session: SessionId) -> Result<(), FsError> {
        let mut inner = self.inner.lock().unwrap();
        match inner.leases.get(&id) {
            Some(l) if l.session == session => {
                Self::remove(&mut inner, id);
                Ok(())
            }
            _ => Err(FsError::new(ErrorKind::Stale, "unknown lease")),
        }
    }

    pub fn release_session(&self, session: SessionId) {
        let mut inner = self.inner.lock().unwrap();
        let ids: Vec<_> = inner.leases.iter().filter(|(_, l)| l.session == session).map(|(id, _)| *id).collect();
        for id in ids {
            Self::remove(&mut inner, id);
        }
    }

    pub fn renew_session(&self, session: SessionId) {
        let expires = Instant::now() + self.timeout;
        let mut inner = self.inner.lock().unwrap();
        for l in inner.leases.values_mut().filter(|l| l.session == session) {
            l.expires = expires;
        }
    }

    pub fn reap_expired(&self) {
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap();
        let ids: Vec<_> = inner.leases.iter().filter(|(_, l)| l.expires <= now).map(|(id, _)| *id).collect();
        for id in ids {
            tracing::warn!(lease = id, "write lease expired");
            Self::remove(&mut inner, id);
        }
    }

    /// Verify that `lease` belongs to `session` and covers `share/path`.
    pub fn check(&self, lease: LeaseId, session: SessionId, share: &str, path: &str) -> Result<(), FsError> {
        let inner = self.inner.lock().unwrap();
        match inner.leases.get(&lease) {
            Some(l) if l.session == session && l.share == share && l.path == path && l.expires > Instant::now() => Ok(()),
            _ => Err(FsError::new(ErrorKind::Stale, "write lease is no longer valid")),
        }
    }

    /// Fail with `Locked` if a session other than `session` holds a lease on
    /// `path` or anything below it (used for writes, unlink, rename, rmdir).
    pub fn ensure_not_leased_by_others(&self, share: &str, path: &str, session: SessionId) -> Result<(), FsError> {
        let now = Instant::now();
        let inner = self.inner.lock().unwrap();
        for l in inner.leases.values() {
            if l.share == share && l.session != session && l.expires > now && is_within(&l.path, path) {
                return Err(locked_err(&l.holder));
            }
        }
        Ok(())
    }

    /// Whether the lock on `file` (at `share/path`) is the one of a lease of
    /// `session`, not that of a local program. The path may be a
    /// different file by now.
    pub fn holds_lock(&self, share: &str, path: &str, session: SessionId, file: &File) -> bool {
        let inner = self.inner.lock().unwrap();
        inner
            .leases
            .values()
            .any(|l| l.session == session && l.share == share && l.path == path && l.lock.is_on(file))
    }

    /// Whether somebody but `session` holds a lease on `path` or anything below
    /// it: also through another process or another share with the same files.
    pub fn leased_elsewhere(&self, share: &Share, path: &str, session: SessionId) -> Result<bool, FsError> {
        let Ok(locks) = std::fs::read_to_string("/proc/locks") else { return Ok(false) };
        let mut inodes = locked_inodes(&locks);
        for lease in self.inner.lock().unwrap().leases.values().filter(|l| l.session == session) {
            if let Some(inode) = lease.lock.inode() {
                inodes.remove(&inode);
            }
        }
        Ok(!inodes.is_empty() && share.any_locked(path, &inodes)?)
    }

    /// Drop the leases of `session` on a file it has removed: they must not
    /// apply to a new file of the same name.
    pub fn forget_path(&self, share: &str, path: &str, session: SessionId) {
        let mut inner = self.inner.lock().unwrap();
        let gone = |l: &Lease| l.session == session && l.share == share && l.path == path;
        let ids: Vec<_> = inner.leases.iter().filter(|(_, l)| gone(l)).map(|(id, _)| *id).collect();
        for id in ids {
            Self::remove(&mut inner, id);
        }
    }

    /// An upload has replaced the file by the one that has `lock`.
    pub fn replace_lock(&self, lease: LeaseId, lock: FileLock) {
        if let Some(l) = self.inner.lock().unwrap().leases.get_mut(&lease) {
            l.lock = lock;
        }
    }

    /// Keep leases attached to their files when `from` is renamed to `to`.
    pub fn rename(&self, share: &str, from: &str, to: &str) {
        let mut inner = self.inner.lock().unwrap();
        let ids: Vec<_> = inner
            .leases
            .iter()
            .filter(|(_, l)| l.share == share && is_within(&l.path, from))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            let l = inner.leases.get_mut(&id).unwrap();
            let old = (l.share.clone(), l.path.clone());
            l.path = rosefs_proto::path::rebase(&l.path, from, to);
            let new = (l.share.clone(), l.path.clone());
            inner.by_path.remove(&old);
            inner.by_path.insert(new, id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> LeaseManager {
        LeaseManager::new(Duration::from_secs(60), Arc::new(Semaphore::new(10)))
    }

    #[test]
    fn single_writer() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.txt");
        std::fs::write(&f, b"x").unwrap();
        let m = manager();

        let open = || Ok(std::fs::OpenOptions::new().read(true).write(true).open(&f).unwrap());
        let l1 = m.acquire("s", "a.txt", open, 1, "client-1").unwrap();
        // Re-entrant for the same session.
        assert_eq!(m.acquire("s", "a.txt", open, 1, "client-1").unwrap(), l1);
        // Other session is refused.
        let err = m.acquire("s", "a.txt", open, 2, "client-2").unwrap_err();
        assert_eq!(err.kind, ErrorKind::Locked);
        assert!(m.ensure_not_leased_by_others("s", "", 2).is_err());
        assert!(m.ensure_not_leased_by_others("s", "", 1).is_ok());
        // A local program trying to lock sees the file busy.
        assert!(FileLock::try_new(open().unwrap()).unwrap().is_none());

        m.release(l1, 1).unwrap();
        assert!(FileLock::try_new(open().unwrap()).unwrap().is_some());
        m.acquire("s", "a.txt", open, 2, "client-2").unwrap();
        m.release_session(2);
        assert!(m.ensure_not_leased_by_others("s", "a.txt", 3).is_ok());
    }

    #[test]
    fn local_lock_blocks_lease() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("b.txt");
        std::fs::write(&f, b"x").unwrap();
        let local = File::open(&f).unwrap();
        assert!(crate::locks::flock(&local, libc::LOCK_EX).unwrap());
        let m = manager();
        let open = || Ok(std::fs::OpenOptions::new().read(true).write(true).open(&f).unwrap());
        assert_eq!(m.acquire("s", "b.txt", open, 1, "c").unwrap_err().kind, ErrorKind::Locked);
    }

    #[test]
    fn own_lock_is_recognized() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a");
        std::fs::write(&f, b"x").unwrap();
        let m = manager();
        let open = || Ok(std::fs::OpenOptions::new().read(true).write(true).open(&f).unwrap());
        let id = m.acquire("s", "a", open, 1, "c").unwrap();
        assert!(m.holds_lock("s", "a", 1, &open().unwrap()));
        assert!(!m.holds_lock("s", "a", 2, &open().unwrap()));
        assert!(!m.holds_lock("s", "b", 1, &open().unwrap()));
        assert!(!m.holds_lock("other", "a", 1, &open().unwrap()));

        // A local program replaced the file: our lock is on the old one.
        std::fs::write(dir.path().join("new"), b"y").unwrap();
        std::fs::rename(dir.path().join("new"), &f).unwrap();
        assert!(!m.holds_lock("s", "a", 1, &open().unwrap()));

        m.forget_path("s", "a", 2);
        m.check(id, 1, "s", "a").unwrap();
        m.forget_path("s", "a", 1);
        assert!(m.check(id, 1, "s", "a").is_err());
        assert_ne!(m.acquire("s", "a", open, 2, "c2").unwrap(), id);
    }

    #[test]
    fn releasing_a_replaced_files_lease() {
        let dir = tempfile::tempdir().unwrap();
        let (from, to) = (dir.path().join("from"), dir.path().join("to"));
        std::fs::write(&from, b"x").unwrap();
        std::fs::write(&to, b"y").unwrap();
        let m = manager();
        let open = |p: &std::path::Path| Ok(std::fs::OpenOptions::new().read(true).write(true).open(p).unwrap());
        let a = m.acquire("s", "from", || open(&from), 1, "c").unwrap();
        let b = m.acquire("s", "to", || open(&to), 1, "c").unwrap();
        std::fs::rename(&from, &to).unwrap();
        m.rename("s", "from", "to");
        m.release(b, 1).unwrap();
        assert_eq!(m.acquire("s", "to", || open(&to), 1, "c").unwrap(), a);
    }

    #[test]
    fn rename_moves_lease() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("d")).unwrap();
        let f = dir.path().join("d/x");
        std::fs::write(&f, b"x").unwrap();
        let m = manager();
        let open = || Ok(std::fs::OpenOptions::new().read(true).write(true).open(&f).unwrap());
        let id = m.acquire("s", "d/x", open, 1, "c").unwrap();
        m.rename("s", "d", "e");
        m.check(id, 1, "s", "e/x").unwrap();
        assert!(m.check(id, 1, "s", "d/x").is_err());
    }

    /// Shares may overlap: the same file has two names then.
    #[test]
    fn lease_of_another_share_counts() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/x"), b"").unwrap();
        let (outer, inner) = (Share::new("o", dir.path(), false).unwrap(), Share::new("i", &dir.path().join("sub"), false).unwrap());
        let m = manager();
        m.acquire("i", "x", || Ok(inner.locate("x")?.open_rw()?), 1, "c").unwrap();
        assert!(m.leased_elsewhere(&outer, "sub/x", 2).unwrap());
        assert!(m.leased_elsewhere(&outer, "sub", 2).unwrap());
        assert!(!m.leased_elsewhere(&inner, "x", 1).unwrap());
    }
}
