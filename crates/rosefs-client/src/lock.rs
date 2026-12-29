//! Lock of a cache directory: only one client may work with a cache.
//!
//! After an unmount the client goes on uploading for a while, although for
//! systemd the mount unit has stopped by then. If the share is mounted again
//! meanwhile, two clients would write the same journal. So the new one waits for
//! the `lock` file, and holds `lock.next` while it does: that tells the old one
//! ([`CacheLock::wanted`]) to stop and leave the rest of the queue to its
//! successor. Both are `flock`s, a killed client leaves nothing behind.

use std::{
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// How long a new client waits for the last one.
pub const WAIT: Duration = Duration::from_secs(10);
/// The same if that one is still mounted, as far as we know: it may be about to
/// notice that it was unmounted.
const WAIT_MOUNTED: Duration = Duration::from_secs(2);

pub struct CacheLock {
    lock: File,
    next: PathBuf,
}

fn open(path: &Path) -> io::Result<File> {
    File::options().read(true).write(true).create(true).truncate(false).open(path)
}

/// `false`: somebody else has it.
fn try_lock(file: &File) -> io::Result<bool> {
    // SAFETY: valid fd.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let e = io::Error::last_os_error();
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(false),
        _ => Err(e),
    }
}

impl CacheLock {
    /// Lock the cache in `dir` for the mount at `mountpoint`.
    pub fn acquire(dir: &Path, mountpoint: &Path) -> io::Result<CacheLock> {
        fs::create_dir_all(dir)?;
        let mut lock = CacheLock { lock: open(&dir.join("lock"))?, next: dir.join("lock.next") };
        let next = open(&lock.next)?;
        let start = Instant::now();
        let mut first = false;
        while !try_lock(&lock.lock)? {
            // Fails for a moment if the owner just looks whether we are here.
            first = first || try_lock(&next)?;
            let mut owner = String::new();
            lock.lock.rewind()?;
            lock.lock.read_to_string(&mut owner)?;
            if start.elapsed() > if owner.is_empty() { WAIT } else { WAIT_MOUNTED } {
                let owner = if owner.is_empty() { "a client that is finishing".into() } else { format!("the mount at {owner}") };
                return Err(io::Error::new(
                    io::ErrorKind::ResourceBusy,
                    format!("in use by {owner}; another mount of the same share needs its own `cache_dir`"),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        lock.set_owner(&mountpoint.to_string_lossy())?;
        Ok(lock)
    }

    /// Who uses the cache, for error messages.
    fn set_owner(&mut self, owner: &str) -> io::Result<()> {
        self.lock.set_len(0)?;
        self.lock.rewind()?;
        self.lock.write_all(owner.as_bytes())
    }

    /// The share is no longer mounted, the lock will be released soon.
    pub fn finishing(&mut self) {
        if let Err(e) = self.set_owner("") {
            tracing::warn!("cache lock: {e}");
        }
    }

    /// Whether another client waits for the cache.
    pub fn wanted(&self) -> bool {
        open(&self.next).is_ok_and(|f| matches!(try_lock(&f), Ok(false)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successor_waits_and_is_noticed() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("cache");
        let mut old = CacheLock::acquire(&d, Path::new("/mnt/a")).unwrap();
        assert!(!old.wanted());
        let err = CacheLock::acquire(&d, Path::new("/mnt/b")).err().unwrap().to_string();
        assert!(err.contains("/mnt/a"), "{err}");
        assert!(!old.wanted(), "nobody waits any more");

        old.finishing();
        let new = std::thread::spawn({
            let d = d.clone();
            move || CacheLock::acquire(&d, Path::new("/mnt/b")).unwrap()
        });
        while !old.wanted() {
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(old);
        let new = new.join().unwrap();
        assert!(!new.wanted());
        assert_eq!(fs::read_to_string(d.join("lock")).unwrap(), "/mnt/b");
    }
}
