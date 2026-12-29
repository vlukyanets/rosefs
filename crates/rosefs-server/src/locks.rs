//! Advisory locks: how `rosefsd` tells local programs, and other `rosefsd`
//! processes, that a file is being written, and learns the same from them.

use std::{collections::HashSet, fs::File, io, os::fd::AsRawFd, os::unix::fs::MetadataExt};

/// Change the `flock` on `file` without waiting. `false`: somebody else holds
/// a conflicting one.
pub fn flock(file: &File, operation: libc::c_int) -> io::Result<bool> {
    loop {
        // SAFETY: valid fd.
        if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } == 0 {
            return Ok(true);
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::WouldBlock => return Ok(false),
            io::ErrorKind::Interrupted => {}
            _ => return Err(e),
        }
    }
}

/// Whether somebody holds an `flock` for writing on `file`.
pub fn flocked(file: &File) -> bool {
    matches!(flock(file, libc::LOCK_SH), Ok(false))
}

/// An open file with both kinds of exclusive lock (`flock` and an OFD write
/// lock), so that programs that use either see it as busy. They end when it is
/// dropped, unless the file was duplicated.
pub struct FileLock(File);

impl FileLock {
    /// `None` if somebody else holds a conflicting lock. `file` must be open for writing.
    pub fn try_new(file: File) -> io::Result<Option<FileLock>> {
        if !flock(&file, libc::LOCK_EX)? {
            return Ok(None);
        }
        // SAFETY: an all-zero `flock` is valid.
        let mut whole: libc::flock = unsafe { std::mem::zeroed() };
        whole.l_type = libc::F_WRLCK as _;
        whole.l_whence = libc::SEEK_SET as _;
        // SAFETY: valid fd and pointer.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &whole) } != 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::EAGAIN | libc::EACCES) => Ok(None),
                _ => Err(e),
            };
        }
        Ok(Some(FileLock(file)))
    }

    /// Whether `file` is the locked one.
    pub fn is_on(&self, file: &File) -> bool {
        match (self.0.metadata(), file.metadata()) {
            (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
            _ => false,
        }
    }

    pub fn inode(&self) -> Option<u64> {
        self.0.metadata().ok().map(|m| m.ino())
    }
}

/// Inode numbers of the files that some `rosefsd` holds a [`FileLock`] on,
/// according to `/proc/locks`.
pub fn locked_inodes(proc_locks: &str) -> HashSet<u64> {
    let locked = |kind: &str| -> HashSet<u64> {
        proc_locks
            .lines()
            .filter_map(|line| {
                // "1: FLOCK  ADVISORY  WRITE 4711 fd:01:1234 0 EOF"
                let fields: Vec<_> = line.split_whitespace().collect();
                let [_, k, _, "WRITE", _, file, "0", "EOF"] = fields[..] else { return None };
                (k == kind).then(|| file.rsplit(':').next()?.parse().ok()).flatten()
            })
            .collect()
    };
    &locked("FLOCK") & &locked("OFDLCK")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leases_in_proc_locks() {
        let locks = "1: FLOCK  ADVISORY  WRITE 800 fd:01:11 0 EOF\n\
                     2: OFDLCK ADVISORY  WRITE -1 fd:01:11 0 EOF\n\
                     3: FLOCK  ADVISORY  WRITE 801 fd:01:12 0 EOF\n\
                     4: OFDLCK ADVISORY  WRITE -1 fd:01:13 0 EOF\n\
                     5: FLOCK  ADVISORY  READ 802 fd:01:14 0 EOF\n\
                     5: -> FLOCK  ADVISORY  WRITE 803 fd:01:14 0 EOF\n\
                     6: OFDLCK ADVISORY  WRITE -1 fd:01:14 0 EOF\n\
                     7: POSIX  ADVISORY  WRITE 804 00:19:15 128 191\n";
        assert_eq!(locked_inodes(locks), HashSet::from([11]));
    }
}
