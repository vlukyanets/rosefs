//! What clients may take from the daemon: open files are shared by everybody,
//! and most of what follows costs some.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex},
};

use rosefs_proto::ErrorKind;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::share::{FsError, FsResult};

/// Connections that have not logged in yet, from everywhere and from one
/// machine. They end after a few seconds.
const MAX_HANDSHAKES: usize = 256;
/// More open files than this are not asked for.
const MAX_FILES: u64 = 1 << 20;

/// How the open files the daemon may have are divided. The rest is for the
/// files that requests open for a moment, directory watches etc.
pub struct Limits {
    pub handshakes: Arc<Handshakes>,
    /// One per logged in connection.
    pub sessions: Arc<Semaphore>,
    /// One per lease (an open file).
    pub leases: Arc<Semaphore>,
    /// Two per upload (temp file and directory). On its own: leases often end
    /// only after an upload, which therefore must be possible.
    pub uploads: Arc<Semaphore>,
}

impl Limits {
    pub fn new(max_files: u64, max_connections: usize) -> Limits {
        let share = |part: u64| (max_files * part / 8).max(1) as usize;
        let handshakes = share(1).min(MAX_HANDSHAKES);
        Limits {
            handshakes: Arc::new(Handshakes { open: Mutex::default(), total: handshakes, per_host: handshakes.div_ceil(4) }),
            sessions: Arc::new(Semaphore::new(share(2).min(max_connections))),
            leases: Arc::new(Semaphore::new(share(2))),
            uploads: Arc::new(Semaphore::new(share(1).max(2))),
        }
    }
}

/// Take `n` permits or fail with `Busy`.
pub fn take(from: &Arc<Semaphore>, n: u32, what: &str) -> FsResult<OwnedSemaphorePermit> {
    from.clone().try_acquire_many_owned(n).map_err(|_| FsError::new(ErrorKind::Busy, format!("too many {what}")))
}

/// Raise the number of files we may open as far as allowed (services usually
/// start with 1024 of 524288). Returns the limit.
pub fn raise_open_files() -> io::Result<u64> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: valid pointers.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) != 0 {
            return Err(io::Error::last_os_error());
        }
        let wanted = limit.rlim_max.min(MAX_FILES);
        if wanted > limit.rlim_cur {
            let raised = libc::rlimit { rlim_cur: wanted, ..limit };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                limit = raised;
            }
        }
    }
    Ok(limit.rlim_cur.min(MAX_FILES))
}

/// Counts the connections that have not logged in yet.
pub struct Handshakes {
    open: Mutex<HashMap<IpAddr, usize>>,
    total: usize,
    per_host: usize,
}

/// One such connection, until dropped.
pub struct Handshake {
    all: Arc<Handshakes>,
    host: IpAddr,
}

/// Addresses that count as one machine: with IPv6 everybody has a whole /64.
fn host(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => IpAddr::V6(Ipv6Addr::from_bits(a.to_bits() >> 64 << 64)),
        v4 => v4,
    }
}

impl Handshakes {
    pub fn start(self: &Arc<Self>, ip: IpAddr) -> Option<Handshake> {
        let host = host(ip);
        let mut open = self.open.lock().unwrap();
        if open.values().sum::<usize>() >= self.total || open.get(&host).is_some_and(|&n| n >= self.per_host) {
            return None;
        }
        *open.entry(host).or_default() += 1;
        Some(Handshake { all: self.clone(), host })
    }
}

impl Drop for Handshake {
    fn drop(&mut self) {
        let mut open = self.all.open.lock().unwrap();
        if let Some(n) = open.get_mut(&self.host) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.host);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handshakes_are_counted_per_machine() {
        let limits = Limits::new(64, 10);
        let start = |ip: &str| limits.handshakes.start(ip.parse().unwrap());
        // 8 in all, 2 from one machine.
        let first = start("10.0.0.1").unwrap();
        let _second = start("::ffff:10.0.0.1").unwrap();
        assert!(start("10.0.0.1").is_none(), "the same address, written as IPv6");
        drop(first);
        let _first = start("10.0.0.1").unwrap();
        let _v6 = [start("2001:db8::1").unwrap(), start("2001:db8::2").unwrap()];
        assert!(start("2001:db8::3").is_none(), "one network");
        let _others: Vec<_> = (2..6).map(|i| start(&format!("10.0.0.{i}")).unwrap()).collect();
        assert!(start("10.0.0.9").is_none(), "too many in all");
    }
}
