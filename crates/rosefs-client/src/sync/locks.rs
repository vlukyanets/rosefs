//! Locks on paths and files.

use std::{collections::HashMap, sync::{Arc, Condvar, Mutex, atomic::{AtomicU64, Ordering}}};

use rosefs_proto::path::is_within;

/// Waiting for other operations on overlapping paths.
#[derive(Default)]
pub struct RangeLocks {
    active: Mutex<Vec<(u64, Vec<String>)>>,
    cv: Condvar,
    next: AtomicU64,
}

pub struct RangeGuard<'a> {
    locks: &'a RangeLocks,
    id: u64,
}

fn overlaps(a: &[String], b: &[String]) -> bool {
    a.iter().any(|x| b.iter().any(|y| is_within(x, y) || is_within(y, x)))
}

impl RangeLocks {
    pub fn lock(&self, paths: &[&str]) -> RangeGuard<'_> {
        let paths: Vec<String> = paths.iter().map(|p| p.to_string()).collect();
        let mut g = self.active.lock().unwrap();
        while g.iter().any(|(_, held)| overlaps(held, &paths)) {
            g = self.cv.wait(g).unwrap();
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        g.push((id, paths));
        RangeGuard { locks: self, id }
    }
}

impl Drop for RangeGuard<'_> {
    fn drop(&mut self) {
        self.locks.active.lock().unwrap().retain(|(id, _)| *id != self.id);
        self.locks.cv.notify_all();
    }
}

/// One mutex per file path, created on demand.
#[derive(Default)]
pub struct PathLocks {
    map: Mutex<HashMap<String, Arc<parking_lot::Mutex<()>>>>,
}

pub type PathGuard = parking_lot::ArcMutexGuard<parking_lot::RawMutex, ()>;

impl PathLocks {
    pub fn lock(&self, path: &str) -> PathGuard {
        let m = {
            let mut map = self.map.lock().unwrap();
            if map.len() > 4096 {
                map.retain(|_, m| Arc::strong_count(m) > 1);
            }
            map.entry(path.to_string()).or_default().clone()
        };
        m.lock_arc()
    }
}
