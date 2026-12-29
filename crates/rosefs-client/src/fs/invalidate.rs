//! Invalidation of kernel caches.

use std::{ffi::OsString, sync::Arc};

use fuser::Notifier;
use rosefs_proto::path::{file_name, parent};

use crate::sync::KernelInvalidator;
use super::Inner;

/// Invalidates kernel caches for paths changed on the server.
struct Invalidator {
    notifier: Notifier,
    inner: Arc<Inner>,
}

impl KernelInvalidator for Invalidator {
    fn changed(&self, paths: &[String]) {
        let targets: Vec<(Option<u64>, Option<u64>, OsString)> = {
            let inodes = self.inner.inodes.lock().unwrap();
            paths
                .iter()
                .map(|p| {
                    (inodes.inos.get(parent(p)).copied(), inodes.inos.get(p.as_str()).copied(), OsString::from(file_name(p)))
                })
                .collect()
        };
        for (parent, ino, name) in targets {
            if let Some(ino) = ino {
                let _ = self.notifier.inval_inode(ino, 0, 0);
            }
            if let Some(parent) = parent {
                let _ = self.notifier.inval_entry(parent, &name);
                let _ = self.notifier.inval_inode(parent, 0, 0);
            }
        }
    }

    fn content(&self, ino: u64, offset: u64, len: u64) {
        let _ = self.notifier.inval_inode(ino, offset as i64, len as i64);
    }

    fn all(&self) {
        let targets: Vec<(u64, Option<u64>, OsString)> = {
            let inodes = self.inner.inodes.lock().unwrap();
            inodes
                .inos
                .iter()
                .map(|(p, &i)| (i, (!p.is_empty()).then(|| inodes.inos.get(parent(p)).copied()).flatten(), file_name(p).into()))
                .collect()
        };
        for (ino, parent, name) in targets {
            let _ = self.notifier.inval_inode(ino, 0, 0);
            if let Some(parent) = parent {
                let _ = self.notifier.inval_entry(parent, &name);
            }
        }
    }
}

pub struct InvalidationTarget(pub(super) Arc<Inner>);

impl InvalidationTarget {
    /// Let the sync layer invalidate kernel caches through `notifier`.
    pub fn install(self, notifier: Notifier) {
        let shared = self.0.shared.clone();
        let _ = shared.invalidator.set(Box::new(Invalidator { notifier, inner: self.0 }));
    }
}
