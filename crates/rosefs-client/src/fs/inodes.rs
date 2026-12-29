//! Inode numbers and what the kernel knows of them.

use std::{collections::HashMap, time::{Duration, Instant}};

use rosefs_proto::path::{is_within, rebase};

pub(super) const ROOT_INO: u64 = 1;

/// Bidirectional inode ↔ path table with kernel lookup counts.
pub(super) struct Inodes {
    pub(super) paths: HashMap<u64, String>,
    pub(super) inos: HashMap<String, u64>,
    pub(super) lookups: HashMap<u64, u64>,
    /// Sizes of files as the kernel knows them.
    sizes: HashMap<u64, KnownSize>,
    next: u64,
}

struct KnownSize {
    size: u64,
    /// Threads that were sent back because of another size while opening for
    /// reading, and when.
    refused: Vec<(u32, Instant)>,
}

impl Inodes {
    pub(super) fn new() -> Self {
        Inodes {
            paths: HashMap::from([(ROOT_INO, String::new())]),
            inos: HashMap::from([(String::new(), ROOT_INO)]),
            lookups: HashMap::new(),
            sizes: HashMap::new(),
            next: ROOT_INO + 1,
        }
    }

    pub(super) fn path(&self, ino: u64) -> Option<&String> {
        self.paths.get(&ino)
    }

    fn ino_for(&mut self, path: &str) -> u64 {
        if let Some(&i) = self.inos.get(path) {
            return i;
        }
        let i = self.next;
        self.next += 1;
        self.inos.insert(path.to_string(), i);
        self.paths.insert(i, path.to_string());
        i
    }

    /// The number to show for `path` in a listing. One that nobody has looked
    /// up is not kept: the kernel would never tell us to forget it.
    pub(super) fn listed(&mut self, path: &str) -> u64 {
        self.inos.get(path).copied().unwrap_or_else(|| {
            self.next += 1;
            self.next - 1
        })
    }

    pub(super) fn lookup(&mut self, path: &str) -> u64 {
        let i = self.ino_for(path);
        *self.lookups.entry(i).or_insert(0) += 1;
        i
    }

    pub(super) fn forget(&mut self, ino: u64, n: u64) {
        if ino == ROOT_INO {
            return;
        }
        let c = self.lookups.entry(ino).or_insert(0);
        *c = c.saturating_sub(n);
        if *c == 0 {
            self.lookups.remove(&ino);
            self.sizes.remove(&ino);
            if let Some(p) = self.paths.remove(&ino) {
                if self.inos.get(&p) == Some(&ino) {
                    self.inos.remove(&p);
                }
            }
        }
    }

    /// The kernel is told that `ino` has `size` bytes.
    pub(super) fn tell_size(&mut self, ino: u64, size: u64) {
        if self.lookups.contains_key(&ino) {
            self.sizes.entry(ino).or_insert(KnownSize { size, refused: Vec::new() }).size = size;
        }
    }

    /// Data up to `end` was written through the kernel.
    pub(super) fn note_written(&mut self, ino: u64, end: u64) {
        if let Some(known) = self.sizes.get_mut(&ino) {
            known.size = known.size.max(end);
        }
    }

    /// Whether the kernel can go on opening `ino`, which has `size` bytes now,
    /// for `thread`. If it knows another size, it would append in the wrong
    /// place and end reading too early or too late. Told that the inode is
    /// stale, it looks the name up again, but only once: the same thread coming
    /// back is let in to read, else a file that changes all the time could not
    /// be opened.
    pub(super) fn may_open(&mut self, ino: u64, size: u64, write: bool, thread: u32) -> bool {
        let Some(known) = self.sizes.get_mut(&ino) else { return true };
        known.refused.retain(|(_, t)| t.elapsed() < Duration::from_secs(1));
        let again = known.refused.iter().position(|(t, _)| *t == thread).map(|i| known.refused.swap_remove(i)).is_some();
        if known.size == size || (again && !write) {
            return true;
        }
        if !write {
            known.refused.push((thread, Instant::now()));
        }
        false
    }

    /// `path` (and what is below) is gone. Its inodes no longer have a path,
    /// they must not stand for a new file of the same name.
    pub(super) fn unlink(&mut self, path: &str, dir: bool) {
        if !dir {
            if let Some(i) = self.inos.remove(path) {
                self.paths.remove(&i);
            }
            return;
        }
        let paths = &mut self.paths;
        self.inos.retain(|p, i| {
            let gone = is_within(p, path);
            if gone {
                paths.remove(i);
            }
            !gone
        });
    }

    pub(super) fn rename(&mut self, from: &str, to: &str, dir: bool) {
        self.unlink(to, dir);
        let moved: Vec<(String, u64)> = match dir {
            true => self.inos.iter().filter(|(p, _)| is_within(p, from)).map(|(p, i)| (p.clone(), *i)).collect(),
            false => self.inos.get(from).map(|i| (from.to_string(), *i)).into_iter().collect(),
        };
        for (p, i) in moved {
            self.inos.remove(&p);
            let np = rebase(&p, from, to);
            self.inos.insert(np.clone(), i);
            self.paths.insert(i, np);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_are_sent_back_once_per_open() {
        let mut inodes = Inodes::new();
        let ino = inodes.lookup("log");
        inodes.tell_size(ino, 1);
        // Changed again and again, each time noticed by the reader.
        for size in 2..5 {
            assert!(!inodes.may_open(ino, size, false, 7));
            inodes.tell_size(ino, size);
            assert!(inodes.may_open(ino, size, false, 7));
        }
        // Changed once more between the lookup and the second attempt.
        assert!(!inodes.may_open(ino, 5, false, 7));
        // Somebody else who opens it meanwhile makes no difference.
        assert!(!inodes.may_open(ino, 5, false, 8));
        inodes.tell_size(ino, 5);
        assert!(inodes.may_open(ino, 5, false, 8));
        assert!(inodes.may_open(ino, 6, false, 7));
        assert!(!inodes.may_open(ino, 6, false, 7));
        // Writers would append in the wrong place.
        assert!(!inodes.may_open(ino, 6, true, 9));
        assert!(!inodes.may_open(ino, 6, true, 9));
    }
}
