//! Fixed-size block bitmaps for partially cached files.
//!
//! The cache stores a file's data in a sparse local file of the full size;
//! a [`BlockSet`] records which [`BLOCK_SIZE`] blocks of it hold real data
//! (`present`) or were modified locally (`dirty`). Holes read as zeros, so a
//! block must never be read from the local file unless it is present.

use serde::{Deserialize, Serialize};

pub const BLOCK_SIZE: u64 = 256 * 1024;

/// Larger files cannot be opened or made: the bitmaps would take too much
/// memory (8 MiB at this size). It is also what ext4 can hold.
pub const MAX_FILE_SIZE: u64 = 16 << 40;

/// Number of blocks of a file of `size` bytes.
pub fn blocks_for(size: u64) -> u64 {
    size.div_ceil(BLOCK_SIZE)
}

/// Blocks touched by the byte range `[offset, offset + len)`.
pub fn block_range(offset: u64, len: u64) -> std::ops::Range<u64> {
    if len == 0 {
        return offset / BLOCK_SIZE..offset / BLOCK_SIZE;
    }
    offset / BLOCK_SIZE..(offset + len).div_ceil(BLOCK_SIZE)
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockSet {
    words: Vec<u64>,
}

impl BlockSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// All blocks of a file of `size` bytes.
    pub fn full(size: u64) -> Self {
        let mut s = Self::new();
        s.insert_range(0..blocks_for(size));
        s
    }

    pub fn contains(&self, block: u64) -> bool {
        let (w, b) = ((block / 64) as usize, block % 64);
        self.words.get(w).is_some_and(|x| x & (1 << b) != 0)
    }

    pub fn insert(&mut self, block: u64) {
        let (w, b) = ((block / 64) as usize, block % 64);
        if self.words.len() <= w {
            self.words.resize(w + 1, 0);
        }
        self.words[w] |= 1 << b;
    }

    /// Blocks beyond [`MAX_FILE_SIZE`] are ignored.
    pub fn insert_range(&mut self, r: std::ops::Range<u64>) {
        for b in r.start..r.end.min(MAX_FILE_SIZE / BLOCK_SIZE) {
            self.insert(b);
        }
    }

    /// Drop every block at or after `nblocks` (file shrunk).
    pub fn truncate(&mut self, nblocks: u64) {
        let w = nblocks.div_ceil(64) as usize;
        self.words.truncate(w);
        // Mask the word the boundary falls into (only if we have it).
        if nblocks % 64 != 0 && self.words.len() == w {
            self.words[w - 1] &= (1u64 << (nblocks % 64)) - 1;
        }
        while self.words.last() == Some(&0) {
            self.words.pop();
        }
    }

    pub fn union(&mut self, other: &BlockSet) {
        if self.words.len() < other.words.len() {
            self.words.resize(other.words.len(), 0);
        }
        for (w, o) in self.words.iter_mut().zip(&other.words) {
            *w |= o;
        }
    }

    pub fn count(&self) -> u64 {
        self.words.iter().map(|w| w.count_ones() as u64).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.words.iter().all(|w| *w == 0)
    }

    /// Whether every block in `r` is present.
    pub fn covers(&self, r: std::ops::Range<u64>) -> bool {
        r.into_iter().all(|b| self.contains(b))
    }

    /// Blocks in `r` that are set.
    pub fn iter_in(&self, r: std::ops::Range<u64>) -> impl Iterator<Item = u64> + '_ {
        r.filter(|b| self.contains(*b))
    }

    /// Maximal runs of blocks in `r` that are *not* set, each at most
    /// `max_run` blocks long.
    pub fn missing_runs(&self, r: std::ops::Range<u64>, max_run: u64) -> Vec<std::ops::Range<u64>> {
        runs(r.filter(|b| !self.contains(*b)), max_run)
    }

    /// Maximal runs of set blocks in `r`, each at most `max_run` blocks long.
    pub fn present_runs(&self, r: std::ops::Range<u64>, max_run: u64) -> Vec<std::ops::Range<u64>> {
        runs(self.iter_in(r), max_run)
    }
}

fn runs(blocks: impl Iterator<Item = u64>, max_run: u64) -> Vec<std::ops::Range<u64>> {
    let mut out: Vec<std::ops::Range<u64>> = Vec::new();
    for b in blocks {
        match out.last_mut() {
            Some(r) if r.end == b && r.end - r.start < max_run => r.end += 1,
            _ => out.push(b..b + 1),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absurd_sizes_take_no_memory() {
        assert!(BlockSet::full(u64::MAX).words.len() <= 1 << 20);
        let mut s = BlockSet::new();
        s.insert_range(block_range(1 << 62, 1));
        assert!(s.is_empty());
    }

    #[test]
    fn ranges_and_runs() {
        assert_eq!(block_range(0, 1), 0..1);
        assert_eq!(block_range(BLOCK_SIZE - 1, 2), 0..2);
        assert_eq!(block_range(BLOCK_SIZE, BLOCK_SIZE), 1..2);
        assert_eq!(blocks_for(0), 0);
        assert_eq!(blocks_for(BLOCK_SIZE + 1), 2);

        let mut s = BlockSet::new();
        s.insert_range(2..5);
        s.insert(70);
        assert_eq!(s.count(), 4);
        assert!(s.covers(2..5) && !s.covers(1..3));
        assert_eq!(s.missing_runs(0..8, 2), vec![0..2, 5..7, 7..8]);
        assert_eq!(s.present_runs(0..100, 10), vec![2..5, 70..71]);
        let mut u = BlockSet::new();
        u.insert(130);
        u.union(&s);
        assert_eq!(u.present_runs(0..200, 10), vec![2..5, 70..71, 130..131]);
        s.truncate(4);
        assert_eq!(s.present_runs(0..100, 10), vec![2..4]);
        assert_eq!(BlockSet::full(BLOCK_SIZE * 3 - 1).count(), 3);
        s.truncate(0);
        assert!(s.is_empty());
        // Truncating beyond the stored words keeps low blocks.
        let mut t = BlockSet::new();
        t.insert(19);
        t.truncate(80);
        assert!(t.contains(19));
        t.insert(70);
        t.insert(79);
        t.truncate(75);
        assert_eq!(t.present_runs(0..100, 10), vec![19..20, 70..71]);
        assert_eq!(s, BlockSet::new());
    }
}
