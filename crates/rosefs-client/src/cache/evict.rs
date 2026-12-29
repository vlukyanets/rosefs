//! The size limit of the cache.

use std::{collections::HashSet, fs, io};

use rosefs_proto::FileKind;
use serde::{Deserialize, Serialize};

use crate::blocks::BLOCK_SIZE;
use super::{Cache, entry::Entry, now_ms};

/// Which cached files to drop first when the cache is over its size limit.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EvictionPolicy {
    /// Least recently opened first.
    Lru,
    /// Least frequently opened first (ties: least recently opened).
    Lfu,
    /// Oldest download first, regardless of use.
    Fifo,
    /// Biggest files first: frees space with the fewest re-downloads of small files.
    LargestFirst,
}

impl std::str::FromStr for EvictionPolicy {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(match s {
            "lru" => EvictionPolicy::Lru,
            "lfu" => EvictionPolicy::Lfu,
            "fifo" => EvictionPolicy::Fifo,
            "largest-first" => EvictionPolicy::LargestFirst,
            _ => anyhow::bail!("unknown eviction policy {s:?} (lru, lfu, fifo, largest-first)"),
        })
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvictStats {
    pub evicted: usize,
    pub freed: u64,
    /// Cache size after eviction.
    pub remaining: u64,
}

impl Cache {
    /// Record that `path` was opened (for LRU / LFU).
    pub fn record_access(&mut self, path: &str) {
        if let Some(e) = self.state.entries.get_mut(path) {
            e.last_access_ms = now_ms();
            e.access_count += 1;
            self.unsaved.entry(path);
        }
    }

    /// Record that `path` now holds freshly stored content (for FIFO).
    pub fn record_cached(&mut self, path: &str) {
        if let Some(e) = self.state.entries.get_mut(path) {
            e.cached_at_ms = now_ms();
            if e.last_access_ms == 0 {
                e.last_access_ms = e.cached_at_ms;
            }
            self.unsaved.entry(path);
        }
    }

    pub(super) fn entry_bytes(&self, path: &str, e: &Entry) -> u64 {
        if e.attr.kind != FileKind::File || !e.has_any_data() {
            return 0;
        }
        if !e.has_data {
            let size = e.content.map(|v| v.size).unwrap_or(0);
            return (e.present.count() * BLOCK_SIZE).min(size);
        }
        match (e.dirty || e.local_only, e.content) {
            // Clean data is exactly the server version it was fetched as.
            (false, Some(v)) => v.size,
            _ => fs::metadata(self.data_path(path)).map(|m| m.len()).unwrap_or(0),
        }
    }

    /// Bytes of file content currently held in the cache.
    pub fn cached_bytes(&mut self) -> u64 {
        for path in std::mem::take(&mut self.unsaved.resized) {
            let bytes = self.get(&path).map_or(0, |e| self.entry_bytes(&path, e));
            let before = if bytes == 0 { self.usage.remove(&path) } else { self.usage.insert(path, bytes) };
            self.total_usage = self.total_usage - before.unwrap_or(0) + bytes;
        }
        self.total_usage
    }

    /// Drop clean cached contents until the cache fits `max_bytes`
    /// (0 = unlimited), evicting down to `low_watermark × max_bytes`.
    /// `pinned` paths (open files) are skipped.
    pub fn evict(&mut self, max_bytes: u64, low_watermark: f64, policy: EvictionPolicy, pinned: &HashSet<String>) -> EvictStats {
        for path in pinned {
            // May be growing.
            self.unsaved.resized(path);
        }
        let mut total = self.cached_bytes();
        let mut stats = EvictStats { remaining: total, ..Default::default() };
        if max_bytes == 0 || total <= max_bytes {
            return stats;
        }
        let target = (max_bytes as f64 * low_watermark) as u64;
        let mut candidates: Vec<(String, u64, &Entry)> = self
            .state
            .entries
            .iter()
            .filter(|(p, e)| e.evictable() && !pinned.contains(*p))
            .map(|(p, e)| (p.clone(), self.usage.get(p).copied().unwrap_or(0), e))
            .filter(|(p, _, _)| !self.has_pending_put(p))
            .collect();
        match policy {
            EvictionPolicy::Lru => candidates.sort_by_key(|(_, _, e)| e.last_access_ms),
            EvictionPolicy::Lfu => candidates.sort_by_key(|(_, _, e)| (e.access_count, e.last_access_ms)),
            EvictionPolicy::Fifo => candidates.sort_by_key(|(_, _, e)| e.cached_at_ms),
            EvictionPolicy::LargestFirst => candidates.sort_by_key(|(_, size, _)| std::cmp::Reverse(*size)),
        }
        let victims: Vec<(String, u64)> = candidates.into_iter().map(|(p, size, _)| (p, size)).collect();
        for (path, size) in victims {
            if total <= target {
                break;
            }
            if let Err(e) = fs::remove_file(self.data_path(&path)) {
                if e.kind() != io::ErrorKind::NotFound {
                    tracing::warn!(path, "evicting failed: {e}");
                    continue;
                }
            }
            let e = self.state.entries.get_mut(&path).unwrap();
            e.drop_content();
            self.unsaved.entry(&path);
            total = total.saturating_sub(size);
            stats.evicted += 1;
            stats.freed += size;
        }
        stats.remaining = total;
        stats
    }

    /// Drop every clean cached content that is not `pinned` (`rosefs cache clear`).
    pub fn clear_clean(&mut self, pinned: &HashSet<String>) -> EvictStats {
        self.evict(1, 0.0, EvictionPolicy::Lru, pinned)
    }
}
