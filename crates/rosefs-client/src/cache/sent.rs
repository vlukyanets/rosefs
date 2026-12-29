//! Uploads whose outcome is unknown, and names of conflict copies under way.

use std::{collections::HashMap, fs};

use rosefs_proto::{Timestamp, path::{is_within, rebase}};

use super::{Cache, journal::JournalOp};

/// Size and mtime identify what we sent: uploads and new files keep our mtime
/// (in ns).
pub type Sent = (u64, Timestamp);

impl Cache {
    /// Remember an upload to `path` that may have been committed.
    pub fn note_sent(&mut self, path: &str, sent: Sent) {
        let all = self.state.sent.entry(path.to_string()).or_default();
        if !all.contains(&sent) {
            all.push(sent);
            self.unsaved.sent.insert(path.to_string());
        }
    }

    /// The outcome of the uploads to `path` is known.
    pub fn forget_sent(&mut self, path: &str) {
        if self.state.sent.remove(path).is_some() {
            self.unsaved.sent.insert(path.to_string());
        }
    }

    /// Whether the server may have the queued content of `path` already.
    pub fn may_be_uploaded(&self, path: &str) -> bool {
        self.has_pending_put(path) && self.state.sent.contains_key(path)
    }

    /// Whether `sent` (size and mtime) at `path` may be ours.
    pub fn was_sent(&self, path: &str, sent: Sent) -> bool {
        self.state.sent.get(path).is_some_and(|all| all.contains(&sent))
    }

    /// `path` (or the tree below it) is gone locally: forget and return what
    /// may have been sent there.
    pub fn take_sent(&mut self, path: &str) -> Vec<(String, Vec<Sent>)> {
        for (p, _) in take_within(&mut self.state.copies, path) {
            self.unsaved.copies.insert(p);
        }
        let taken = take_within(&mut self.state.sent, path);
        self.unsaved.sent.extend(taken.iter().map(|(p, _)| p.clone()));
        taken
    }

    /// The server will move what was sent to `from` to `to`.
    pub fn move_sent(&mut self, from: &str, to: &str) {
        for (p, copy) in take_within(&mut self.state.copies, from) {
            let new = rebase(&p, from, to);
            self.unsaved.copies.extend([p, new.clone()]);
            self.state.copies.insert(new, copy);
        }
        for (p, sent) in take_within(&mut self.state.sent, from) {
            let new = rebase(&p, from, to);
            self.unsaved.sent.extend([p, new.clone()]);
            self.state.sent.insert(new, sent);
        }
    }

    /// Name of the conflict copy of `path` that is being uploaded.
    pub fn copy_name(&self, path: &str) -> Option<&String> {
        self.state.copies.get(path)
    }

    pub fn set_copy_name(&mut self, path: &str, copy: Option<String>) {
        let old = match copy.clone() {
            Some(copy) => self.state.copies.insert(path.to_string(), copy),
            None => self.state.copies.remove(path),
        };
        if old != copy {
            self.unsaved.copies.insert(path.to_string());
        }
    }

    /// The last process may have ended before it heard of the outcome of an
    /// upload: every queued one counts as possibly sent.
    pub fn note_queued_as_sent(&mut self) {
        for op in self.state.journal.clone() {
            let JournalOp::Put { path } = op else { continue };
            let Ok(md) = fs::metadata(self.data_path(&path)) else { continue };
            let Ok(mtime) = md.modified() else { continue };
            let sent = (md.len(), Timestamp::from_system_time(mtime));
            self.note_sent(&path, sent);
            if let Some(copy) = self.copy_name(&path).cloned() {
                self.note_sent(&copy, sent);
            }
        }
    }
}

/// Remove and return all of `map` at or below `path`.
fn take_within<V>(map: &mut HashMap<String, V>, path: &str) -> Vec<(String, V)> {
    let paths: Vec<String> = map.keys().filter(|p| is_within(p, path)).cloned().collect();
    paths.into_iter().map(|p| map.remove_entry(&p).unwrap()).collect()
}
