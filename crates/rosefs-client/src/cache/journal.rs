//! The journal: what was changed here and is not on the server yet, in order. It
//! is applied by the uploader (see `sync::queue`).

use std::collections::{BTreeSet, HashMap, HashSet};

use rosefs_proto::{FileKind, Timestamp, Version, path::{is_within, parent, rebase}};
use serde::{Deserialize, Serialize};

use super::Cache;

/// Offline modification, replayed in order on reconnect.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub enum JournalOp {
    Mkdir { path: String, perm: u16 },
    /// Upload the cached data of `path` (base = the entry's `content` at replay time).
    Put { path: String },
    /// Remove version `base` (`None`: any; see also [`JournalOp::unlink_own`]).
    Unlink { path: String, base: Option<Version> },
    Rmdir { path: String },
    Rename { from: String, to: String },
    SetAttr { path: String, perm: Option<u16>, mtime: Option<Timestamp> },
    Symlink { path: String, target: String },
    /// Create a FIFO or a socket.
    MakeNode { path: String, kind: NodeKind, perm: u16 },
    /// Set an extended attribute, or remove it.
    SetXattr { path: String, name: String, value: Option<Vec<u8>> },
}

/// Of [`FileKind`] what [`JournalOp::MakeNode`] can create.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeKind {
    Fifo,
    Socket,
}

impl From<NodeKind> for FileKind {
    fn from(kind: NodeKind) -> FileKind {
        match kind {
            NodeKind::Fifo => FileKind::Fifo,
            NodeKind::Socket => FileKind::Socket,
        }
    }
}

impl JournalOp {
    /// Remove `path` if it is what we sent in an upload that was never
    /// confirmed. Its inode is unknown, 0 (which no file has) stands for that.
    pub fn unlink_own(path: &str, size: u64, mtime: Timestamp) -> Self {
        JournalOp::Unlink { path: path.to_string(), base: Some(Version { ino: 0, size, mtime }) }
    }

    pub fn is_unlink_own(&self) -> bool {
        matches!(self, JournalOp::Unlink { base: Some(Version { ino: 0, .. }), .. })
    }

    /// The removal of something that is still to be created by a queued op (see
    /// [`Cache::note_unconfirmed`]), which sets the version.
    fn unlink_later(path: &str) -> Self {
        let mtime = Timestamp { secs: 0, nanos: 0 };
        JournalOp::Unlink { path: path.to_string(), base: Some(Version { ino: u64::MAX, size: 0, mtime }) }
    }

    /// The path of a new object, other than a file: `Put` has its own ways.
    pub fn creates(&self) -> Option<&str> {
        match self {
            JournalOp::Mkdir { path, .. } | JournalOp::Symlink { path, .. } | JournalOp::MakeNode { path, .. } => Some(path),
            _ => None,
        }
    }

    pub fn paths(&self) -> impl Iterator<Item = &str> {
        let (first, second) = match self {
            JournalOp::Mkdir { path, .. }
            | JournalOp::Put { path }
            | JournalOp::Unlink { path, .. }
            | JournalOp::Rmdir { path }
            | JournalOp::SetAttr { path, .. }
            | JournalOp::Symlink { path, .. }
            | JournalOp::MakeNode { path, .. }
            | JournalOp::SetXattr { path, .. } => (path, None),
            JournalOp::Rename { from, to } => (from, Some(to)),
        };
        std::iter::once(first).chain(second).map(String::as_str)
    }

    pub fn paths_mut(&mut self) -> Vec<&mut String> {
        match self {
            JournalOp::Mkdir { path, .. }
            | JournalOp::Put { path }
            | JournalOp::Unlink { path, .. }
            | JournalOp::Rmdir { path }
            | JournalOp::SetAttr { path, .. }
            | JournalOp::Symlink { path, .. }
            | JournalOp::MakeNode { path, .. }
            | JournalOp::SetXattr { path, .. } => vec![path],
            JournalOp::Rename { from, to } => vec![from, to],
        }
    }
}

/// A collection of paths that knows without a search whether one of them
/// contains a given path or is contained in it.
#[derive(Default, Clone, Debug, PartialEq)]
pub struct PathSet {
    /// For every path and every directory above one: how many are this, and how
    /// many are this or below it.
    counts: HashMap<String, (u32, u32)>,
}

/// `path` and all directories above it, up to the root.
pub(super) fn lineage(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |p| (!p.is_empty()).then(|| parent(p)))
}

impl PathSet {
    pub fn insert(&mut self, path: &str) {
        for p in lineage(path) {
            match self.counts.get_mut(p) {
                Some(n) => n.1 += 1,
                None => {
                    self.counts.insert(p.to_string(), (0, 1));
                }
            }
        }
        self.counts.get_mut(path).unwrap().0 += 1;
    }

    /// `path` must be in it.
    fn remove(&mut self, path: &str) {
        self.counts.get_mut(path).unwrap().0 -= 1;
        for p in lineage(path) {
            let n = self.counts.get_mut(p).unwrap();
            n.1 -= 1;
            if n.1 == 0 {
                self.counts.remove(p);
            }
        }
    }

    fn contains(&self, path: &str) -> bool {
        self.counts.get(path).is_some_and(|n| n.0 > 0)
    }

    /// Whether one of the paths is `path` or below it.
    fn any_within(&self, path: &str) -> bool {
        self.counts.contains_key(path)
    }

    /// Whether one of the paths is `path`, below it or above it.
    pub fn touches(&self, path: &str) -> bool {
        self.any_within(path) || lineage(path).any(|p| self.contains(p))
    }
}

/// Whether `op` removes what was called `path` when it was queued, or moves it
/// away, by itself or with a directory above it.
fn ends_entry(op: &JournalOp, path: &str) -> bool {
    match op {
        JournalOp::Unlink { path: p, .. } | JournalOp::Rmdir { path: p } => is_within(path, p),
        JournalOp::Rename { from, .. } => is_within(path, from),
        _ => false,
    }
}

impl Cache {
    /// The connection broke before the server confirmed the creation of `path`,
    /// which is queued. Removing or renaming it must not just take it out of
    /// the queue then: the server may have it.
    pub fn note_unconfirmed(&mut self, path: &str) {
        self.unconfirmed.insert(path.to_string());
    }

    /// Whether `op` creates `path`, which is no directory, and may have been
    /// applied already.
    fn is_unconfirmed(&self, op: &JournalOp, path: &str) -> bool {
        !matches!(op, JournalOp::Mkdir { .. }) && op.creates() == Some(path) && self.unconfirmed.contains(path)
    }

    /// Whether a queued operation involves `path`, one of its ancestors or
    /// something below it. Such paths are served from the cache only: the
    /// server does not reflect the queued change yet.
    pub fn journal_touches(&self, path: &str) -> bool {
        self.journal_paths.touches(path)
    }

    /// After changes of the journal other than adding and removing ops.
    pub(super) fn reindex_journal(&mut self) {
        self.journal_paths = PathSet::default();
        for op in &self.state.journal {
            op.paths().for_each(|p| self.journal_paths.insert(p));
        }
    }

    /// Where the server has `path` as long as the queued renames
    /// are not applied. `None`: nowhere, it was created here.
    pub fn server_path(&self, path: &str) -> Option<String> {
        let mut path = path.to_string();
        for op in self.state.journal.iter().rev() {
            match op {
                JournalOp::Rename { from, to } if is_within(&path, to) => path = rebase(&path, to, from),
                JournalOp::Mkdir { path: new, .. } if is_within(&path, new) => return None,
                _ => {}
            }
        }
        Some(path)
    }

    /// Names in a directory that queued ops (or their targets below) concern.
    /// `server_path` is that of the directory.
    pub fn queued_children(&self, server_path: &str) -> BTreeSet<String> {
        let mut dir = server_path.to_string();
        let mut names = BTreeSet::new();
        for op in &self.state.journal {
            match op {
                // The directory itself, or one above, moves.
                JournalOp::Rename { from, to } if is_within(&dir, from) => dir = rebase(&dir, from, to),
                op => names.extend(op.paths().filter_map(|p| child_towards(&dir, p)).map(str::to_string)),
            }
        }
        names
    }

    /// After a rename was applied on the server directly, queued ops below
    /// `from` refer to `to`.
    pub fn rebase_ops(&mut self, from: &str, to: &str) {
        for op in &mut self.state.journal {
            for p in op.paths_mut() {
                if is_within(p, from) {
                    *p = rebase(p, from, to);
                }
            }
        }
        self.reindex_journal();
        self.unsaved.journal = true;
    }

    /// Remove the first occurrence of `op` (it has been applied).
    pub fn remove_op(&mut self, op: &JournalOp) {
        if let Some(i) = self.state.journal.iter().position(|o| o == op) {
            if let Some(path) = op.creates() {
                self.unconfirmed.remove(path);
            }
            for p in self.state.journal.remove(i).paths() {
                self.journal_paths.remove(p);
                self.note_change(p);
            }
            self.unsaved.journal = true;
        }
    }

    pub fn journal(&self) -> &[JournalOp] {
        &self.state.journal
    }

    pub fn set_journal(&mut self, ops: Vec<JournalOp>) {
        self.state.journal = ops;
        self.reindex_journal();
        self.unsaved.journal = true;
    }

    /// What the entry `op` refers to is called after everything queued behind
    /// it; `None` if it is removed by then.
    pub fn name_after(&self, op: &JournalOp, path: &str) -> Option<String> {
        self.follow(op, path).ok()
    }

    /// The version that a removal queued behind `op` expects of the entry that
    /// `op` calls `path`.
    pub fn later_removal_base(&mut self, op: &JournalOp, path: &str) -> Option<&mut Version> {
        let i = self.follow(op, path).err()?;
        self.unsaved.journal = true;
        match &mut self.state.journal[i] {
            JournalOp::Unlink { base, .. } => base.as_mut(),
            _ => None,
        }
    }

    /// Follow the entry called `path` at the time of the queued `op`: its last
    /// name or the index of the op that removes it.
    fn follow(&self, op: &JournalOp, path: &str) -> Result<String, usize> {
        let mut name = path.to_string();
        let start = self.state.journal.iter().position(|o| o == op).map_or(0, |i| i + 1);
        for (i, later) in self.state.journal.iter().enumerate().skip(start) {
            match later {
                JournalOp::Rename { from, to } if is_within(&name, from) => name = rebase(&name, from, to),
                JournalOp::Unlink { path, .. } | JournalOp::Rmdir { path } if *path == name && !later.is_unlink_own() => return Err(i),
                _ => {}
            }
        }
        Ok(name)
    }

    pub fn push_op(&mut self, op: JournalOp) {
        if matches!(&op, JournalOp::Put { path } if self.has_pending_put(path)) {
            return;
        }
        for p in op.paths() {
            self.journal_paths.insert(p);
            self.note_change(p);
        }
        self.state.journal.push(op);
        self.unsaved.journal = true;
    }

    /// Index of the first queued op that concerns the entry now at `path`.
    /// Ops up to the last one that removed `path` or moved it away belong to
    /// a former entry of that name and must neither be dropped nor renamed
    /// together with the current one.
    /// The same goes for a directory above it.
    fn current_ops_start(&self, path: &str) -> usize {
        self.state.journal.iter().rposition(|op| ends_entry(op, path)).map_or(0, |i| i + 1)
    }

    /// Whether queued ops, other than those that just create it, need the
    /// directory `path`, which the server does not have yet, or gave it that
    /// name: something of the server was moved into or out of it, or it was
    /// created below a directory that was renamed. Or the server may have it
    /// already. It will exist there, so removing and renaming it are ops of
    /// their own.
    fn is_needed_by_queue(&self, path: &str) -> bool {
        // What it is called at the time of `op`.
        let mut name = path.to_string();
        let mut renamed = false;
        for op in self.state.journal.iter().rev() {
            match op {
                JournalOp::Rename { from, to } if is_within(&name, to) => {
                    name = rebase(&name, to, from);
                    renamed = true;
                }
                op if ends_entry(op, &name) => return false,
                JournalOp::Rename { from, to } if is_within(from, &name) != is_within(to, &name) => return true,
                JournalOp::Mkdir { path, .. } if *path == name => return renamed || self.unconfirmed.contains(path),
                _ => {}
            }
        }
        false
    }

    /// Forget queued ops that create or change a subtree that only exists
    /// locally and is being removed, or queue the removal if the server will
    /// have it by then.
    pub fn drop_ops_within(&mut self, path: &str) {
        if self.is_needed_by_queue(path) {
            self.drop_data_ops_within(path);
            self.push_op(JournalOp::Rmdir { path: path.to_string() });
            return;
        }
        let start = self.current_ops_start(path);
        let unconfirmed = self.state.journal[start..].iter().find(|op| self.is_unconfirmed(op, path)).cloned();
        let ops = self.state.journal.split_off(start);
        let paths = &mut self.journal_paths;
        for op in &ops {
            op.paths().for_each(|p| paths.remove(p));
        }
        // Removing our own uploads concerns the server, whatever happens here.
        let kept = |op: &JournalOp| {
            op.is_unlink_own() || Some(op) == unconfirmed.as_ref() || !op.paths().any(|p| is_within(p, path))
        };
        self.state.journal.extend(ops.into_iter().filter(kept));
        for op in &self.state.journal[start..] {
            op.paths().for_each(|p| paths.insert(p));
        }
        self.unsaved.journal = true;
        if unconfirmed.is_some() {
            self.push_op(JournalOp::unlink_later(path));
        }
    }

    /// Forget queued uploads, new symlinks and attribute changes below `path`, which is
    /// about to be removed (on the server, too). Renames are kept: they put
    /// the entry where the queued removal expects it.
    pub fn drop_data_ops_within(&mut self, path: &str) {
        if !self.journal_paths.any_within(path) {
            return;
        }
        let start = self.current_ops_start(path);
        for op in self.state.journal.split_off(start) {
            match &op {
                // Its removal is queued, too.
                op if op.creates().is_some_and(|p| p != path && self.is_unconfirmed(op, p)) => {
                    self.state.journal.push(op.clone());
                }
                JournalOp::Put { path: p }
                | JournalOp::SetAttr { path: p, .. }
                | JournalOp::Symlink { path: p, .. }
                | JournalOp::MakeNode { path: p, .. }
                | JournalOp::SetXattr { path: p, .. }
                    if is_within(p, path) =>
                {
                    self.journal_paths.remove(p);
                }
                _ => self.state.journal.push(op),
            }
        }
        self.unsaved.journal = true;
    }

    /// Forget queued changes of the attributes of the file `path`: its local
    /// version got another name, what the server has is somebody else's.
    pub fn drop_attribute_ops(&mut self, path: &str) {
        let start = self.current_ops_start(path);
        for op in self.state.journal.split_off(start) {
            if matches!(&op, JournalOp::SetAttr { path: p, .. } | JournalOp::SetXattr { path: p, .. } if p == path) {
                self.journal_paths.remove(path);
            } else {
                self.state.journal.push(op);
            }
        }
        self.unsaved.journal = true;
    }

    /// Record an offline rename in the journal.
    ///
    /// For a subtree that only exists locally, its ops are rebased onto `to`
    /// and moved to the end of the journal: the destination's parent may be
    /// created by an op that was journaled after them. Otherwise a `Rename`
    /// is appended and pending uploads below `from` are moved after it (their
    /// data now lives under `to`), and so are new symlinks and the like, with
    /// the attributes set after that: like new files they are created under
    /// their last name, so that removing them later just takes them out of the
    /// queue. Returns whether it was: then the server will rename what it has got.
    pub fn journal_rename(&mut self, from: &str, to: &str, from_local_only: bool) -> bool {
        let on_server = !from_local_only || self.is_needed_by_queue(from);
        if !on_server {
            let start = self.current_ops_start(from);
            let mut moved = Vec::new();
            for mut op in self.state.journal.split_off(start) {
                if !op.paths().any(|p| is_within(p, from)) {
                    self.state.journal.push(op);
                    continue;
                }
                if self.is_unconfirmed(&op, from) {
                    // Done with two names: the server may have it as `from`.
                    let removal = JournalOp::unlink_later(from);
                    for p in op.paths().chain(removal.paths()) {
                        self.journal_paths.insert(p);
                    }
                    self.state.journal.extend([op.clone(), removal]);
                }
                op.paths().for_each(|p| self.journal_paths.remove(p));
                for p in op.paths_mut() {
                    if is_within(p, from) {
                        *p = rebase(p, from, to);
                    }
                }
                moved.push(op);
            }
            for p in moved.iter().flat_map(JournalOp::paths) {
                self.journal_paths.insert(p);
            }
            self.state.journal.extend(moved);
        } else {
            let mut added = vec![JournalOp::Rename { from: from.to_string(), to: to.to_string() }];
            if self.journal_paths.any_within(from) {
                let mut created = HashSet::new();
                self.state.journal.retain(|op| {
                    let path = match op {
                        JournalOp::Put { path } | JournalOp::Symlink { path, .. } | JournalOp::MakeNode { path, .. } => {
                            created.insert(path.clone());
                            path
                        }
                        JournalOp::SetAttr { path, .. } | JournalOp::SetXattr { path, .. } if created.contains(path) => path,
                        _ => return true,
                    };
                    if !is_within(path, from) {
                        return true;
                    }
                    self.journal_paths.remove(path);
                    let mut op = op.clone();
                    if self.unconfirmed.contains(path) {
                        self.unconfirmed.insert(rebase(path, from, to));
                    }
                    op.paths_mut().into_iter().for_each(|p| *p = rebase(p, from, to));
                    added.push(op);
                    false
                });
            }
            for p in added.iter().flat_map(JournalOp::paths) {
                self.journal_paths.insert(p);
            }
            self.state.journal.extend(added);
        }
        self.unsaved.journal = true;
        on_server
    }

    /// The server has renamed `from` to `to`. Nothing was queued for either when
    /// it was asked, but files closed since then may have been: what they hold
    /// is now to be uploaded under the new name.
    pub fn follow_rename(&mut self, from: &str, to: &str) {
        self.drop_data_ops_within(to);
        if !self.journal_paths.any_within(from) {
            return;
        }
        for op in &mut self.state.journal {
            for p in op.paths_mut() {
                if is_within(p, from) {
                    self.journal_paths.remove(p);
                    *p = rebase(p, from, to);
                    self.journal_paths.insert(p);
                }
            }
        }
        self.unsaved.journal = true;
    }

    /// Whether `path` has pending local changes (data or journaled upload).
    pub fn has_pending_put(&self, path: &str) -> bool {
        self.journal_paths.contains(path)
            && self.state.journal.iter().rev().any(|op| matches!(op, JournalOp::Put { path: p } if p == path))
    }
}

/// The child of directory `dir` that is `path` or contains it.
pub(super) fn child_towards<'a>(dir: &str, path: &'a str) -> Option<&'a str> {
    let below = if dir.is_empty() { path } else { path.strip_prefix(dir)?.strip_prefix('/')? };
    below.split('/').next().filter(|n| !n.is_empty())
}
