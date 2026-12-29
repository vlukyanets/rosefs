//! On-disk client cache: metadata, file content (whole or block-wise) and the
//! offline journal, which doubles as the background upload queue.
//!
//! Layout of a mount's cache directory:
//! - `state.bin`  — [`State`] in [`bin_format`]: entries + journal (written atomically)
//! - `state.log`  — changes since then, one [`Delta`] per [`Cache::save`]
//!   (see [`crate::statelog`]); merged into `state.bin` when it gets large
//! - `data/<path>` — mirror of the share with the cached file contents; a
//!   partially cached file is a sparse file of full size whose present
//!   blocks are recorded in [`Entry::present`]
//! - `conflicts/`  — local versions that lost a conflict (server-wins policy)
//!
//! Size limit: [`Cache::evict`] removes cached *clean* file contents (the
//! metadata stays) according to an [`EvictionPolicy`] until the cache is
//! below `low_watermark × limit`. Dirty, local-only and open files are never
//! evicted, so the limit can be exceeded while they exist.
//!
//! Invariants:
//! - `Entry::dirty` ⇒ local data is newer than the server and must not be
//!   overwritten by a download or dropped by a listing refresh.
//! - `Entry::local_only` ⇒ the entry was created offline and does not exist
//!   on the server yet (its `content` is `None`).
//! - Every dirty file not covered by an open write handle has a
//!   [`JournalOp::Put`] in the journal (restored on load after a crash).
//! - Dirty files are complete (`has_data`), as opening for writing fetches the
//!   missing blocks first, so that they can become a conflict copy. Only large
//!   ones may be incomplete ([`Entry::is_incomplete`]): what is missing can be
//!   fetched, and changes can be uploaded, as long as the server has `content`.
//! - The saved state never claims more cached content than the disk holds, not
//!   even after a power loss. Fetched blocks are saved as present only once
//!   they are synced ([`Entry::on_disk`]), and saved content is disclaimed
//!   before its data file is replaced ([`Cache::disclaim`]).

mod data;
mod entry;
mod evict;
mod journal;
mod persist;
mod sent;
mod written;

use std::{
    fs, io,
    collections::{BTreeSet, HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rosefs_proto::{
    Access, Attr, DirEntry, FileKind, Timestamp, Version,
    path::{file_name, is_within, join, parent, rebase},
};

use crate::{blocks::{BLOCK_SIZE, BlockSet}, statelog::{SnapshotId, StateLog}};

pub use data::{open_data, same_file};
use data::{on_disk, remove_any};
pub use entry::{Entry, XattrList};
pub use evict::{EvictStats, EvictionPolicy};
pub use journal::{JournalOp, NodeKind, PathSet};
use journal::{child_towards, lineage};
pub use persist::SyncedContent;
use persist::{State, Unsaved};
pub use sent::Sent;
use written::WriteNotes;

pub struct Cache {
    dir: PathBuf,
    data: PathBuf,
    state: State,
    unsaved: Unsaved,
    /// Identity and size of `state.bin`.
    snapshot: (SnapshotId, u64),
    /// Changes since `state.bin`, if there are any.
    log: Option<StateLog>,
    /// The journal as it is on disk.
    saved_journal: Vec<JournalOp>,
    /// Paths that have content according to the state on disk.
    claimed: HashSet<String>,
    /// Those of them that do not any more since that `appended`.
    unclaimed: HashMap<String, u64>,
    /// Number of the last change written to `log`, and of the last one known
    /// to survive a power loss.
    appended: u64,
    synced: u64,
    /// Paths recently changed by us (numbered by `moment`), so that late
    /// server answers about them can be recognized: see `changed_since`.
    changes: RecentPaths,
    /// Paths the server has reported as changed: see `check_answer`.
    notices: RecentPaths,
    /// The paths in the journal.
    journal_paths: PathSet,
    /// Paths of queued creations that the server may have applied already,
    /// unknown to us. See [`Cache::note_unconfirmed`].
    unconfirmed: HashSet<String>,
    /// Bytes each cached content takes (if any), and their sum, except for
    /// what is `Unsaved::resized`.
    usage: HashMap<String, u64>,
    total_usage: u64,
    write_notes: WriteNotes,
}

const MAX_CHANGES: usize = 1024;

/// The last [`MAX_CHANGES`] paths something happened to.
#[derive(Default)]
struct RecentPaths {
    paths: VecDeque<String>,
    /// How many there have been in all.
    count: u64,
}

impl RecentPaths {
    fn note(&mut self, path: &str) {
        if self.paths.len() == MAX_CHANGES {
            self.paths.pop_front();
        }
        self.paths.push_back(path.to_string());
        self.count += 1;
    }

    /// Whether `path`, something above it or (with `below`) something in it is
    /// among those noted after the first `count`. If in doubt it is.
    fn since(&self, count: u64, path: &str, below: bool) -> bool {
        let new = (self.count - count) as usize;
        new > self.paths.len()
            || self.paths.iter().rev().take(new).any(|p| is_within(path, p) || below && is_within(p, path))
    }
}

/// See [`Cache::moment`].
#[derive(Clone, Copy)]
pub struct Moment {
    changes: u64,
    notices: u64,
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

fn random_id() -> String {
    let mut b = [0u8; 16];
    if fs::File::open("/dev/urandom").and_then(|mut f| io::Read::read_exact(&mut f, &mut b)).is_err() {
        b[..8].copy_from_slice(&now_ms().to_le_bytes());
    }
    hex::encode(b)
}

fn io_inode(md: &fs::Metadata) -> u64 {
    std::os::unix::fs::MetadataExt::ino(md)
}

/// Placeholder attributes for entries that only exist locally.
pub fn synthetic_attr(kind: FileKind, perm: u16, size: u64) -> Attr {
    let now = Timestamp::now();
    Attr {
        kind,
        size,
        perm,
        nlink: if kind == FileKind::Dir { 2 } else { 1 },
        atime: now,
        mtime: now,
        ctime: now,
        version: Version { ino: 0, size, mtime: now },
    }
}

impl Cache {
    pub fn open(dir: &Path) -> io::Result<Cache> {
        use std::os::unix::fs::PermissionsExt;
        let data = dir.join("data");
        fs::create_dir_all(&data)?;
        fs::create_dir_all(dir.join("conflicts"))?;
        // Cached contents of a root mount must not be readable by other local
        // users, whatever the umask: the cache directory is private.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let state = Self::load(dir)?;
        let mut cache = Cache {
            dir: dir.to_path_buf(),
            data,
            state,
            unsaved: Unsaved::everything(),
            snapshot: Default::default(),
            log: None,
            saved_journal: Vec::new(),
            claimed: HashSet::new(),
            unclaimed: HashMap::new(),
            appended: 0,
            synced: 0,
            changes: RecentPaths::default(),
            notices: RecentPaths::default(),
            journal_paths: PathSet::default(),
            unconfirmed: HashSet::new(),
            usage: HashMap::new(),
            total_usage: 0,
            write_notes: WriteNotes::new(dir),
        };
        if cache.state.client_id.is_empty() {
            cache.state.client_id = random_id();
        }
        cache.recover();
        cache.ensure_root();
        cache.reindex_journal();
        // We may have ended while waiting for the answer.
        cache.unconfirmed = cache.state.journal.iter().filter_map(JournalOp::creates).map(str::to_string).collect();
        cache.unsaved.resized = cache.state.entries.keys().cloned().collect();
        cache.save()?;
        cache.write_notes.discard_left_over();
        Ok(cache)
    }

    /// `blocks` of the incomplete data file with this inode are written. They
    /// have to be known after a crash, see [`WriteNotes`].
    pub fn note_written(&mut self, inode: u64, blocks: std::ops::Range<u64>) -> io::Result<()> {
        self.write_notes.note(inode, blocks)
    }

    /// `Entry::dirty_blocks` of the file is saved, or the file is gone.
    pub fn forget_written(&mut self, inode: u64) {
        self.write_notes.forget(inode);
    }

    /// After a crash, dirty files may lack a journal entry (they were open).
    fn recover(&mut self) {
        // The state is that from before the rename, so the files have to be, too.
        let undone = match self.state.moving.take() {
            Some(m) => {
                tracing::info!(m.from, m.to, "undoing an unfinished rename in the cache");
                self.undo_move(&m)
            }
            None => Ok(()),
        };
        if let Err(e) = undone.and_then(|()| remove_any(&self.replaced_path())) {
            tracing::error!("cleaning up after a rename in the cache: {e}");
        }
        // Removed here just before we ended: see `remove_and_save`.
        for op in &self.state.journal {
            if let JournalOp::Unlink { path, .. } = op {
                let data = self.data_path(path);
                if !op.is_unlink_own() && !self.state.entries.contains_key(path) && data.is_file() {
                    if let Err(e) = remove_any(&data) {
                        tracing::warn!(path, "removing cached data failed: {e}");
                    }
                }
            }
        }
        // Uploaded and dropped, or created, just before a power loss that made
        // the disk forget one half of it.
        let lost = |p: &str, e: &Entry| {
            e.dirty && e.has_any_data() && e.attr.kind == FileKind::File && !self.data.join(on_disk(p)).is_file()
        };
        let lost: Vec<String> = self.state.entries.iter().filter(|(p, e)| lost(p, e)).map(|(p, _)| p.clone()).collect();
        for path in lost {
            tracing::warn!(path, "the local copy of a changed file is gone, nothing to upload");
            self.state.journal.retain(|op| *op != JournalOp::Put { path: path.clone() });
            let e = self.state.entries.get_mut(&path).unwrap();
            e.dirty = false;
            e.drop_content();
            if e.local_only {
                self.remove_tree(&path);
            }
        }
        self.recover_incomplete();
        let mut missing: Vec<String> = self
            .state
            .entries
            .iter()
            .filter(|(_, e)| e.dirty && e.has_any_data() && e.attr.kind == FileKind::File)
            .map(|(p, _)| p.clone())
            .filter(|p| !self.state.journal.contains(&JournalOp::Put { path: p.clone() }))
            .collect();
        missing.sort();
        for path in missing {
            tracing::info!(path, "recovering unsynced local changes");
            self.state.journal.push(JournalOp::Put { path });
        }
        // Block-level change tracking may not have been saved: upload whole files.
        for e in self.state.entries.values_mut() {
            if e.dirty && !e.is_incomplete() {
                e.dirty_blocks = None;
                e.keep_limit = None;
            }
        }
        // Data files removed or replaced shortly before the crash.
        let data = &self.data;
        for (path, e) in &mut self.state.entries {
            if e.evictable() {
                let size = fs::symlink_metadata(data.join(on_disk(path))).ok().filter(|m| m.is_file()).map(|m| m.len());
                if size.is_none() || size != e.content.map(|v| v.size) {
                    tracing::info!(path, "cached content is not usable any more");
                    e.drop_content();
                }
            }
        }
    }

    /// Of files that were written without being complete, only what is known to
    /// have been written counts. All else is fetched again: it may not have
    /// reached the disk, or have been overwritten just before we ended.
    fn recover_incomplete(&mut self) {
        let notes = self.write_notes.left_over();
        if !notes.is_empty() {
            let data = &self.data;
            // Not cached, but there is a file: it was opened with `O_TRUNC`.
            for (path, e) in &mut self.state.entries {
                if e.attr.kind == FileKind::File && !e.has_any_data() {
                    let inode = fs::symlink_metadata(data.join(on_disk(path))).ok().map(|md| io_inode(&md));
                    if inode.is_some_and(|i| notes.contains_key(&i)) {
                        e.content = Some(e.attr.version);
                        e.has_data = true;
                        e.dirty = true;
                    }
                }
            }
        }
        let paths: Vec<String> =
            self.state.entries.iter().filter(|(_, e)| e.dirty && e.is_incomplete()).map(|(p, _)| p.clone()).collect();
        for path in paths {
            let queued = self.state.journal.contains(&JournalOp::Put { path: path.clone() });
            if let Err(e) = self.recover_written(&path, queued, &notes) {
                tracing::error!(path, "recovering a changed file: {e}");
            }
        }
    }

    fn recover_written(&mut self, path: &str, queued: bool, notes: &HashMap<u64, BlockSet>) -> io::Result<()> {
        let file = open_data(&self.data_path(path))?;
        let md = file.metadata()?;
        let Some(e) = self.state.entries.get_mut(path) else { return Ok(()) };
        let mut size = md.len();
        let kept = e.kept_size();
        let dirty = e.dirty_blocks.get_or_insert_default();
        if let Some(noted) = notes.get(&io_inode(&md)) {
            dirty.union(noted);
        }
        if size > kept && kept % BLOCK_SIZE != 0 && !dirty.contains(kept / BLOCK_SIZE) {
            // Extended by a write that was not noted, so it is not to be kept.
            size = kept;
            file.set_len(size)?;
        }
        if size < kept {
            e.limit_kept(size);
        }
        let dirty = e.dirty_blocks.clone().unwrap_or_default();
        let unchanged = dirty.is_empty() && !queued && Some(size) == e.content.map(|v| v.size) && e.keep_limit.is_none();
        if unchanged {
            e.dirty = false;
            e.drop_content();
        } else {
            e.present = dirty;
            file.sync_all()?;
        }
        Ok(())
    }

    pub fn ensure_root(&mut self) {
        if !self.state.entries.contains_key("") {
            let mut e = Entry::new(synthetic_attr(FileKind::Dir, 0o755, 0));
            e.refreshed_ms = 0;
            self.state.entries.insert(String::new(), e);
            self.unsaved.whole("");
        }
    }

    pub fn client_id(&self) -> &str {
        &self.state.client_id
    }

    pub fn access(&self) -> Option<Access> {
        self.state.access
    }

    pub fn set_access(&mut self, a: Access) {
        if self.state.access != Some(a) {
            self.state.access = Some(a);
            self.unsaved.access = true;
        }
    }

    pub fn get(&self, path: &str) -> Option<&Entry> {
        self.state.entries.get(path)
    }

    pub fn get_mut(&mut self, path: &str) -> Option<&mut Entry> {
        let e = self.state.entries.get_mut(path)?;
        self.unsaved.entry(path);
        Some(e)
    }

    /// `path` is a new directory: it has no children yet.
    pub fn set_empty_dir(&mut self, path: &str) {
        if let Some(e) = self.state.entries.get_mut(path) {
            e.children = Some(BTreeSet::new());
            e.listed_ms = now_ms();
            self.unsaved.whole(path);
        }
    }

    pub fn is_fresh(&self, path: &str, ttl: Duration) -> bool {
        self.get(path).is_some_and(|e| now_ms().saturating_sub(e.refreshed_ms) < ttl.as_millis() as u64)
    }

    /// Attributes as the user should see them: local size/mtime for dirty data.
    pub fn effective_attr(&self, path: &str) -> Option<Attr> {
        let e = self.get(path)?;
        let mut attr = e.attr.clone();
        if attr.kind == FileKind::File && e.has_local_copy() {
            if let Ok(md) = fs::metadata(self.data_path(path)) {
                attr.size = md.len();
                // Without changes the local file has the time it was fetched.
                if let (true, Ok(m)) = (e.dirty || e.local_only, md.modified()) {
                    attr.mtime = Timestamp::from_system_time(m);
                }
            }
        }
        Some(attr)
    }

    /// Record that we changed `path` (or what is below it), here or on the server.
    pub fn note_change(&mut self, path: &str) {
        self.changes.note(path);
    }

    /// To be taken before asking the server.
    pub fn moment(&self) -> Moment {
        Moment { changes: self.changes.count, notices: self.notices.count }
    }

    /// Whether we changed `path` (with `below`: or anything in that directory)
    /// after `since`. An answer the server gave meanwhile may describe the
    /// state before: it must not bring back a removed file or hide a new one.
    pub fn changed_since(&self, since: Moment, path: &str, below: bool) -> bool {
        self.changes.since(since.changes, path, below)
    }

    /// The server says that `path` was changed.
    pub fn note_notified(&mut self, path: &str) {
        self.notices.note(path);
        for p in [path, parent(path)] {
            self.mark_outdated(p);
        }
    }

    /// What is known of `path` is to be asked again.
    pub fn mark_outdated(&mut self, path: &str) {
        if let Some(e) = self.state.entries.get_mut(path) {
            e.refreshed_ms = 0;
            e.listed_ms = 0;
        }
    }

    /// The server has answered about `path` (`below`: with its listing). If it
    /// has reported a change since it was asked, the answer may be older than
    /// that: good enough for now, but not to be used any longer.
    pub fn check_answer(&mut self, asked: Moment, path: &str, below: bool) {
        if self.notices.since(asked.notices, path, below) {
            self.mark_outdated(path);
        }
    }

    /// Insert an entry, registering it with its parent's listing.
    pub fn insert(&mut self, path: &str, entry: Entry) {
        if !path.is_empty() {
            if let Some(p) = self.state.entries.get_mut(parent(path)) {
                if let Some(children) = p.children.as_mut() {
                    if children.insert(file_name(path).to_string()) {
                        self.unsaved.child(parent(path), file_name(path), true);
                    }
                }
            }
        }
        self.state.entries.insert(path.to_string(), entry);
        self.unsaved.whole(path);
    }

    /// Record fresh server attributes for `path`.
    pub fn update_attr(&mut self, path: &str, attr: Attr) {
        let data = self.data_path(path);
        if self.get(path).is_some_and(|e| e.attr.kind != attr.kind) && self.has_local_changes(path) {
            // E.g. a file has replaced a directory in which files were changed
            // here. Those come first: their uploads fail, which moves them to
            // `conflicts/`, then the name is the server's.
            if let Some(e) = self.state.entries.get_mut(path) {
                e.refreshed_ms = now_ms();
            }
            return;
        }
        let mut was_dir = false;
        match self.state.entries.get_mut(path) {
            Some(e) => {
                // The time alone is not worth saving: after a restart all
                // attributes are fetched again.
                if e.attr != attr || e.local_only {
                    self.unsaved.entry(path);
                }
                if e.attr.kind != attr.kind {
                    was_dir = e.is_dir();
                    let _ = remove_any(&data);
                    e.drop_content();
                    e.children = None;
                    e.link = None;
                    self.unsaved.whole(path);
                }
                if e.attr.kind == FileKind::Symlink && e.attr.version != attr.version {
                    e.link = None;
                }
                e.own_perm &= e.dirty && attr.kind == FileKind::File;
                let perm = if e.own_perm { e.attr.perm } else { attr.perm };
                e.attr = Attr { perm, ..attr };
                e.local_only = false;
                e.refreshed_ms = now_ms();
            }
            None => self.insert(path, Entry::new(attr)),
        }
        if was_dir {
            // What was in it is gone as well.
            self.state.entries.retain(|p, _| {
                let keep = p == path || !is_within(p, path);
                if !keep {
                    self.unsaved.whole(p);
                }
                keep
            });
        }
    }

    /// Replace the known listing of directory `path` with the server's.
    pub fn set_listing(&mut self, path: &str, entries: Vec<DirEntry>) {
        self.merge_listing(path, entries, &BTreeSet::new());
    }

    /// `set_listing`, but for the children named in `queued` what is known here
    /// counts: the server does not reflect queued changes to them yet.
    pub fn merge_listing(&mut self, path: &str, mut entries: Vec<DirEntry>, queued: &BTreeSet<String>) {
        entries.retain(|e| !queued.contains(&e.name));
        let mut names: BTreeSet<String> = entries.iter().map(|e| e.name.clone()).collect();
        let on_server = names.len();
        names.extend(queued.iter().filter(|n| self.get(&join(path, n)).is_some()).cloned());
        let gone: Vec<&String> = self.get(path).and_then(|e| e.children.as_ref()).into_iter().flatten().filter(|n| !names.contains(*n)).collect();
        if !gone.is_empty() {
            let local = self.local_children(path);
            let gone = gone.into_iter().filter(|n| !local.contains(*n)).map(|n| join(path, n)).filter(|p| self.get(p).is_some());
            self.remove_trees(&gone.collect::<Vec<_>>());
        }
        for e in entries {
            let child = join(path, &e.name);
            let ctime = e.attr.ctime;
            self.update_attr(&child, e.attr);
            if e.no_xattrs && !self.get(&child).and_then(|c| c.xattrs.as_ref()).is_some_and(|x| x.ctime == ctime && x.list.is_empty()) {
                if let Some(c) = self.get_mut(&child) {
                    c.set_xattrs(ctime, XattrList::new());
                }
            }
            if e.link.is_some() && self.get(&child).is_some_and(|c| c.attr.kind == FileKind::Symlink && c.link != e.link) {
                self.get_mut(&child).unwrap().link = e.link;
            }
        }
        let mut keep = names;
        // Children that only exist locally (or have unsynced data) stay visible.
        keep.extend(self.local_children(path));
        // Ask again soon: they may be gone as soon as nothing local is left.
        let listed_ms = if keep.len() == on_server { now_ms() } else { 0 };
        if let Some(dir) = self.state.entries.get_mut(path) {
            match &dir.children {
                Some(known) => {
                    self.unsaved.entry(path);
                    for name in known.symmetric_difference(&keep) {
                        self.unsaved.child(path, name, keep.contains(name));
                    }
                }
                None => self.unsaved.whole(path),
            }
            dir.children = Some(keep);
            dir.listed_ms = listed_ms;
        }
    }

    /// Names in directory `path` of what is not just a copy of what the server
    /// has, or contains such.
    fn local_children(&self, path: &str) -> BTreeSet<String> {
        let local = self.state.entries.iter().filter(|(_, e)| e.is_local());
        local.filter_map(|(p, _)| child_towards(path, p)).map(str::to_string).collect()
    }

    /// Whether something at or below `path` is not just a copy of what the
    /// server has.
    pub fn has_local_changes(&self, path: &str) -> bool {
        if let Some(e) = self.get(path).filter(|e| !e.is_dir()) {
            return e.is_local();
        }
        self.state.entries.iter().any(|(p, e)| e.is_local() && is_within(p, path))
    }

    /// Whether all children of `path` are known; [`Cache::children`] may be
    /// incomplete otherwise.
    pub fn knows_children(&self, path: &str) -> bool {
        self.get(path).is_some_and(|e| e.children.is_some())
    }

    /// Names and entries of the known children of `path`.
    pub fn children(&self, path: &str) -> Vec<(String, &Entry)> {
        let mut out: Vec<(String, &Entry)> = match self.get(path).and_then(|e| e.children.as_ref()) {
            Some(names) => names.iter().filter_map(|n| self.get(&join(path, n)).map(|e| (n.clone(), e))).collect(),
            None => self
                .state
                .entries
                .iter()
                .filter(|(p, _)| !p.is_empty() && parent(p) == path)
                .map(|(p, e)| (file_name(p).to_string(), e))
                .collect(),
        };
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn listing_fresh(&self, path: &str, ttl: Duration) -> bool {
        self.get(path)
            .is_some_and(|e| e.children.is_some() && now_ms().saturating_sub(e.listed_ms) < ttl.as_millis() as u64)
    }

    /// Forget `path` and everything below it, including cached data.
    pub fn remove_tree(&mut self, path: &str) {
        self.remove_trees(&[path.to_string()]);
    }

    /// [`Cache::remove_tree`] for what the user has removed, and save that.
    ///
    /// Unsent changes are deleted only after that: else a power loss between
    /// would leave a state that has the file but not its content, and nothing
    /// of the removal.
    pub fn remove_and_save(&mut self, path: &str) {
        let unsent = self.get(path).is_some_and(|e| !e.is_dir() && e.is_local());
        if unsent { self.forget_trees(&[path.to_string()]) } else { self.remove_tree(path) }
        let saved = self.save();
        if let Err(e) = &saved {
            tracing::error!("saving cache state: {e}");
        }
        // On a full disk nothing could ever be saved again if this was kept.
        let full = |e: &io::Error| e.kind() == io::ErrorKind::StorageFull;
        if unsent && saved.as_ref().err().is_none_or(full) {
            if let Err(e) = remove_any(&self.data_path(path)) {
                tracing::warn!(path, "removing cached data failed: {e}");
            }
        }
    }

    /// Make room for a new directory at `path` and create it in `data/`.
    pub fn create_data_dir(&mut self, path: &str) -> io::Result<()> {
        let data = self.data_path(path);
        if self.get(path).is_none() && fs::symlink_metadata(&data).is_ok_and(|m| !m.is_dir()) {
            // Left over: see `remove_and_save`.
            remove_any(&data)?;
        }
        fs::create_dir_all(data)
    }

    /// [`Cache::remove_tree`] for several paths at once, which none of the
    /// others contains.
    fn remove_trees(&mut self, paths: &[String]) {
        self.forget_trees(paths);
        for path in paths.iter().filter(|p| !p.is_empty()) {
            if let Err(e) = remove_any(&self.data_path(path)) {
                tracing::warn!(path, "removing cached data failed: {e}");
            }
        }
    }

    /// `remove_trees` without the data files.
    fn forget_trees(&mut self, paths: &[String]) {
        let mut dirs = HashSet::new();
        for path in paths {
            self.note_change(path);
            match self.state.entries.get(path) {
                // Nothing is below it: no search.
                Some(e) if !e.is_dir() => {
                    self.state.entries.remove(path);
                    self.unsaved.whole(path);
                }
                _ => {
                    dirs.insert(path.as_str());
                }
            }
        }
        if !dirs.is_empty() {
            self.state.entries.retain(|p, _| {
                let keep = p.is_empty() || !lineage(p).any(|p| dirs.contains(p));
                if !keep {
                    self.unsaved.whole(p);
                }
                keep
            });
        }
        for path in paths.iter().filter(|p| !p.is_empty()) {
            if let Some(p) = self.state.entries.get_mut(parent(path)) {
                if p.children.as_mut().is_some_and(|c| c.remove(file_name(path))) {
                    self.unsaved.child(parent(path), file_name(path), false);
                }
            }
        }
    }

    /// Move `from` (and its subtree, including cached data) to `to`.
    pub fn rename_tree(&mut self, from: &str, to: &str) -> io::Result<()> {
        if from == to {
            return Ok(());
        }
        self.move_data(from, to)?;
        self.state.moving = None;
        self.unsaved.moving = true;
        if self.get(to).is_some() {
            self.forget_trees(&[to.to_string()]);
        }
        self.note_change(from);
        self.note_change(to);
        let moved: Vec<String> = match self.get(from) {
            Some(e) if !e.is_dir() => vec![from.to_string()],
            _ => self.state.entries.keys().filter(|p| is_within(p, from)).cloned().collect(),
        };
        for p in moved {
            let e = self.state.entries.remove(&p).unwrap();
            let new = rebase(&p, from, to);
            self.unsaved.whole(&p);
            self.unsaved.whole(&new);
            self.state.entries.insert(new, e);
        }
        if let Some(p) = self.state.entries.get_mut(parent(from)) {
            if p.children.as_mut().is_some_and(|c| c.remove(file_name(from))) {
                self.unsaved.child(parent(from), file_name(from), false);
            }
        }
        if let Some(p) = self.state.entries.get_mut(parent(to)) {
            if p.children.as_mut().is_some_and(|c| c.insert(file_name(to).to_string())) {
                self.unsaved.child(parent(to), file_name(to), true);
            }
        }
        Ok(())
    }

    /// Mark all metadata stale (after reconnecting). Not saved: after a restart
    /// this happens again before the server is used.
    pub fn invalidate_all(&mut self) {
        self.notices.note("");
        for e in self.state.entries.values_mut() {
            e.refreshed_ms = 0;
            e.listed_ms = 0;
        }
    }

    /// Number of entries (files, directories, symlinks) known to the cache.
    pub fn entry_count(&self) -> usize {
        self.state.entries.len()
    }

    /// Rename the file `from`, whose content is cached completely, over the
    /// file `to` that exists on the server (e.g. an editor saving through a
    /// temporary file). Queued as an upload to `to` based on its replaced
    /// version, then the removal of `from`: the server replaces `to`
    /// atomically, it is never missing or empty.
    pub fn replace_file(&mut self, from: &str, to: &str) -> io::Result<()> {
        let source = self.get(from).filter(|e| !e.local_only).map(|e| e.removal_base());
        let base = self.get(to).and_then(Entry::removal_base);
        let attributes = |c: &Cache, path| c.get(path).and_then(|e| e.xattrs.as_ref()).map(|x| x.list.clone());
        let (ours, replaced) = (attributes(self, from), attributes(self, to));
        self.rename_tree(from, to)?;
        self.drop_data_ops_within(from);
        self.drop_data_ops_within(to);
        if let Some(e) = self.get_mut(to) {
            e.local_only = false;
            e.dirty = true;
            e.content = base;
            // Changes are not known relative to `base`: upload the whole file.
            e.dirty_blocks = None;
            e.keep_limit = None;
        }
        self.push_op(JournalOp::Put { path: to.to_string() });
        // For the server `to` stays the same file, with its extended attributes.
        if let Some(ours) = ours {
            let gone = replaced.into_iter().flatten().filter(|(name, _)| !ours.contains_key(name)).map(|(name, _)| (name, None));
            let ops: Vec<_> = gone.chain(ours.iter().map(|(name, value)| (name.clone(), Some(value.clone())))).collect();
            for (name, value) in ops {
                self.push_op(JournalOp::SetXattr { path: to.to_string(), name, value });
            }
        }
        if let Some(base) = source {
            self.push_op(JournalOp::Unlink { path: from.to_string(), base });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
