//! What is saved and how: `state.bin`, `state.log`, and which content is safe on
//! the disk.

use std::{fs, io, path::Path, sync::Arc, collections::{BTreeMap, BTreeSet, HashMap, HashSet}};

use rosefs_proto::{Access, Version};
use serde::{Deserialize, Serialize};

use crate::{bin_format, blocks::BlockSet, statelog::{self, StateLog}};
use super::{Cache, data::same_file, entry::Entry, journal::JournalOp, now_ms, sent::Sent};

/// Bump when [`State`] or [`Delta`] (or anything inside them) changes layout.
const STATE_FORMAT: u32 = 7;

/// What to append to a [`State`] or [`Delta`] of an older format: the last
/// fields it lacks. Empty, a map or list is a length of 0 (`u64`), an option
/// one byte. `None`: this format cannot be read.
pub(super) fn missing_in_format(format: u32) -> Option<&'static [u8]> {
    match format {
        // `sent`, `copies`, `moving`
        3 => Some(&[0; 17]),
        // `moving`
        4 => Some(&[0; 1]),
        // 5: without `JournalOp::Symlink`. 6: without what follows that, the later
        // `FileKind`s, and `Entry::xattrs` (see `bin_format::added_in_7`).
        5 | 6 => Some(&[]),
        STATE_FORMAT => Some(&[]),
        _ => None,
    }
}

#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq)]
pub(super) struct State {
    pub(super) client_id: String,
    pub(super) entries: HashMap<String, Entry>,
    pub(super) journal: Vec<JournalOp>,
    pub(super) access: Option<Access>,
    /// Uploads whose outcome is unknown, by the name on the server.
    pub(super) sent: HashMap<String, Vec<Sent>>,
    /// Names of conflict copies that may have been sent already, by path.
    pub(super) copies: HashMap<String, String>,
    /// The data files are being renamed: see [`Cache::move_data`].
    pub(super) moving: Option<Move>,
}

/// A rename in `data/` that the rest of the saved state does not know of yet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub(super) struct Move {
    pub(super) from: String,
    pub(super) to: String,
    /// There is something to move at `from`.
    pub(super) data: bool,
}

/// The changes of one [`Cache::save`]. Values are absolute, not relative.
#[derive(Serialize, Deserialize)]
pub(super) struct Delta {
    entries: Vec<(String, EntryDelta)>,
    journal: Option<JournalDelta>,
    access: Option<Access>,
    /// Empty: removed.
    sent: Vec<(String, Vec<Sent>)>,
    copies: Vec<(String, Option<String>)>,
    moving: Option<Move>,
}

#[derive(Serialize, Deserialize)]
enum EntryDelta {
    Removed,
    /// `entry` comes without its `children`.
    Set { entry: Box<Entry>, children: ChildrenDelta },
}

/// Separate from the entry: a directory may have very many children.
#[derive(Serialize, Deserialize)]
enum ChildrenDelta {
    Same,
    All(Option<BTreeSet<String>>),
    /// Names added (`true`) or removed.
    Edit(BTreeMap<String, bool>),
}

/// Replaces what is between the first `head` and the last `tail` ops.
#[derive(Serialize, Deserialize)]
struct JournalDelta {
    head: usize,
    tail: usize,
    ops: Vec<JournalOp>,
}

impl JournalDelta {
    fn between(old: &[JournalOp], new: &[JournalOp]) -> Option<Self> {
        if old == new {
            return None;
        }
        let head = old.iter().zip(new).take_while(|(a, b)| a == b).count();
        let tail = old[head..].iter().rev().zip(new[head..].iter().rev()).take_while(|(a, b)| a == b).count();
        Some(JournalDelta { head, tail, ops: new[head..new.len() - tail].to_vec() })
    }

    fn fits(&self, journal: &[JournalOp]) -> bool {
        self.head.checked_add(self.tail).is_some_and(|kept| kept <= journal.len())
    }

    /// Requires `fits`.
    fn apply(self, journal: &mut Vec<JournalOp>) {
        journal.splice(self.head..journal.len() - self.tail, self.ops);
    }
}

impl State {
    /// Whether `delta` was made for this state.
    fn fits(&self, delta: &Delta) -> bool {
        delta.journal.as_ref().is_none_or(|j| j.fits(&self.journal))
            && delta.entries.iter().all(|(path, change)| match change {
                EntryDelta::Set { children: ChildrenDelta::Edit(_), .. } => {
                    self.entries.get(path).is_some_and(|e| e.children.is_some())
                }
                _ => true,
            })
    }

    /// Requires `fits`.
    fn apply(&mut self, delta: Delta) {
        for (path, change) in delta.entries {
            match change {
                EntryDelta::Removed => {
                    self.entries.remove(&path);
                }
                EntryDelta::Set { mut entry, children } => {
                    let known = self.entries.get_mut(&path).and_then(|e| e.children.take());
                    entry.children = match children {
                        ChildrenDelta::Same => known,
                        ChildrenDelta::All(names) => names,
                        ChildrenDelta::Edit(edits) => {
                            let mut names = known.unwrap_or_default();
                            for (name, present) in edits {
                                if present { names.insert(name) } else { names.remove(&name) };
                            }
                            Some(names)
                        }
                    };
                    self.entries.insert(path, *entry);
                }
            }
        }
        for (path, sent) in delta.sent {
            if sent.is_empty() { self.sent.remove(&path) } else { self.sent.insert(path, sent) };
        }
        for (path, copy) in delta.copies {
            match copy {
                Some(copy) => self.copies.insert(path, copy),
                None => self.copies.remove(&path),
            };
        }
        self.access = delta.access;
        self.moving = delta.moving;
        if let Some(j) = delta.journal {
            j.apply(&mut self.journal);
        }
    }
}

#[derive(Default)]
pub(super) enum ChildrenChange {
    #[default]
    Same,
    Edits(BTreeMap<String, bool>),
    All,
}

/// What has to be written by the next [`Cache::save`]. Every change of
/// [`State`] must be recorded here, or it is lost at a restart.
#[derive(Default)]
pub(super) struct Unsaved {
    /// Write a new `state.bin`.
    pub(super) all: bool,
    /// Entries set or removed.
    pub(super) entries: HashMap<String, ChildrenChange>,
    pub(super) journal: bool,
    pub(super) access: bool,
    pub(super) moving: bool,
    /// Changed keys of the maps of the same name.
    pub(super) sent: HashSet<String>,
    pub(super) copies: HashSet<String>,
    /// Entries that may take another amount of space than `Cache::usage` says.
    /// Not saved, but found out in the same way.
    pub(super) resized: HashSet<String>,
}

impl Unsaved {
    pub(super) fn everything() -> Self {
        Unsaved { all: true, ..Default::default() }
    }

    /// All is saved.
    fn clear(&mut self) {
        *self = Unsaved { resized: std::mem::take(&mut self.resized), ..Default::default() };
    }

    pub(super) fn resized(&mut self, path: &str) {
        if !self.resized.contains(path) {
            self.resized.insert(path.to_string());
        }
    }

    fn is_empty(&self) -> bool {
        !self.all
            && !self.journal
            && !self.access
            && !self.moving
            && self.entries.is_empty()
            && self.sent.is_empty()
            && self.copies.is_empty()
    }

    /// Something other than the children of `path` changed.
    pub(super) fn entry(&mut self, path: &str) {
        self.resized(path);
        if !self.entries.contains_key(path) {
            self.entries.insert(path.to_string(), ChildrenChange::Same);
        }
    }

    /// `path` was added, removed or got a new listing.
    pub(super) fn whole(&mut self, path: &str) {
        self.resized(path);
        self.entries.insert(path.to_string(), ChildrenChange::All);
    }

    pub(super) fn child(&mut self, path: &str, name: &str, present: bool) {
        self.entry(path);
        match self.entries.get_mut(path).unwrap() {
            ChildrenChange::All => {}
            ChildrenChange::Edits(edits) => {
                edits.insert(name.to_string(), present);
            }
            same => *same = ChildrenChange::Edits(BTreeMap::from([(name.to_string(), present)])),
        }
    }
}

/// See [`Cache::start_sync`].
pub struct SyncedContent {
    version: Version,
    blocks: BlockSet,
}

/// `state.log` is merged into `state.bin` when it exceeds this and the size of
/// `state.bin`: the cost of rewriting stays proportional to what is appended.
pub(super) const MIN_LOG_LIMIT: u64 = 1 << 20;

impl Cache {
    /// Read `state.bin` and the changes in `state.log`. The caller has to
    /// write a new `state.bin`, a damaged log cannot be continued.
    pub(super) fn load(dir: &Path) -> io::Result<State> {
        let state_path = dir.join("state.bin");
        let bytes = match fs::read(&state_path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Should not exist without `state.bin`.
                statelog::keep_copy(dir, "orphaned")?;
                return Ok(State::default());
            }
            Err(e) => return Err(e),
        };
        // Only the last fields are missing in the older formats.
        let format = bin_format::deserialize::<u32>(&bytes).unwrap_or_default();
        let missing = missing_in_format(format);
        let complete = |bytes: &[u8]| [bytes, missing.unwrap_or_default()].concat();
        let mut state = match bin_format::deserialize_as::<(u32, State)>(format, &complete(&bytes)) {
            Ok((_, s)) if missing.is_some() => s,
            other => {
                // Never silently drop a journal of offline changes: keep the
                // old files next to the new ones for manual recovery.
                let keep = dir.join(format!("state.bin.unreadable-{}", now_ms()));
                let why = match other {
                    Ok((v, _)) => format!("format {v}, expected {STATE_FORMAT}"),
                    Err(e) => e.to_string(),
                };
                tracing::error!("cache state unreadable ({why}); starting fresh, old state kept as {}", keep.display());
                statelog::keep_copy(dir, "unreadable")?;
                fs::rename(&state_path, &keep)?;
                return Ok(State::default());
            }
        };
        let log = statelog::read(dir, &statelog::snapshot_id(&bytes))?;
        let mut damaged = log.damaged;
        for record in log.records {
            match bin_format::deserialize_as::<Delta>(format, &complete(&record)) {
                Ok(delta) if state.fits(&delta) => state.apply(delta),
                _ => {
                    damaged = true;
                    break;
                }
            }
        }
        if damaged {
            // Normal after a crash while saving: that save was not finished.
            tracing::warn!("the end of the cache state log is unreadable, using what precedes it");
            statelog::keep_copy(dir, "damaged")?;
        }
        Ok(state)
    }

    /// Write all changes to disk, usually by appending them to `state.log`.
    /// They are durable when this returns: the journal of offline changes
    /// must survive a power loss.
    pub fn save(&mut self) -> io::Result<()> {
        self.append()?;
        if let Some((n, file)) = self.pending_sync() {
            match file.sync_data() {
                Ok(()) => self.mark_synced(n),
                Err(e) => self.sync_failed(e)?,
            }
        }
        Ok(())
    }

    /// The first half of [`Cache::save`]: the changes survive the end of this
    /// process, but not yet a power loss.
    pub fn append(&mut self) -> io::Result<()> {
        if self.unsaved.is_empty() {
            return Ok(());
        }
        if !self.unsaved.all {
            let delta = self.delta();
            let bytes = bin_format::serialize(&delta).map_err(io::Error::other)?;
            let size = self.log.as_ref().map_or(0, StateLog::size) + bytes.len() as u64;
            if size <= self.snapshot.1.max(MIN_LOG_LIMIT) {
                let result = match &mut self.log {
                    Some(log) => log.append(&bytes),
                    None => StateLog::create(&self.dir, &self.snapshot.0, &bytes).map(|log| self.log = Some(log)),
                };
                match result {
                    Ok(()) => {
                        self.appended += 1;
                        if let Some(j) = delta.journal {
                            j.apply(&mut self.saved_journal);
                        }
                        for (path, change) in delta.entries {
                            match change {
                                EntryDelta::Set { entry, .. } if entry.has_any_data() => {
                                    self.unclaimed.remove(&path);
                                    self.claimed.insert(path);
                                }
                                _ if self.claimed.contains(&path) => {
                                    self.unclaimed.insert(path, self.appended);
                                }
                                _ => {}
                            }
                        }
                        self.unsaved.clear();
                        return Ok(());
                    }
                    Err(e) => tracing::warn!("appending to the cache state log failed, rewriting the state: {e}"),
                }
            }
        }
        self.save_all()
    }

    /// The log to sync, if something was appended since the last time, and the
    /// number to pass to `mark_synced` after that. Allows to wait for the disk
    /// without keeping the cache locked.
    pub fn pending_sync(&self) -> Option<(u64, Arc<fs::File>)> {
        let log = self.log.as_ref().filter(|_| self.appended > self.synced)?;
        Some((self.appended, log.file.clone()))
    }

    /// `pending_sync`, unless change `n` was synced meanwhile.
    pub fn pending_sync_since(&self, n: u64) -> Option<(u64, Arc<fs::File>)> {
        if self.synced >= n { None } else { self.pending_sync() }
    }

    pub fn mark_synced(&mut self, n: u64) {
        self.synced = self.synced.max(n);
        let claimed = &mut self.claimed;
        self.unclaimed.retain(|path, since| {
            let pending = *since > n;
            if !pending {
                claimed.remove(path);
            }
            pending
        });
    }

    /// Syncing the log failed: what it holds is uncertain, write all anew.
    pub fn sync_failed(&mut self, e: io::Error) -> io::Result<()> {
        tracing::warn!("syncing the cache state log failed, rewriting the state: {e}");
        self.save_all()
    }

    /// Merge `state.log` into `state.bin`.
    pub fn checkpoint(&mut self) -> io::Result<()> {
        if self.log.is_none() && self.unsaved.is_empty() {
            return Ok(());
        }
        self.save_all()
    }

    fn save_all(&mut self) -> io::Result<()> {
        // Until this has succeeded the log must not be continued.
        self.unsaved.all = true;
        let mut complete = Vec::new();
        for (path, e) in self.state.entries.iter_mut().filter(|(_, e)| e.on_disk.is_some()) {
            complete.push((path.clone(), e.clone()));
            e.retain_on_disk();
        }
        let bytes = bin_format::serialize(&(STATE_FORMAT, &self.state)).map_err(io::Error::other);
        let claimed = self.state.entries.iter().filter(|(_, e)| e.has_any_data()).map(|(p, _)| p.clone()).collect();
        self.state.entries.extend(complete);
        let bytes = bytes?;
        // write + fsync + rename + fsync(dir). The log, still needed with the
        // old `state.bin`, is only removed after that.
        let tmp = self.dir.join("state.bin.tmp");
        let mut f = fs::File::create(&tmp)?;
        io::Write::write_all(&mut f, &bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, self.dir.join("state.bin"))?;
        fs::File::open(&self.dir)?.sync_all()?;
        self.log = None;
        statelog::remove(&self.dir);
        self.snapshot = (statelog::snapshot_id(&bytes), bytes.len() as u64);
        self.saved_journal.clone_from(&self.state.journal);
        self.claimed = claimed;
        self.unclaimed.clear();
        self.synced = self.appended;
        self.unsaved.clear();
        Ok(())
    }

    /// The unsaved changes.
    pub(super) fn delta(&mut self) -> Delta {
        let mut entries = Vec::with_capacity(self.unsaved.entries.len());
        for (path, change) in &self.unsaved.entries {
            let delta = match self.state.entries.get_mut(path) {
                None => EntryDelta::Removed,
                Some(e) => {
                    // Not cloned along with the entry, it may be large.
                    let names = e.children.take();
                    let mut entry = Box::new(e.clone());
                    entry.retain_on_disk();
                    let children = match change {
                        ChildrenChange::Same => ChildrenDelta::Same,
                        ChildrenChange::Edits(edits) => ChildrenDelta::Edit(edits.clone()),
                        ChildrenChange::All => ChildrenDelta::All(names.clone()),
                    };
                    e.children = names;
                    EntryDelta::Set { entry, children }
                }
            };
            entries.push((path.clone(), delta));
        }
        let journal = if self.unsaved.journal {
            JournalDelta::between(&self.saved_journal, &self.state.journal)
        } else {
            None
        };
        let sent = &self.state.sent;
        let copies = &self.state.copies;
        Delta {
            entries,
            journal,
            access: self.state.access,
            moving: self.state.moving.clone(),
            sent: self.unsaved.sent.iter().map(|p| (p.clone(), sent.get(p).cloned().unwrap_or_default())).collect(),
            copies: self.unsaved.copies.iter().map(|p| (p.clone(), copies.get(p).cloned())).collect(),
        }
    }

    /// The data file of `path` is about to be replaced: forget its content, on
    /// disk as well. Otherwise the new file would be taken for the complete
    /// old content if we end before the next save.
    pub fn disclaim(&mut self, path: &str) -> io::Result<()> {
        if let Some(e) = self.get_mut(path) {
            e.drop_content();
        }
        if self.claimed.contains(path) { self.save() } else { Ok(()) }
    }

    /// Whether the saved state may say that content of `path` is cached.
    pub fn is_claimed(&self, path: &str) -> bool {
        self.claimed.contains(path)
    }

    /// Files with cached content that is not synced yet.
    pub fn unsynced(&self) -> Vec<String> {
        self.state.entries.iter().filter(|(_, e)| e.on_disk.is_some()).map(|(p, _)| p.clone()).collect()
    }

    /// What a sync of the data file of `path` started now will cover.
    pub fn start_sync(&self, path: &str) -> Option<SyncedContent> {
        let e = self.get(path).filter(|e| e.on_disk.is_some())?;
        Some(SyncedContent { version: e.content?, blocks: e.cached_blocks() })
    }

    /// The sync of `file` has succeeded. Ignored if the content of `path` is
    /// a different one by now.
    pub fn finish_sync(&mut self, path: &str, file: &fs::File, synced: SyncedContent) {
        if !same_file(file, &self.data_path(path)) {
            return;
        }
        let Some(e) = self.state.entries.get_mut(path) else { return };
        if e.on_disk.is_none() || e.content != Some(synced.version) {
            return;
        }
        // More may have been fetched meanwhile.
        e.on_disk = (e.cached_blocks() != synced.blocks).then_some(synced.blocks);
        self.unsaved.entry(path);
    }
}
