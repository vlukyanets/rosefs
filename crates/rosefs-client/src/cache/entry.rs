//! What is known of a file, directory or symlink of the share.

use std::collections::{BTreeMap, BTreeSet};

use rosefs_proto::{Attr, FileKind, Timestamp, Version};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{bin_format::added_in_7, blocks::{BlockSet, blocks_for}};
use super::now_ms;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Entry {
    /// Last attributes known from the server (or synthesized offline).
    pub attr: Attr,
    /// Unix ms when `attr` was fetched; 0 = stale.
    pub refreshed_ms: u64,
    /// Server version the local data derives from.
    pub content: Option<Version>,
    /// The local data file holds the complete `content` (plus local changes).
    pub has_data: bool,
    /// Without `has_data`: blocks of `content` present in the sparse data file
    /// (or written here, see [`Entry::is_incomplete`]).
    pub present: BlockSet,
    /// Blocks of a clean file known to have reached the disk; `None`: all that
    /// are present. Only these are saved.
    #[serde(skip)]
    pub on_disk: Option<BlockSet>,
    /// Blocks changed locally since `content` (`None` = unknown: upload all).
    pub dirty_blocks: Option<BlockSet>,
    /// Smallest size the local copy was truncated to since `content`: bytes
    /// from there on must not be taken from the server copy in a delta upload.
    pub keep_limit: Option<u64>,
    pub dirty: bool,
    pub local_only: bool,
    /// Open for writing here: the local copy must stay in place for the writer,
    /// whatever happens on the server.
    #[serde(skip)]
    pub writing: bool,
    /// The permissions were set here and go to the server with the next upload:
    /// what it says about them until then does not count.
    #[serde(skip)]
    pub(super) own_perm: bool,
    /// For directories: names of all children, if a complete listing is known.
    /// Private: changes to it are saved separately ([`ChildrenChange`]).
    pub(super) children: Option<BTreeSet<String>>,
    /// Unix ms of the last complete listing.
    pub listed_ms: u64,
    pub link: Option<String>,
    /// Unix ms when the current content was stored (FIFO).
    pub cached_at_ms: u64,
    /// Unix ms of the last open (LRU).
    pub last_access_ms: u64,
    /// Number of opens (LFU).
    pub access_count: u64,
    /// The extended attributes, if known.
    #[serde(with = "added_in_7")]
    pub xattrs: Option<Box<Xattrs>>,
}

/// All extended attributes of a file, with our own changes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Xattrs {
    /// `Attr::ctime` of the file when it had these: any change makes a new one.
    pub ctime: Timestamp,
    pub list: XattrList,
}

/// Values by name.
pub type XattrList = BTreeMap<String, Vec<u8>>;

impl Entry {
    pub fn new(attr: Attr) -> Self {
        Entry {
            attr,
            refreshed_ms: now_ms(),
            content: None,
            has_data: false,
            present: BlockSet::new(),
            on_disk: None,
            dirty_blocks: None,
            keep_limit: None,
            dirty: false,
            local_only: false,
            writing: false,
            own_perm: false,
            children: None,
            listed_ms: 0,
            link: None,
            cached_at_ms: 0,
            last_access_ms: 0,
            access_count: 0,
            xattrs: None,
        }
    }

    /// A new directory, known to be empty.
    pub fn empty_dir(attr: Attr) -> Self {
        Entry { children: Some(BTreeSet::new()), ..Entry::new(attr) }
    }

    /// A new file, directory or other object that the server does not have.
    pub fn local_only(attr: Attr) -> Self {
        Entry { local_only: true, xattrs: Some(Box::default()), ..Entry::new(attr) }
    }

    pub fn set_xattrs(&mut self, ctime: Timestamp, list: XattrList) {
        self.xattrs = Some(Box::new(Xattrs { ctime, list }));
    }

    pub fn is_dir(&self) -> bool {
        self.attr.kind == FileKind::Dir
    }

    /// A number for a file with several names, the same for all of them. It has
    /// the highest bit set, which our own inode numbers have not.
    ///
    /// Not just the inode number on the server: a share may span file systems,
    /// where different files have the same one. `None` if the file was changed
    /// here: with the upload it becomes a file of its own.
    pub fn shared_inode(&self) -> Option<u64> {
        let Attr { kind: FileKind::File, nlink: 2.., ctime, version: v, .. } = self.attr else { return None };
        if self.dirty || self.local_only {
            return None;
        }
        let mut hash = Sha256::new();
        for n in [v.ino, v.size, v.mtime.secs as u64, v.mtime.nanos.into(), ctime.secs as u64, ctime.nanos.into()] {
            hash.update(n.to_le_bytes());
        }
        let bytes: [u8; 8] = hash.finalize()[..8].try_into().unwrap();
        Some(u64::from_le_bytes(bytes) | 1 << 63)
    }

    /// The local copy is not (or may soon not be) just a copy of what the
    /// server has: it must not be dropped or replaced.
    pub fn is_local(&self) -> bool {
        self.dirty || self.local_only || self.writing
    }

    /// The server's version is not (or no longer) the one the local copy
    /// derives from. Local changes are kept and will be uploaded as a conflict.
    pub fn disown_content(&mut self) {
        if self.is_incomplete() {
            // Only that version can complete it. Its upload will fail.
        } else if self.is_local() {
            self.content = None;
            self.dirty_blocks = None;
        } else {
            self.drop_content();
        }
    }

    /// The server version the user is about to remove: that of the cached
    /// content or, if none is cached, the one last seen in a listing. A
    /// removal queued offline must not hit a version nobody here has seen.
    pub fn removal_base(&self) -> Option<Version> {
        self.content.or(Some(self.attr.version))
    }

    /// Whether the cached content may be dropped to free space.
    pub(super) fn evictable(&self) -> bool {
        self.has_any_data() && self.attr.kind == FileKind::File && !self.is_local()
    }

    /// The local copy is what counts, not the server's version.
    pub fn has_own_content(&self) -> bool {
        (self.dirty || self.local_only) && self.has_data
    }

    /// Written, or open for that, without having been fetched completely: in the
    /// data file are the blocks `present` and all behind [`Entry::kept_size`].
    /// Blocks changed here are always known (`dirty_blocks`). Also the last one
    /// of those kept if the file does not end where they do: it is sent with
    /// what follows.
    pub fn is_incomplete(&self) -> bool {
        !self.has_data && self.content.is_some() && self.is_local() && self.attr.kind == FileKind::File
    }

    /// There is a local copy that must stay in place.
    pub fn has_local_copy(&self) -> bool {
        self.is_local() && self.has_data || self.is_incomplete()
    }

    /// How much of the start of `content` still is in the file, apart from
    /// `dirty_blocks`.
    pub fn kept_size(&self) -> u64 {
        self.content.map_or(0, |v| v.size).min(self.keep_limit.unwrap_or(u64::MAX))
    }

    /// Whether some of `blocks` have to be fetched before they can be read.
    pub fn lacks(&self, blocks: std::ops::Range<u64>) -> bool {
        !self.has_data && !self.present.covers(blocks.start..blocks.end.min(blocks_for(self.kept_size())))
    }

    /// The blocks that are in the data file, which has `size` bytes.
    pub fn blocks_here(&self, size: u64) -> BlockSet {
        let mut blocks = self.present.clone();
        blocks.insert_range(blocks_for(self.kept_size())..blocks_for(size));
        blocks
    }

    /// The file was cut (or extended) to `size`: at most that much of the
    /// server's version is still in it.
    pub fn limit_kept(&mut self, size: u64) {
        self.keep_limit = Some(self.keep_limit.map_or(size, |k| k.min(size)));
    }

    /// Change the permissions of a file whose next upload will carry them.
    pub fn set_own_perm(&mut self, perm: u16) {
        self.attr.perm = perm;
        self.own_perm = true;
    }

    /// Complete or partial content is cached.
    pub fn has_any_data(&self) -> bool {
        self.has_data || (self.content.is_some() && !self.present.is_empty()) || self.is_incomplete()
    }

    /// Forget the cached content (the data file is handled by the caller).
    pub fn drop_content(&mut self) {
        self.has_data = false;
        self.content = None;
        self.present = BlockSet::new();
        self.on_disk = None;
        self.dirty_blocks = None;
        self.keep_limit = None;
    }

    /// The blocks of `content` that are cached.
    pub(super) fn cached_blocks(&self) -> BlockSet {
        match self.content {
            Some(v) if self.has_data => BlockSet::full(v.size),
            _ => self.present.clone(),
        }
    }

    /// Blocks are about to be marked as present that are not synced yet.
    pub fn note_unsynced(&mut self) {
        if self.on_disk.is_none() {
            self.on_disk = Some(self.cached_blocks());
        }
    }

    /// Reduce to what may be saved: see `on_disk`. Files with local changes
    /// were synced before.
    pub(super) fn retain_on_disk(&mut self) {
        if self.dirty || self.local_only {
            return;
        }
        match self.on_disk.take() {
            Some(blocks) if blocks.is_empty() => self.drop_content(),
            Some(blocks) => {
                self.has_data = false;
                self.present = blocks;
            }
            None => {}
        }
    }

    /// The local data is now exactly server version `v`.
    pub fn set_synced(&mut self, v: Version) {
        if self.is_incomplete() {
            let nblocks = blocks_for(v.size);
            let kept = blocks_for(self.kept_size());
            // Local changes are synced before they are queued. What was fetched
            // since then may not be.
            if let Some(on_disk) = &mut self.on_disk {
                on_disk.union(self.dirty_blocks.as_ref().unwrap_or(&BlockSet::new()));
                on_disk.insert_range(kept..nblocks);
                on_disk.truncate(nblocks);
            }
            self.present = self.blocks_here(v.size);
            self.present.truncate(nblocks);
            self.has_data = self.present.covers(0..nblocks);
        } else {
            // As above.
            self.on_disk = None;
            self.has_data = true;
        }
        if self.has_data {
            self.present = BlockSet::new();
        }
        self.content = Some(v);
        self.dirty = false;
        self.local_only = false;
        self.own_perm = false;
        self.dirty_blocks = Some(BlockSet::new());
        self.keep_limit = None;
    }
}
