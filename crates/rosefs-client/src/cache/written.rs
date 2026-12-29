//! Which blocks of incomplete files have been written, for the case that this
//! process is killed.
//!
//! Of a file that is written without having been fetched completely, only the
//! blocks written may be uploaded: the others can be holes. The saved state gets
//! to know them when the file is closed or synced. Until then they are noted in
//! `writing/<inode of the data file>`, which costs a few bytes per block and no
//! sync. That does not survive a power loss, but neither does what a program
//! writes without syncing it, so notes from before the last boot are ignored.
//!
//! A file opened with `O_TRUNC` gets such a file, too, without any blocks. The
//! saved state must not say that it was changed before the new content is synced:
//! after a power loss an empty file would replace the good one on the server.

use std::{collections::HashMap, fs, io::{self, Write}, ops::Range, path::{Path, PathBuf}};

use crate::blocks::BlockSet;

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default().trim().to_string()
}

pub(super) struct WriteNotes {
    dir: PathBuf,
    boot: String,
    /// By inode.
    files: HashMap<u64, fs::File>,
}

impl WriteNotes {
    pub(super) fn new(cache_dir: &Path) -> Self {
        WriteNotes { dir: cache_dir.join("writing"), boot: boot_id(), files: HashMap::new() }
    }

    /// Without `blocks`: the file is no copy of the server's any more.
    pub(super) fn note(&mut self, inode: u64, blocks: Range<u64>) -> io::Result<()> {
        if !self.files.contains_key(&inode) {
            fs::create_dir_all(&self.dir)?;
            // Without an ID nobody could tell a power loss from a crash.
            if self.boot.is_empty() {
                return Err(io::Error::other("the boot ID is unknown"));
            }
            let mut file = fs::File::create(self.dir.join(inode.to_string()))?;
            file.write_all(format!("{}\n", self.boot).as_bytes())?;
            self.files.insert(inode, file);
        }
        if blocks.is_empty() {
            return Ok(());
        }
        let record = [blocks.start.to_le_bytes(), blocks.end.to_le_bytes()].concat();
        self.files.get_mut(&inode).unwrap().write_all(&record)
    }

    /// The saved state knows the blocks by now, or nobody needs them.
    pub(super) fn forget(&mut self, inode: u64) {
        if self.files.remove(&inode).is_some() {
            let _ = fs::remove_file(self.dir.join(inode.to_string()));
        }
    }

    /// The files the last process has made notes on, and the blocks written,
    /// unless the computer was restarted.
    pub(super) fn left_over(&self) -> HashMap<u64, BlockSet> {
        let files = fs::read_dir(&self.dir).into_iter().flatten().flatten();
        let inodes = files.filter_map(|f| f.file_name().to_str()?.parse().ok());
        inodes.filter_map(|inode| Some((inode, self.read(inode)?))).collect()
    }

    fn read(&self, inode: u64) -> Option<BlockSet> {
        if self.boot.is_empty() {
            return None;
        }
        let mut blocks = BlockSet::new();
        let bytes = fs::read(self.dir.join(inode.to_string())).ok()?;
        let records = bytes.strip_prefix(format!("{}\n", self.boot).as_bytes())?;
        // The last one may be incomplete, then its write was not answered.
        for r in records.chunks_exact(16) {
            let number = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap());
            blocks.insert_range(number(&r[..8])..number(&r[8..]));
        }
        Some(blocks)
    }

    pub(super) fn discard_left_over(&self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
