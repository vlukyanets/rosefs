//! The data files: local copies of the content, moved together with their
//! entries.

use std::{ffi::{CString, OsStr}, fs, io, os::unix::{ffi::OsStrExt, fs::MetadataExt}, path::{Path, PathBuf}};

use rosefs_proto::{Attr, TMP_PREFIX, Timestamp, Version, path::{is_normalized, is_within, unescape}};

use crate::blocks::{BLOCK_SIZE, BlockSet, blocks_for};
use super::{Cache, entry::Entry, persist::Move};

/// Always writable: fetched blocks are stored through the file of a handle,
/// whatever that is opened for.
pub fn open_data(path: &Path) -> io::Result<fs::File> {
    fs::File::options().read(true).write(true).open(path)
}

/// Another file has this name by now.
fn stale() -> io::Error {
    io::Error::from_raw_os_error(libc::ESTALE)
}

pub fn same_file(f: &fs::File, p: &Path) -> bool {
    match (f.metadata(), fs::metadata(p)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

fn set_xattr(path: &Path, name: &str, value: &[u8]) -> io::Result<()> {
    let (path, name) = (CString::new(path.as_os_str().as_bytes())?, CString::new(name)?);
    // SAFETY: valid C strings, `value` has the given length.
    match unsafe { libc::lsetxattr(path.as_ptr(), name.as_ptr(), value.as_ptr().cast(), value.len(), 0) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// A path of the share as the names that files have.
pub(super) fn on_disk(path: &str) -> PathBuf {
    OsStr::from_bytes(&unescape(path)).into()
}

pub(super) fn remove_any(p: &Path) -> io::Result<()> {
    match fs::symlink_metadata(p) {
        Ok(md) if md.is_dir() => fs::remove_dir_all(p),
        Ok(_) => fs::remove_file(p),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

impl Cache {
    /// Where the content of `path` is kept, always inside of `data/`: a path
    /// that would lead elsewhere gets a name that is never used.
    pub fn data_path(&self, path: &str) -> PathBuf {
        if path.is_empty() {
            self.data.clone()
        } else if is_normalized(path) {
            self.data.join(on_disk(path))
        } else {
            self.data.join(format!("{TMP_PREFIX}invalid"))
        }
    }

    pub fn conflicts_dir(&self) -> PathBuf {
        self.dir.join("conflicts")
    }

    /// Where the data replaced by a rename is kept until that is saved.
    pub(super) fn replaced_path(&self) -> PathBuf {
        self.dir.join("replaced")
    }

    /// The first half of [`Cache::rename_tree`]: rename the data files. May be
    /// called on its own before other changes, as only this can fail.
    ///
    /// The files and the state cannot change in one step. If we end in between,
    /// data that exists only here would be missing under one name, and be taken
    /// for the server's content under the other. So the saved state says what
    /// is about to be moved (`moving`), until the caller saves the result, and
    /// `recover` undoes it. Not needed, and not done, for clean files with a
    /// new name: they are fetched again.
    pub fn move_data(&mut self, from: &str, to: &str) -> io::Result<()> {
        if self.state.moving.as_ref().is_some_and(|m| m.from == from && m.to == to) {
            return Ok(());
        }
        let (src, dst, replaced) = (self.data_path(from), self.data_path(to), self.replaced_path());
        let data = fs::symlink_metadata(&src).is_ok();
        let m = Move { from: from.to_string(), to: to.to_string(), data };
        let careful = self.has_local_changes(from)
            || self.has_local_changes(to)
            || self.claimed.iter().any(|p| is_within(p, to));
        if careful {
            if fs::symlink_metadata(&replaced).is_ok() {
                // Of an earlier rename that could not be saved.
                self.save()?;
                remove_any(&replaced)?;
            }
            self.state.moving = Some(m.clone());
            self.unsaved.moving = true;
            if let Err(e) = self.save() {
                self.state.moving = None;
                return Err(e);
            }
        } else {
            self.state.moving = Some(m.clone());
        }
        let result = self.move_files(&src, &dst, careful.then_some(&replaced), data);
        if let Err(e) = result {
            match self.undo_move(&m) {
                Ok(()) => self.unsaved.moving |= careful,
                // Still saved, so the next start tries that again.
                Err(e) => tracing::error!(from, to, "undoing a failed rename in the cache: {e}"),
            }
            self.state.moving = None;
            return Err(e);
        }
        if !data {
            return Ok(());
        }
        // The state saved next refers to the new name, which must have
        // reached the disk. For a clean file that can wait, see `on_disk`.
        match self.state.entries.get_mut(from) {
            Some(e) if e.evictable() => e.on_disk = Some(BlockSet::new()),
            _ => {
                if let Err(e) = sync_parent(&dst) {
                    tracing::warn!(from, to, "syncing a rename in the cache: {e}");
                }
            }
        }
        Ok(())
    }

    fn move_files(&self, src: &Path, dst: &Path, keep_replaced: Option<&PathBuf>, data: bool) -> io::Result<()> {
        match keep_replaced {
            Some(replaced) if fs::symlink_metadata(dst).is_ok() => fs::rename(dst, replaced)?,
            _ => remove_any(dst)?,
        }
        if data {
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p)?;
            }
            fs::rename(src, dst)?;
        }
        Ok(())
    }

    /// Put the files back where they were before [`Cache::move_data`], however
    /// far that got.
    pub(super) fn undo_move(&self, m: &Move) -> io::Result<()> {
        let (src, dst, replaced) = (self.data_path(&m.from), self.data_path(&m.to), self.replaced_path());
        let exists = |p: &Path| fs::symlink_metadata(p).is_ok();
        if m.data && !exists(&src) && exists(&dst) {
            if let Some(p) = src.parent() {
                fs::create_dir_all(p)?;
            }
            fs::rename(&dst, &src)?;
            sync_parent(&src)?;
        }
        if !exists(&dst) && exists(&replaced) {
            fs::rename(&replaced, &dst)?;
            sync_parent(&dst)?;
        }
        Ok(())
    }

    /// The last rename has been saved: what it replaced is not needed any more.
    pub fn discard_replaced(&self) {
        if let Err(e) = remove_any(&self.replaced_path()) {
            tracing::warn!("removing replaced data failed: {e}");
        }
    }

    /// Move the local data of `path` to `conflicts/`, so that it is not lost,
    /// and forget the content. Returns where it is; `None` if there is no data.
    /// If this fails nothing has changed.
    ///
    /// An incomplete file has holes: which parts of it are valid is written to a
    /// second file next to it.
    pub fn preserve(&mut self, path: &str) -> io::Result<Option<PathBuf>> {
        let data = self.data_path(path);
        if !data.is_file() {
            self.forget_content(path);
            return Ok(None);
        }
        let dest = self.conflict_file(path);
        if let Some(e) = self.get(path).filter(|e| e.is_incomplete()) {
            let mut note = dest.clone().into_os_string();
            note.push(".incomplete.txt");
            fs::write(note, describe_parts(e, fs::metadata(&data)?.len()))?;
        }
        fs::rename(&data, &dest)?;
        for (name, value) in self.get(path).and_then(|e| e.xattrs.as_ref()).iter().flat_map(|x| &x.list) {
            // The ids in an ACL are those of the server.
            if name.starts_with("user.") {
                if let Err(e) = set_xattr(&dest, name, value) {
                    tracing::warn!(path, name, "a preserved version lacks an extended attribute: {e}");
                }
            }
        }
        // Before the saved state forgets it.
        if let Err(e) = sync_parent(&dest) {
            tracing::warn!(path, "syncing a preserved version: {e}");
        }
        self.forget_content(path);
        Ok(Some(dest))
    }

    /// `preserve` for the symlink `path`, which leads to `target`. The entry
    /// is left to the caller.
    pub fn preserve_link(&self, path: &str, target: &str) -> io::Result<PathBuf> {
        let dest = self.conflict_file(path);
        std::os::unix::fs::symlink(on_disk(target), &dest)?;
        if let Err(e) = sync_parent(&dest) {
            tracing::warn!(path, "syncing a preserved symlink: {e}");
        }
        Ok(dest)
    }

    /// A free name in `conflicts/` for the local version of `path`.
    fn conflict_file(&self, path: &str) -> PathBuf {
        // A file name is limited to 255 bytes: the end tells the most.
        const MAX: usize = 200;
        let flat = path.replace('/', "%2F");
        let start = (flat.len().saturating_sub(MAX)..).find(|&i| flat.is_char_boundary(i)).unwrap_or(0);
        let name = format!("{}.{}", &flat[start..], Timestamp::now().secs);
        let dir = self.conflicts_dir();
        let mut dest = dir.join(on_disk(&name));
        for n in 2.. {
            if fs::symlink_metadata(&dest).is_err() {
                break;
            }
            dest = dir.join(on_disk(&format!("{name}.{n}")));
        }
        dest
    }

    /// The local copy of `path` is gone.
    fn forget_content(&mut self, path: &str) {
        if let Some(e) = self.get_mut(path) {
            e.drop_content();
            e.dirty = false;
            e.refreshed_ms = 0;
        }
    }

    /// Open the data file of `path` for version `v` of the server. If another
    /// one or nothing is cached, that is replaced by an empty sparse file whose
    /// blocks are fetched later; handles still reading the old file keep it.
    ///
    /// Fails with `ESTALE` if there is unsent content, which the caller cannot
    /// have known when it asked the server: another file has been renamed to
    /// `path`. The same goes for `start_empty`.
    pub fn open_content(&mut self, path: &str, v: Version) -> io::Result<fs::File> {
        let e = self.get(path).filter(|e| !e.has_local_copy()).ok_or_else(stale)?;
        if e.content == Some(v) && e.has_any_data() {
            match open_data(&self.data_path(path)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                result => return result,
            }
        }
        let file = self.replace_data_file(path, v.size)?;
        if let Some(e) = self.get_mut(path) {
            e.content = Some(v);
            e.has_data = v.size == 0;
        }
        if v.size == 0 {
            self.record_cached(path);
        }
        Ok(file)
    }

    /// The file `path` is opened with its content discarded: from now on it is
    /// an empty file with unsent changes, based on version `base`.
    pub fn start_empty(&mut self, path: &str, base: Option<Version>) -> io::Result<fs::File> {
        self.get(path).filter(|e| !e.has_own_content() && !(e.dirty && e.is_incomplete())).ok_or_else(stale)?;
        // `base` is to be found there after a crash.
        self.append()?;
        let file = self.empty_data_file(path)?;
        self.note_written(file.metadata()?.ino(), 0..0)?;
        if let Some(e) = self.get_mut(path) {
            e.drop_content();
            e.content = base;
            e.has_data = true;
            e.dirty = true;
            e.dirty_blocks = Some(BlockSet::new());
            e.keep_limit = Some(0);
        }
        Ok(file)
    }

    /// The server has truncated `path` to nothing, which made it `attr`.
    pub fn set_empty(&mut self, path: &str, attr: Attr) -> io::Result<()> {
        self.empty_data_file(path)?;
        let version = attr.version;
        self.update_attr(path, attr);
        if let Some(e) = self.get_mut(path) {
            e.set_synced(version);
        }
        self.record_cached(path);
        Ok(())
    }

    /// The server is changing the size of `path`, of which it had version `v`.
    /// If exactly that is cached, returns the local copy, for the caller to do
    /// the same to it, sync it and call `finish_resize`. Until then nothing
    /// counts as cached.
    pub fn start_resize(&mut self, path: &str, v: Version) -> io::Result<Option<fs::File>> {
        if !self.get(path).is_some_and(|e| e.has_data && !e.is_local() && e.content == Some(v)) {
            return Ok(None);
        }
        let file = open_data(&self.data_path(path))?;
        self.disclaim(path)?;
        Ok(Some(file))
    }

    /// `file` from `start_resize` now is the content of version `attr`.
    /// Returns `false`, and changes nothing, if it is not used any more.
    pub fn finish_resize(&mut self, path: &str, file: &fs::File, attr: &Attr) -> bool {
        let unchanged = self.get(path).is_some_and(|e| !e.is_local() && !e.has_any_data());
        if !unchanged || !same_file(file, &self.data_path(path)) {
            return false;
        }
        self.update_attr(path, attr.clone());
        if let Some(e) = self.get_mut(path) {
            e.set_synced(attr.version);
        }
        self.record_cached(path);
        true
    }

    /// Discard the content of `path`, in place if there is any: other handles
    /// have to see that.
    fn empty_data_file(&mut self, path: &str) -> io::Result<fs::File> {
        if self.get(path).is_some_and(Entry::has_any_data) {
            match open_data(&self.data_path(path)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
                Ok(file) => {
                    self.disclaim(path)?;
                    file.set_len(0)?;
                    return Ok(file);
                }
            }
        }
        self.replace_data_file(path, 0)
    }

    /// A new, empty file that the server does not know yet.
    pub fn create_file(&mut self, path: &str, attr: Attr) -> io::Result<fs::File> {
        let file = self.replace_data_file(path, 0)?;
        let mut e = Entry::local_only(attr);
        e.dirty = true;
        e.has_data = true;
        self.insert(path, e);
        self.record_cached(path);
        Ok(file)
    }

    fn replace_data_file(&mut self, path: &str, size: u64) -> io::Result<fs::File> {
        let data = self.data_path(path);
        if let Some(p) = data.parent() {
            fs::create_dir_all(p)?;
        }
        self.disclaim(path)?;
        let tmp = data.with_file_name(format!("{TMP_PREFIX}{}", std::process::id()));
        let result = fs::File::options().read(true).write(true).create(true).truncate(true).open(&tmp).and_then(|f| {
            f.set_len(size)?;
            fs::rename(&tmp, &data)?;
            Ok(f)
        });
        if result.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        result
    }

    /// Local versions saved in `conflicts/`: (file name, size).
    pub fn conflict_files(&self) -> Vec<(String, u64)> {
        let mut out: Vec<(String, u64)> = fs::read_dir(self.conflicts_dir())
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.metadata().map(|m| m.len()).unwrap_or(0)))
            .collect();
        out.sort();
        out
    }
}

/// Which parts of the incomplete file `e`, of `size` bytes, are valid.
fn describe_parts(e: &Entry, size: u64) -> String {
    let mut text = String::from(
        "This version of the file is incomplete: it was changed without having been fetched\n\
         completely, and the version it was based on is gone from the server. Only these bytes\n\
         (from-to, without the last) are valid, all others are zero:\n",
    );
    for r in e.blocks_here(size).present_runs(0..blocks_for(size), u64::MAX) {
        text += &format!("{}-{}\n", r.start * BLOCK_SIZE, (r.end * BLOCK_SIZE).min(size));
    }
    text
}

/// Make changes of the names next to `path` durable.
fn sync_parent(path: &Path) -> io::Result<()> {
    path.parent().map_or(Ok(()), |p| fs::File::open(p)?.sync_all())
}
