//! Filesystem operations on one exported directory ("share").
//!
//! # Isolation
//!
//! Clients must never reach anything outside the share root. Path *strings*
//! are never handed to the kernel: every operation starts from a file
//! descriptor of the share root and walks the path one component at a time
//! with `openat(O_PATH | O_DIRECTORY | O_NOFOLLOW)`, then acts on the final
//! name with `*at()` syscalls relative to the parent directory's fd.
//!
//! Consequences:
//! - `..` and `.` are rejected by [`normalize`] before any syscall.
//! - Symlinks are never followed on the server, neither in intermediate
//!   components (`O_NOFOLLOW` + `O_DIRECTORY` fails on them) nor as the final
//!   component (`O_NOFOLLOW`, `AT_SYMLINK_NOFOLLOW`). Clients see symlinks as
//!   symlinks and resolve them in their own kernel.
//! - There is no check-then-use race: once a directory fd is open, renaming
//!   or replacing that directory by a symlink cannot redirect the operation.
//!
//! Hard links and bind mounts placed *inside* the share by the server admin
//! are the admin's responsibility; clients cannot create either.

use std::{
    collections::HashSet,
    ffi::{CStr, CString},
    fs::{self, File},
    io,
    ops::{ControlFlow, Range},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::{
            ffi::OsStrExt,
            fs::{DirEntryExt, FileExt, FileTypeExt, MetadataExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use rosefs_proto::{
    Attr, DirEntry, ErrorKind, FileKind, MAX_LISTED_LINK, StatFs, TMP_PREFIX, Timestamp, UploadMode, Version, Xattr,
    path::{self, escape, normalize, unescape},
};

use crate::{locks::{self, FileLock, flocked}, xattr};

#[derive(Debug, Clone)]
pub struct FsError {
    pub kind: ErrorKind,
    pub message: String,
}

impl FsError {
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        FsError { kind, message: message.into() }
    }
}

impl From<io::Error> for FsError {
    fn from(e: io::Error) -> Self {
        let kind = match e.raw_os_error() {
            Some(libc::ENOENT) => ErrorKind::NotFound,
            Some(libc::EEXIST) => ErrorKind::Exists,
            Some(libc::ENOTDIR) => ErrorKind::NotDir,
            Some(libc::EISDIR) => ErrorKind::IsDir,
            Some(libc::ENOTEMPTY) => ErrorKind::NotEmpty,
            Some(libc::EACCES) | Some(libc::EPERM) => ErrorKind::PermissionDenied,
            Some(libc::EROFS) => ErrorKind::ReadOnly,
            Some(libc::ENOSPC) | Some(libc::EDQUOT) => ErrorKind::NoSpace,
            Some(libc::EXDEV) => ErrorKind::CrossDevice,
            // O_NOFOLLOW on a symlink.
            Some(libc::ELOOP) => ErrorKind::InvalidArgument,
            // Hopeless, unlike what else is `Io`.
            Some(libc::EINVAL | libc::ENAMETOOLONG | libc::EFBIG | libc::E2BIG | libc::ERANGE | libc::EMLINK) => ErrorKind::InvalidArgument,
            Some(libc::EOPNOTSUPP) => ErrorKind::Unsupported,
            Some(libc::EBUSY) | Some(libc::ETXTBSY) => ErrorKind::Locked,
            _ => match e.kind() {
                io::ErrorKind::NotFound => ErrorKind::NotFound,
                io::ErrorKind::AlreadyExists => ErrorKind::Exists,
                io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
                _ => ErrorKind::Io,
            },
        };
        FsError { kind, message: e.to_string() }
    }
}

impl From<path::InvalidPath> for FsError {
    fn from(e: path::InvalidPath) -> Self {
        FsError::new(ErrorKind::InvalidPath, e.to_string())
    }
}

fn in_use() -> FsError {
    FsError::new(ErrorKind::Locked, "file is in use by a local program on the server")
}

pub type FsResult<T> = Result<T, FsError>;

pub enum Commit {
    /// With the lock, if it was to stay locked.
    Done(Attr, Option<FileLock>),
    Conflict(Option<Attr>),
}

/// What an upload makes of the file.
#[derive(Default)]
pub struct Final {
    /// What the file has to be now, unless `force`.
    pub base: Option<Version>,
    pub force: bool,
    pub perm: u16,
    pub size: u64,
    pub mtime: Option<Timestamp>,
    /// The client goes on writing it: never leave it unlocked.
    pub stay_locked: bool,
}

pub enum Begin {
    Started(UploadFile),
    /// Patch upload refused: the current file is not the base version.
    Conflict(Option<Attr>),
}

/// Give the empty file `dst` the first `len` bytes of `src`, in the kernel
/// (`copy_file_range`, which reflinks on btrfs/xfs), with a plain read/write
/// fallback for filesystems that do not support it. Holes stay holes. May take
/// long, so it ends early once `cancelled`.
fn copy_prefix(src: &File, dst: &File, len: u64, cancelled: &AtomicBool) -> io::Result<()> {
    dst.set_len(len)?;
    let mut done = 0;
    while let Some(data) = next_data(src, done, len)? {
        copy_range(src, dst, data.clone(), cancelled)?;
        done = data.end;
    }
    if src.metadata()?.len() < len {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "source shorter than expected"));
    }
    Ok(())
}

/// The first part of `from..to` in `file` that is not a hole.
fn next_data(file: &File, from: u64, to: u64) -> io::Result<Option<Range<u64>>> {
    // SAFETY: valid fd.
    let seek = |at: u64, whence| match unsafe { libc::lseek(file.as_raw_fd(), at as libc::off_t, whence) } {
        -1 => Err(io::Error::last_os_error()),
        n => Ok(n as u64),
    };
    if from >= to {
        return Ok(None);
    }
    let start = match seek(from, libc::SEEK_DATA) {
        Ok(n) => n,
        // Only a hole is left.
        Err(e) if e.raw_os_error() == Some(libc::ENXIO) => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => return Ok(Some(from..to)),
        Err(e) => return Err(e),
    };
    if start >= to {
        return Ok(None);
    }
    Ok(Some(start..seek(start, libc::SEEK_HOLE)?.min(to)))
}

fn copy_range(src: &File, dst: &File, range: Range<u64>, cancelled: &AtomicBool) -> io::Result<()> {
    /// Copied without looking at `cancelled`.
    const STEP: u64 = 64 << 20;
    let (mut off_in, mut off_out) = (range.start as libc::loff_t, range.start as libc::loff_t);
    while (off_in as u64) < range.end {
        if cancelled.load(Ordering::Relaxed) {
            return Err(io::Error::other("cancelled"));
        }
        let left = range.end - off_in as u64;
        // SAFETY: valid fds and offset pointers.
        let n = unsafe {
            libc::copy_file_range(src.as_raw_fd(), &mut off_in, dst.as_raw_fd(), &mut off_out, left.min(STEP) as usize, 0)
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                Some(libc::EXDEV) | Some(libc::ENOSYS) | Some(libc::EINVAL) | Some(libc::EOPNOTSUPP) => {
                    copy_slowly(src, dst, off_in as u64, left.min(STEP))?;
                    off_in += left.min(STEP) as libc::loff_t;
                    off_out = off_in;
                }
                _ => return Err(e),
            }
        } else if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "source shorter than expected"));
        }
    }
    Ok(())
}

fn copy_slowly(src: &File, dst: &File, mut off: u64, mut left: u64) -> io::Result<()> {
    let mut buf = vec![0u8; 1 << 20];
    while left > 0 {
        let want = left.min(buf.len() as u64) as usize;
        let n = src.read_at(&mut buf[..want], off)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "source shorter than expected"));
        }
        dst.write_all_at(&buf[..n], off)?;
        off += n as u64;
        left -= n as u64;
    }
    Ok(())
}

fn ts(secs: i64, nanos: i64) -> Timestamp {
    Timestamp { secs, nanos: nanos.clamp(0, 999_999_999) as u32 }
}

pub fn attr_from(md: &fs::Metadata) -> Attr {
    let ft = md.file_type();
    let kind = if ft.is_dir() {
        FileKind::Dir
    } else if ft.is_symlink() {
        FileKind::Symlink
    } else if ft.is_fifo() {
        FileKind::Fifo
    } else if ft.is_socket() {
        FileKind::Socket
    } else if ft.is_char_device() {
        FileKind::CharDevice
    } else if ft.is_block_device() {
        FileKind::BlockDevice
    } else {
        FileKind::File
    };
    let mtime = ts(md.mtime(), md.mtime_nsec());
    Attr {
        kind,
        size: md.size(),
        perm: (md.mode() & 0o7777) as u16,
        nlink: md.nlink() as u32,
        atime: ts(md.atime(), md.atime_nsec()),
        mtime,
        ctime: ts(md.ctime(), md.ctime_nsec()),
        version: Version { ino: md.ino(), size: md.size(), mtime },
    }
}

/// A name or symlink target from a message, as it is on disk.
fn cstring(s: &str) -> FsResult<CString> {
    CString::new(unescape(s)).map_err(|_| FsError::new(ErrorKind::InvalidPath, "NUL in name"))
}

fn cvt(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(rc) }
}

/// `openat` that always adds `O_CLOEXEC | O_NOFOLLOW`.
fn openat(dir: RawFd, name: &CStr, flags: libc::c_int, mode: libc::mode_t) -> io::Result<OwnedFd> {
    let flags = flags | libc::O_CLOEXEC | libc::O_NOFOLLOW;
    // SAFETY: valid C string; the returned fd is owned by us.
    let fd = cvt(unsafe { libc::openat(dir, name.as_ptr(), flags, mode as libc::c_uint) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `readlink` of `name` in `dir`.
fn link_target(dir: RawFd, name: &CStr) -> FsResult<String> {
    let mut buf = vec![0u8; 256];
    loop {
        // SAFETY: valid fd, C string and buffer.
        let n = cvt(unsafe { libc::readlinkat(dir, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) as libc::c_int })? as usize;
        if n < buf.len() {
            buf.truncate(n);
            break;
        }
        buf.resize(buf.len() * 2, 0);
    }
    Ok(escape(&buf).into_owned())
}

/// Permission bits a client may set. Setuid and setgid are dropped: the
/// daemon usually runs as root, so a client could plant a program that gives
/// local users of the server root's rights.
fn client_mode(perm: u16) -> u32 {
    perm as u32 & 0o1777
}

/// Like [`client_mode`] for a directory, where setgid only means that new
/// files inherit the group: what the server's administrator set is kept.
fn client_dir_mode(perm: u16, current: &fs::Metadata) -> u32 {
    client_mode(perm) | (current.mode() & 0o6000)
}

/// Unique name for the temp file of an upload. Uploads of all sessions share
/// the target's directory, and files of a crashed daemon may still be there.
fn upload_tmp_name() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    format!("{}.{}", upload_tmp_prefix(), NEXT.fetch_add(1, Ordering::Relaxed))
}

/// Common to the temp files of this process.
fn upload_tmp_prefix() -> &'static str {
    static PREFIX: OnceLock<String> = OnceLock::new();
    PREFIX.get_or_init(|| format!("{TMP_PREFIX}{:016x}", rand::random::<u64>()))
}

fn timespec(t: Option<Timestamp>) -> libc::timespec {
    match t {
        Some(t) => libc::timespec { tv_sec: t.secs as _, tv_nsec: t.nanos as _ },
        None => libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
    }
}

/// Whether both are names of the same file, which is no directory.
fn same_file(a: &Loc, b: &Loc) -> io::Result<bool> {
    let id = |m: fs::Metadata| (!m.is_dir()).then(|| (m.dev(), m.ino()));
    Ok(match (a.try_metadata()?.and_then(id), b.try_metadata()?.and_then(id)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    })
}

/// `fchmod` of an `O_PATH` fd: works without the right to read or write.
fn chmod(file: &File, mode: u32) -> io::Result<()> {
    // The magic link leads to exactly this file. A mode of a link itself does not exist.
    if file.metadata()?.is_symlink() {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
    }
    fs::set_permissions(format!("/proc/self/fd/{}", file.as_raw_fd()), fs::Permissions::from_mode(mode))
}

/// A location inside the share: an fd of the parent directory, reached
/// without following symlinks, plus the final name (`.` for the root).
pub struct Loc {
    dir: OwnedFd,
    name: CString,
    /// Normalized share-relative path.
    pub rel: String,
}

impl Loc {
    pub fn is_root(&self) -> bool {
        self.rel.is_empty()
    }

    /// Make changes of names in the parent directory durable.
    fn sync_dir(&self) -> io::Result<()> {
        // An O_PATH fd cannot be synced.
        let dir = match openat(self.dirfd(), c".", libc::O_RDONLY | libc::O_DIRECTORY, 0) {
            Ok(d) => File::from(d),
            // One may write to a directory without the right to read it.
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Ok(()),
            Err(e) => return Err(e),
        };
        match dir.sync_all() {
            // Some filesystems cannot do that.
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(()),
            r => r,
        }
    }

    fn dirfd(&self) -> RawFd {
        self.dir.as_raw_fd()
    }

    /// Open the final component (never following a symlink).
    pub fn open(&self, flags: libc::c_int, mode: libc::mode_t) -> io::Result<File> {
        Ok(File::from(openat(self.dirfd(), &self.name, flags, mode)?))
    }

    /// `lstat` of the final component.
    pub fn metadata(&self) -> io::Result<fs::Metadata> {
        // An O_PATH fd works for every file type, including symlinks.
        self.open(libc::O_PATH, 0)?.metadata()
    }

    pub fn try_metadata(&self) -> io::Result<Option<fs::Metadata>> {
        match self.metadata() {
            Ok(md) => Ok(Some(md)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn attr(&self) -> FsResult<Attr> {
        Ok(attr_from(&self.metadata()?))
    }

    /// Open a regular file for reading and writing (used for locks).
    pub fn open_rw(&self) -> io::Result<File> {
        self.open(libc::O_RDWR | libc::O_NONBLOCK, 0)
    }

    /// Whether we may create files in the parent directory and replace this one.
    pub fn check_replaceable(&self) -> io::Result<()> {
        // SAFETY: valid fd and C string.
        cvt(unsafe { libc::faccessat(self.dirfd(), c".".as_ptr(), libc::W_OK | libc::X_OK, libc::AT_EACCESS) })?;
        let dir = openat(self.dirfd(), c".", libc::O_PATH | libc::O_DIRECTORY, 0).and_then(|d| File::from(d).metadata())?;
        // SAFETY: always succeeds.
        let user = unsafe { libc::geteuid() };
        if sticky_protects(dir.mode(), [dir.uid(), self.metadata()?.uid()], user) && !has_cap_fowner() {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }
        Ok(())
    }
}

/// Whether a directory with `mode` (like `/tmp`) keeps `user` from replacing a
/// file in it. `owners`: of the directory and of the file.
fn sticky_protects(mode: u32, owners: [u32; 2], user: u32) -> bool {
    mode & libc::S_ISVTX != 0 && !owners.contains(&user)
}

/// Whether we may treat the files of others like our own.
fn has_cap_fowner() -> bool {
    const CAP_FOWNER: u32 = 3;
    let status = fs::read_to_string("/proc/thread-self/status").unwrap_or_default();
    let caps = status.lines().find_map(|l| l.strip_prefix("CapEff:"));
    caps.and_then(|c| u64::from_str_radix(c.trim(), 16).ok()).is_some_and(|c| c >> CAP_FOWNER & 1 == 1)
}

pub struct Share {
    pub name: String,
    pub root: PathBuf,
    root_fd: OwnedFd,
    pub read_only: bool,
    /// What sessions of this share may compress.
    pub compression: rosefs_proto::Compression,
    /// Held from the check that a file is the version a client expects to the
    /// change based on that: of two clients only one may be right. Held
    /// briefly, never while syncing. See [`Share::changing`].
    changing: Mutex<()>,
}

/// See [`Share::changing`].
struct Changing<'a> {
    _here: MutexGuard<'a, ()>,
    _elsewhere: Vec<File>,
}

/// A started upload: a temp file in the target's directory. Dropping it
/// removes the file, unless it was committed.
pub struct UploadFile {
    pub target: Loc,
    pub tmp_name: CString,
    pub file: File,
}

impl Drop for UploadFile {
    fn drop(&mut self) {
        // The name is never used again, so after a commit nothing has it.
        // SAFETY: valid fd and C string.
        unsafe { libc::unlinkat(self.target.dirfd(), self.tmp_name.as_ptr(), 0) };
    }
}

/// Remove a file unless somebody holds an `flock` on it.
fn remove_if_unlocked(dir: &File, name: &str) -> io::Result<bool> {
    let name = CString::new(name).map_err(io::Error::other)?;
    let file = File::from(openat(dir.as_raw_fd(), &name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?);
    if !locks::flock(&file, libc::LOCK_EX)? {
        return Ok(false);
    }
    // SAFETY: valid fd and C string.
    cvt(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) })?;
    Ok(true)
}

impl Share {
    pub fn new(name: &str, path: &Path, read_only: bool) -> io::Result<Self> {
        let root = path.canonicalize()?;
        let c = CString::new(root.as_os_str().as_bytes()).map_err(io::Error::other)?;
        let root_fd = openat(libc::AT_FDCWD, &c, libc::O_PATH | libc::O_DIRECTORY, 0)?;
        Ok(Share { name: name.to_string(), root, root_fd, read_only, compression: Default::default(), changing: Mutex::default() })
    }

    /// Keep other requests from changing what is in the directories of `locs`
    /// based on versions, also those that other `rosefsd` processes serve (one
    /// per client that uses SSH): these take an `flock` on the directories.
    fn changing(&self, locs: &[&Loc]) -> Changing<'_> {
        /// Nobody of us needs longer. Other programs may hold the lock for
        /// their own purposes, which must not stop everybody else.
        const PATIENCE: Duration = Duration::from_millis(500);
        let here = self.changing.lock().unwrap();
        let mut dirs: Vec<_> = locs
            .iter()
            .filter_map(|l| {
                // Without the right to read the directory there is no lock.
                let dir = File::from(openat(l.dirfd(), c".", libc::O_RDONLY | libc::O_DIRECTORY, 0).ok()?);
                let md = dir.metadata().ok()?;
                Some(((md.dev(), md.ino()), dir))
            })
            .collect();
        // Everybody in the same order, or two could wait for each other.
        dirs.sort_by_key(|(id, _)| *id);
        dirs.dedup_by_key(|(id, _)| *id);
        let deadline = Instant::now() + PATIENCE;
        for (_, dir) in &dirs {
            while matches!(locks::flock(dir, libc::LOCK_EX), Ok(false)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        Changing { _here: here, _elsewhere: dirs.into_iter().map(|(_, dir)| dir).collect() }
    }

    /// Whether a file with one of these inode numbers is locked, at `rel` or below.
    pub fn any_locked(&self, rel: &str, inodes: &HashSet<u64>) -> FsResult<bool> {
        let locked = |rel: &str| {
            let file = self.locate(rel).and_then(|l| Ok(l.open(libc::O_RDONLY | libc::O_NONBLOCK, 0)?));
            // Without access to it nobody can tell: to be on the safe side.
            file.map_or_else(|e| e.kind == ErrorKind::PermissionDenied, |f| flocked(&f))
        };
        let top = self.locate(rel)?;
        let Some(md) = top.try_metadata()? else { return Ok(false) };
        if !md.is_dir() {
            return Ok(inodes.contains(&md.ino()) && locked(rel));
        }
        let found = self.walk_files(top.rel, |_, rel, name, inode| {
            // Names of uploads are not leased, and `locate` refuses them.
            match inodes.contains(&inode) && !name.starts_with(TMP_PREFIX) && locked(&path::join(rel, name)) {
                true => ControlFlow::Break(()),
                false => ControlFlow::Continue(()),
            }
        });
        Ok(found.is_break())
    }

    /// Call `f` with every regular file at any depth below the directory
    /// `top`: its open directory, the path of that, its name and its inode
    /// number. What cannot be read is left out. Never follows symlinks.
    fn walk_files(&self, top: String, mut f: impl FnMut(&File, &str, &str, u64) -> ControlFlow<()>) -> ControlFlow<()> {
        let mut pending = vec![top];
        while let Some(rel) = pending.pop() {
            // `locate` and `open` never follow symlinks: this stays in the share.
            let opened = self.locate(&rel).and_then(|l| Ok(l.open(libc::O_RDONLY | libc::O_DIRECTORY, 0)?));
            let Ok(dir) = opened else { continue };
            let Ok(entries) = fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())) else { continue };
            for ent in entries.flatten() {
                let (Ok(kind), Ok(name)) = (ent.file_type(), ent.file_name().into_string()) else { continue };
                if kind.is_dir() {
                    if !name.starts_with(TMP_PREFIX) {
                        pending.push(path::join(&rel, &name));
                    }
                } else if kind.is_file() {
                    f(&dir, &rel, &name, ent.ino())?;
                }
            }
        }
        ControlFlow::Continue(())
    }

    /// Walk to the parent of `rel` component by component. See module docs.
    pub fn locate(&self, rel: &str) -> FsResult<Loc> {
        let rel = normalize(rel)?;
        let dot = CString::new(".").unwrap();
        let mut dir = self.root_fd.try_clone()?;
        if rel.is_empty() {
            return Ok(Loc { dir, name: dot, rel });
        }
        let components: Vec<&str> = rel.split('/').collect();
        if components.iter().any(|c| c.starts_with(TMP_PREFIX)) {
            return Err(FsError::new(ErrorKind::InvalidPath, "reserved file name"));
        }
        let (last, parents) = components.split_last().expect("non-empty path");
        for comp in parents {
            dir = match openat(dir.as_raw_fd(), &cstring(comp)?, libc::O_PATH | libc::O_DIRECTORY, 0) {
                Ok(fd) => fd,
                // A symlink (or file) where a directory is expected.
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTDIR) | Some(libc::ELOOP)) => {
                    return Err(FsError::new(ErrorKind::NotDir, format!("{comp:?} is not a directory")));
                }
                Err(e) => return Err(e.into()),
            };
        }
        Ok(Loc { dir, name: cstring(last)?, rel })
    }

    pub fn stat(&self, rel: &str) -> FsResult<Attr> {
        self.locate(rel)?.attr()
    }

    pub fn read_dir(&self, rel: &str) -> FsResult<Vec<DirEntry>> {
        self.list(rel, false)
    }

    /// `read_dir`; with `xattrs` it says which entries have none.
    pub fn list(&self, rel: &str, xattrs: bool) -> FsResult<Vec<DirEntry>> {
        let loc = self.locate(rel)?;
        let dir = loc.open(libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        // The magic link refers to the already-opened directory inode, so this
        // cannot be redirected; entry metadata uses fstatat(NOFOLLOW) on it.
        let mut out = Vec::new();
        for ent in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
            let ent = ent?;
            let name = escape(ent.file_name().as_bytes()).into_owned();
            if name.starts_with(TMP_PREFIX) {
                continue;
            }
            match ent.metadata() {
                Ok(md) => {
                    let link = if md.is_symlink() { link_target(dir.as_raw_fd(), &cstring(&name)?).ok() } else { None };
                    let link = link.filter(|l| l.len() <= MAX_LISTED_LINK);
                    let no_xattrs = xattrs && xattr::none(&dir, &cstring(&name)?, &md);
                    out.push(DirEntry { name, attr: attr_from(&md), link, no_xattrs });
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            }
        }
        drop(dir);
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Read a range. With `expect`, returns `Err(current)` (inner) if the
    /// file is not that version; the check and the read use the same fd.
    pub fn read(&self, rel: &str, offset: u64, len: u32, expect: Option<Version>) -> FsResult<Result<Vec<u8>, Attr>> {
        let file = self.locate(rel)?.open(libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
        let md = file.metadata()?;
        if !md.is_file() {
            return Err(FsError::new(ErrorKind::InvalidArgument, "not a regular file"));
        }
        if let Some(v) = expect {
            let current = attr_from(&md);
            if current.version != v {
                return Ok(Err(current));
            }
        }
        let len = len.min(rosefs_proto::CHUNK_SIZE) as usize;
        let mut buf = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            match file.read_at(&mut buf[filled..], offset + filled as u64) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        buf.truncate(filled);
        Ok(Ok(buf))
    }

    pub fn read_link(&self, rel: &str) -> FsResult<String> {
        let loc = self.locate(rel)?;
        link_target(loc.dirfd(), &loc.name)
    }

    pub fn statfs(&self) -> FsResult<StatFs> {
        // SAFETY: valid fd and out-pointer.
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        cvt(unsafe { libc::fstatvfs(self.root_fd.as_raw_fd(), &mut s) })?;
        let scale = |blocks: u64| blocks * s.f_frsize as u64 / 4096;
        Ok(StatFs {
            blocks: scale(s.f_blocks as u64),
            bfree: scale(s.f_bfree as u64),
            bavail: scale(s.f_bavail as u64),
            files: s.f_files as u64,
            ffree: s.f_ffree as u64,
            bsize: 4096,
            namelen: s.f_namemax as u32,
        })
    }

    /// Create a file, or, unless `exclusive`, find out that it exists. Only a
    /// new file gets `mtime`. It is returned open.
    pub fn create(&self, rel: &str, perm: u16, exclusive: bool, mtime: Option<Timestamp>) -> FsResult<(Attr, Option<File>)> {
        let loc = self.locate(rel)?;
        match loc.open(libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, client_mode(perm)) {
            Ok(file) => {
                file.set_permissions(fs::Permissions::from_mode(client_mode(perm)))?;
                if let Some(t) = mtime {
                    file.set_times(fs::FileTimes::new().set_modified(t.to_system_time()))?;
                }
                return Ok((attr_from(&file.metadata()?), Some(file)));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && !exclusive => {}
            Err(e) => return Err(e.into()),
        }
        // As with open(2) an existing file keeps its mode.
        let special = || FsError::new(ErrorKind::InvalidArgument, "not a regular file");
        // O_NONBLOCK: a FIFO must not make us wait for a reader.
        let file = loc.open(libc::O_WRONLY | libc::O_NONBLOCK, 0).map_err(|e| match e.raw_os_error() {
            // A FIFO nobody reads, a socket.
            Some(libc::ENXIO) => special(),
            _ => e.into(),
        })?;
        let md = file.metadata()?;
        if !md.is_file() {
            return Err(special());
        }
        Ok((attr_from(&md), None))
    }

    /// `expect`: as for `set_attr`.
    pub fn truncate(&self, loc: &Loc, size: u64, expect: Option<Version>) -> FsResult<Result<Attr, Attr>> {
        let _changing = self.changing(&[loc]);
        let file = loc.open(libc::O_WRONLY | libc::O_NONBLOCK, 0)?;
        let md = file.metadata()?;
        if !md.is_file() {
            return Err(FsError::new(ErrorKind::InvalidArgument, "not a regular file"));
        }
        let current = attr_from(&md);
        if expect.is_some_and(|v| v != current.version) {
            return Ok(Err(current));
        }
        file.set_len(size)?;
        Ok(Ok(attr_from(&file.metadata()?)))
    }

    /// With `expect`, returns `Err(current)` (inner) if the file is not that version.
    pub fn set_attr(
        &self,
        rel: &str,
        perm: Option<u16>,
        atime: Option<Timestamp>,
        mtime: Option<Timestamp>,
        expect: Option<Version>,
    ) -> FsResult<Result<Attr, Attr>> {
        let loc = self.locate(rel)?;
        let _changing = self.changing(&[&loc]);
        if let Some(v) = expect {
            let current = loc.attr()?;
            if current.version != v {
                return Ok(Err(current));
            }
        }
        if let Some(perm) = perm {
            let file = loc.open(libc::O_PATH, 0)?;
            let md = file.metadata()?;
            let mode = if md.is_dir() { client_dir_mode(perm, &md) } else { client_mode(perm) };
            chmod(&file, mode)?;
        }
        if atime.is_some() || mtime.is_some() {
            let times = [timespec(atime), timespec(mtime)];
            // SAFETY: valid fd, C string and 2-element timespec array.
            cvt(unsafe { libc::utimensat(loc.dirfd(), loc.name.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) })?;
        }
        Ok(Ok(loc.attr()?))
    }

    pub fn mkdir(&self, rel: &str, perm: u16) -> FsResult<Attr> {
        let loc = self.locate(rel)?;
        if loc.is_root() {
            return Err(FsError::new(ErrorKind::Exists, "share root exists"));
        }
        // SAFETY: valid fd and C string.
        cvt(unsafe { libc::mkdirat(loc.dirfd(), loc.name.as_ptr(), client_mode(perm)) })?;
        let dir = loc.open(libc::O_PATH | libc::O_DIRECTORY, 0)?;
        // Setgid may have been inherited from the parent.
        let mode = client_dir_mode(perm, &dir.metadata()?);
        chmod(&dir, mode)?;
        Ok(attr_from(&dir.metadata()?))
    }

    /// Remove a non-directory. With `base`, only if the content still matches.
    pub fn unlink(&self, loc: &Loc, base: Option<Version>) -> FsResult<Option<Attr>> {
        if loc.is_root() {
            return Err(FsError::new(ErrorKind::PermissionDenied, "cannot remove the share root"));
        }
        let _changing = self.changing(&[loc]);
        let attr = loc.attr()?;
        if attr.kind == FileKind::Dir {
            return Err(FsError::new(ErrorKind::IsDir, "is a directory"));
        }
        if let Some(base) = base {
            if attr.version != base {
                return Ok(Some(attr));
            }
        }
        // SAFETY: valid fd and C string.
        cvt(unsafe { libc::unlinkat(loc.dirfd(), loc.name.as_ptr(), 0) })?;
        Ok(None)
    }

    pub fn rmdir(&self, rel: &str) -> FsResult<()> {
        let loc = self.locate(rel)?;
        if loc.is_root() {
            return Err(FsError::new(ErrorKind::PermissionDenied, "cannot remove the share root"));
        }
        // SAFETY: valid fd and C string.
        cvt(unsafe { libc::unlinkat(loc.dirfd(), loc.name.as_ptr(), libc::AT_REMOVEDIR) })?;
        Ok(())
    }

    /// With `noreplace`, `to` must not exist or be the version `replace`.
    pub fn rename(&self, from: &str, to: &str, noreplace: bool, replace: Option<Version>) -> FsResult<Attr> {
        let (src, dst) = (self.locate(from)?, self.locate(to)?);
        if src.is_root() || dst.is_root() {
            return Err(FsError::new(ErrorKind::PermissionDenied, "cannot rename the share root"));
        }
        let _changing = self.changing(&[&src, &dst]);
        let expected = replace.is_some() && dst.try_metadata()?.map(|m| attr_from(&m).version) == replace;
        let flags = if noreplace && !expected { libc::RENAME_NOREPLACE } else { 0 };
        if flags == 0 && src.rel != dst.rel && same_file(&src, &dst)? {
            // Two names of one file: the kernel would leave both. For a client
            // they are two files, of which one is to replace the other.
            // SAFETY: valid fd and C string.
            cvt(unsafe { libc::unlinkat(src.dirfd(), src.name.as_ptr(), 0) })?;
            return dst.attr();
        }
        // SAFETY: valid fds and C strings.
        cvt(unsafe { libc::renameat2(src.dirfd(), src.name.as_ptr(), dst.dirfd(), dst.name.as_ptr(), flags) })?;
        dst.attr()
    }

    /// Create a symlink. The target is stored verbatim: the server never
    /// follows symlinks, clients resolve them in their own namespace.
    pub fn symlink(&self, rel: &str, target: &str) -> FsResult<Attr> {
        let loc = self.locate(rel)?;
        let target = cstring(target)?;
        // SAFETY: valid fd and C strings.
        cvt(unsafe { libc::symlinkat(target.as_ptr(), loc.dirfd(), loc.name.as_ptr()) })?;
        loc.attr()
    }

    /// Create a FIFO or a socket: something local programs meet at. No device
    /// nodes, which would open the server's hardware to its users.
    pub fn make_node(&self, rel: &str, kind: FileKind, perm: u16) -> FsResult<Attr> {
        let file_type = match kind {
            FileKind::Fifo => libc::S_IFIFO,
            FileKind::Socket => libc::S_IFSOCK,
            _ => return Err(FsError::new(ErrorKind::PermissionDenied, "only FIFOs and sockets can be created")),
        };
        let loc = self.locate(rel)?;
        // SAFETY: valid fd and C string.
        cvt(unsafe { libc::mknodat(loc.dirfd(), loc.name.as_ptr(), file_type | client_mode(perm), 0) })?;
        let node = loc.open(libc::O_PATH, 0)?;
        chmod(&node, client_mode(perm))?;
        Ok(attr_from(&node.metadata()?))
    }

    /// Give the file `from` the name `to` as well.
    pub fn link(&self, from: &str, to: &str) -> FsResult<Attr> {
        let (src, dst) = (self.locate(from)?, self.locate(to)?);
        let _changing = self.changing(&[&src, &dst]);
        if src.attr()?.kind == FileKind::Dir {
            return Err(FsError::new(ErrorKind::PermissionDenied, "is a directory"));
        }
        // SAFETY: valid fds and C strings. Without AT_SYMLINK_FOLLOW.
        cvt(unsafe { libc::linkat(src.dirfd(), src.name.as_ptr(), dst.dirfd(), dst.name.as_ptr(), 0) })?;
        dst.attr()
    }

    /// The extended attributes that clients may see, and the attributes the
    /// file had while they were read.
    pub fn xattrs(&self, rel: &str) -> FsResult<(Attr, Vec<Xattr>)> {
        let file = self.locate(rel)?.open(libc::O_PATH, 0)?;
        let mut before = file.metadata()?;
        for _ in 0..3 {
            let xattrs = xattr::read(&file, &before)?;
            let after = file.metadata()?;
            if (before.ctime(), before.ctime_nsec()) == (after.ctime(), after.ctime_nsec()) {
                return Ok((attr_from(&after), xattrs));
            }
            before = after;
        }
        // Changes all the time: what is read next will not be valid for long either.
        Ok((attr_from(&before), xattr::read(&file, &before)?))
    }

    /// Set an extended attribute, or remove it if there is no `value`.
    pub fn set_xattr(&self, rel: &str, name: &str, value: Option<&[u8]>) -> FsResult<(Attr, Vec<Xattr>)> {
        let loc = self.locate(rel)?;
        {
            // An upload takes them over from the version it replaces.
            let _changing = self.changing(&[&loc]);
            xattr::set(&loc.open(libc::O_PATH, 0)?, name, value)?;
        }
        self.xattrs(rel)
    }

    /// Create the temporary file an upload is written to, in the target's
    /// directory (same filesystem, so the final rename is atomic). For a
    /// patch upload it starts as a copy of the first `keep` bytes of the
    /// current file, which must be the `base` version. This may take long, so
    /// it fails early once `cancelled`.
    pub fn begin_upload(&self, rel: &str, mode: UploadMode, base: Option<Version>, cancelled: &AtomicBool) -> FsResult<Begin> {
        let target = self.locate(rel)?;
        if target.is_root() {
            return Err(FsError::new(ErrorKind::IsDir, "share root"));
        }
        let source = match mode {
            UploadMode::Full => None,
            UploadMode::Patch { keep } => {
                let src = match target.open(libc::O_RDONLY | libc::O_NONBLOCK, 0) {
                    Ok(f) => f,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Begin::Conflict(None)),
                    Err(e) => return Err(e.into()),
                };
                let current = attr_from(&src.metadata()?);
                if current.kind != FileKind::File || Some(current.version) != base {
                    return Ok(Begin::Conflict(Some(current)));
                }
                if keep > current.size {
                    return Err(FsError::new(ErrorKind::InvalidArgument, "patch keeps more than the file holds"));
                }
                Some((src, keep))
            }
        };
        let (tmp_name, file) = loop {
            let tmp_name = cstring(&upload_tmp_name())?;
            let file = File::from(openat(target.dirfd(), &tmp_name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL, 0o600)?);
            // Marks the file as in use for `remove_stale_uploads` of another
            // process exporting the same directory. Best effort.
            let _ = locks::flock(&file, libc::LOCK_EX);
            // Which may have been faster.
            if file.metadata()?.nlink() > 0 {
                break (tmp_name, file);
            }
        };
        let up = UploadFile { target, tmp_name, file };
        if let Some((src, keep)) = source {
            copy_prefix(&src, &up.file, keep, cancelled)?;
        }
        Ok(Begin::Started(up))
    }

    /// Remove temp files of uploads that a crashed daemon left behind. They
    /// are hidden from clients but take up space and keep directories from
    /// being removed. Files of running uploads are recognised by their name
    /// (this process) or their lock (others). Returns how many were removed.
    pub fn remove_stale_uploads(&self) -> usize {
        let mut removed = 0;
        let _ = self.walk_files(String::new(), |dir, rel, name, _| {
            if name.starts_with(TMP_PREFIX) && !name.starts_with(upload_tmp_prefix()) {
                match remove_if_unlocked(dir, name) {
                    Ok(true) => removed += 1,
                    Ok(false) => {}
                    Err(e) => tracing::warn!(share = %self.name, dir = %rel, name, "cannot remove stale upload: {e}"),
                }
            }
            ControlFlow::Continue(())
        });
        removed
    }

    /// Atomically replace the target with the uploaded temp file, after
    /// verifying the optimistic-concurrency precondition.
    pub fn commit_upload(&self, up: &UploadFile, new: Final) -> FsResult<Commit> {
        let Final { base, perm, size, mtime, force, stay_locked } = new;
        let check = || -> FsResult<Result<Option<fs::Metadata>, Option<Attr>>> {
            // The directory has been open for as long as the upload: it may have
            // been moved, even out of the share.
            let id = |dir: &OwnedFd| File::from(dir.try_clone()?).metadata().map(|m| (m.dev(), m.ino()));
            let held = id(&up.target.dir)?;
            if !self.locate(&up.target.rel).is_ok_and(|now| id(&now.dir).is_ok_and(|i| i == held)) {
                return Err(FsError::new(ErrorKind::Stale, "the directory was moved or removed"));
            }
            let md = up.target.try_metadata()?;
            let current = md.as_ref().map(attr_from);
            if current.as_ref().is_some_and(|c| c.kind == FileKind::Dir) {
                return Err(FsError::new(ErrorKind::IsDir, "target is a directory"));
            }
            let matches = force || current.as_ref().map(|c| c.version) == base;
            Ok(if matches { Ok(md) } else { Err(current) })
        };
        let current_md = match check()? {
            Ok(md) => md,
            Err(current) => return Ok(Commit::Conflict(current)),
        };
        let file = &up.file;
        file.set_len(size)?;
        file.set_permissions(fs::Permissions::from_mode(client_mode(perm)))?;
        if let Some(md) = &current_md {
            // Keep the original owner when replacing (best effort, needs privileges).
            if std::os::unix::fs::fchown(file, Some(md.uid()), Some(md.gid())).is_err() {
                // Without privileges at least a group of our own.
                let _ = std::os::unix::fs::fchown(file, None, Some(md.gid()));
            }
        }
        if let Some(t) = mtime {
            file.set_times(fs::FileTimes::new().set_modified(t.to_system_time()))?;
        }
        file.sync_all()?;
        let changing = self.changing(&[&up.target]);
        // Again: syncing may have taken long.
        let replaced = match check()? {
            Ok(md) => md,
            Err(current) => return Ok(Commit::Conflict(current)),
        };
        if replaced.is_some_and(|md| md.is_file()) {
            // Not before: they may be changed during the upload. A failure must
            // not cost the content.
            let copied = up.target.open(libc::O_PATH, 0).and_then(|old| xattr::copy(&old, file));
            if let Err(e) = copied {
                tracing::warn!(path = %up.target.rel, "extended attributes are lost: {e}");
            }
            // The mode is a part of the ACL.
            file.set_permissions(fs::Permissions::from_mode(client_mode(perm)))?;
        }
        // Before anybody else can see it by its name.
        let lock = if stay_locked { Some(FileLock::try_new(file.try_clone()?)?.ok_or_else(in_use)?) } else { None };
        let dir = up.target.dirfd();
        // SAFETY: valid fd and C strings; both names live in the same directory.
        cvt(unsafe { libc::renameat(dir, up.tmp_name.as_ptr(), dir, up.target.name.as_ptr()) })?;
        // Not looked up by name later: it may be another file by then.
        let attr = attr_from(&file.metadata()?);
        if lock.is_none() {
            // From now on this is a regular file that others may lock.
            locks::flock(file, libc::LOCK_UN)?;
        }
        drop(changing);
        // The client forgets its copy of the change once we have answered: a
        // power loss must not bring the old version back.
        up.target.sync_dir()?;
        Ok(Commit::Done(attr, lock))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static GO_ON: AtomicBool = AtomicBool::new(false);

    fn share() -> (tempfile::TempDir, Share) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("root")).unwrap();
        let s = Share::new("t", &dir.path().join("root"), false).unwrap();
        (dir, s)
    }

    fn secret(dir: &tempfile::TempDir) -> PathBuf {
        let p = dir.path().join("secret.txt");
        std::fs::write(&p, b"top secret").unwrap();
        p
    }

    /// Only a local user of the server can make a FIFO. Opening one waits for
    /// the other end, which would block a thread of the daemon forever.
    #[test]
    fn create_does_not_wait_for_a_fifo() {
        let (_dir, s) = share();
        let fifo = s.root.join("pipe");
        let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let s = std::sync::Arc::new(s);
        let create = || {
            let (tx, rx) = std::sync::mpsc::channel();
            let s = s.clone();
            std::thread::spawn(move || tx.send(s.create("pipe", 0o666, false, None)));
            rx.recv_timeout(std::time::Duration::from_secs(5)).expect("waits for a reader")
        };
        assert_eq!(create().unwrap_err().kind, ErrorKind::InvalidArgument);
        // Also if there is one.
        let _reader = openat(libc::AT_FDCWD, &c, libc::O_RDONLY | libc::O_NONBLOCK, 0).unwrap();
        assert_eq!(create().unwrap_err().kind, ErrorKind::InvalidArgument);
        assert_eq!(fs::metadata(&fifo).unwrap().mode() & 0o777, 0o600, "nothing is changed");
    }

    /// Holes cost neither time nor space, on any file system: a file may be
    /// a small one that claims to be terabytes long.
    #[test]
    fn patch_upload_keeps_holes() {
        // Copies holes as zeros, unlike btrfs and xfs.
        let Ok(dir) = tempfile::tempdir_in("/dev/shm") else { return };
        let s = Share::new("t", dir.path(), false).unwrap();
        const SIZE: u64 = 512 << 20;
        let f = File::create(dir.path().join("f")).unwrap();
        f.set_len(SIZE).unwrap();
        f.write_all_at(b"start", 0).unwrap();
        f.write_all_at(b"middle", SIZE / 2 + 5).unwrap();
        let base = s.stat("f").unwrap().version;
        for keep in [SIZE, SIZE / 2 + 8] {
            let up = started(s.begin_upload("f", UploadMode::Patch { keep }, Some(base), &GO_ON).unwrap());
            let mut found = [0; 8];
            up.file.read_at(&mut found, 0).unwrap();
            assert_eq!(&found, b"start\0\0\0");
            found = [0; 8];
            up.file.read_at(&mut found, SIZE / 2 + 5).unwrap();
            assert_eq!(&found, if keep == SIZE { b"middle\0\0" } else { b"mid\0\0\0\0\0" });
            let md = up.file.metadata().unwrap();
            assert_eq!(md.len(), keep);
            assert!(md.blocks() * 512 < 1 << 20, "{} blocks", md.blocks());
            drop(up);
        }
        // Nobody waits for the result any more.
        let r = s.begin_upload("f", UploadMode::Patch { keep: SIZE }, Some(base), &AtomicBool::new(true));
        assert!(r.is_err());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// Two processes that export the same directory (each has its own `Share`)
    /// must not both replace the version that only one of them saw last.
    #[test]
    fn only_one_process_replaces_a_version() {
        let (_dir, first) = share();
        let second = Share::new("other", &first.root, false).unwrap();
        let start = std::sync::Barrier::new(2);
        for round in 0..200u32 {
            fs::write(first.root.join("f"), format!("{round}")).unwrap();
            let base = first.stat("f").unwrap().version;
            let commit = |s: &Share, size: u64| {
                let up = started(s.begin_upload("f", UploadMode::Full, Some(base), &GO_ON).unwrap());
                start.wait();
                matches!(s.commit_upload(&up, Final { base: Some(base), perm: 0o644, size, mtime: None, force: false, ..Final::default() }).unwrap(), Commit::Done(..))
            };
            let done = std::thread::scope(|t| {
                let other = t.spawn(|| commit(&second, 1000));
                [commit(&first, 2000), other.join().unwrap()]
            });
            assert_ne!(done[0], done[1], "round {round}: {done:?}");
        }
    }

    /// A lock of somebody else on the directory does not stop the server.
    #[test]
    fn locked_directory_can_be_changed() {
        let (_dir, s) = share();
        fs::write(s.root.join("f"), "").unwrap();
        let dir = File::open(&s.root).unwrap();
        // SAFETY: valid fd.
        assert_eq!(unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) }, 0);
        s.rename("f", "g", true, None).unwrap();
    }

    #[test]
    fn truncation_expects_a_version() {
        let (_dir, s) = share();
        fs::write(s.root.join("f"), "0123").unwrap();
        let (loc, seen) = (s.locate("f").unwrap(), s.stat("f").unwrap().version);
        let cut = s.truncate(&loc, 3, Some(seen)).unwrap().unwrap();
        assert_eq!(cut.size, 3);
        assert_eq!(s.truncate(&loc, 1, Some(seen)).unwrap().unwrap_err().version, cut.version);
        assert_eq!(fs::read(s.root.join("f")).unwrap(), b"012");
    }

    #[test]
    fn listings_tell_where_links_lead() {
        let (_dir, s) = share();
        fs::write(s.root.join("file"), "").unwrap();
        s.symlink("link", "../x").unwrap();
        s.symlink("long", &"x".repeat(MAX_LISTED_LINK + 1)).unwrap();
        let links: Vec<_> = s.read_dir("").unwrap().into_iter().map(|e| (e.name, e.link)).collect();
        assert_eq!(links, [("file".into(), None), ("link".into(), Some("../x".into())), ("long".into(), None)]);
    }

    #[test]
    fn sticky_directories_protect_files_of_others() {
        for (mode, owners, expected) in [
            (0o41777, [0, 7], true),
            (0o40777, [0, 7], false),
            (0o41777, [0, 5], false),
            (0o41777, [5, 7], false),
        ] {
            assert_eq!(sticky_protects(mode, owners, 5), expected, "{mode:o} {owners:?}");
        }
    }

    #[test]
    fn names_are_bytes() {
        let (_dir, s) = share();
        let raw = |name: &[u8]| s.root.join(std::ffi::OsStr::from_bytes(name));
        fs::write(raw(b"caf\xe9"), "x").unwrap();
        assert_eq!(s.read_dir("").unwrap()[0].name, "caf\u{10fee9}");
        s.rename("caf\u{10fee9}", "\u{10feff}", true, None).unwrap();
        assert!(raw(b"\xff").exists());
        s.symlink("link", "\u{10fefe}").unwrap();
        assert_eq!(fs::read_link(raw(b"link")).unwrap().as_os_str().as_bytes(), b"\xfe");
        assert_eq!(s.read_link("link").unwrap(), "\u{10fefe}");
        assert_eq!(s.stat("\u{10fec3}\u{10fea9}").unwrap_err().kind, ErrorKind::InvalidPath);
    }

    #[test]
    fn only_harmless_nodes_are_created() {
        let (_dir, s) = share();
        for kind in [FileKind::Fifo, FileKind::Socket] {
            let name = format!("{kind:?}");
            let attr = s.make_node(&name, kind, 0o6622).unwrap();
            assert_eq!((attr.kind, attr.perm), (kind, 0o622));
            assert_eq!(s.make_node(&name, kind, 0o600).unwrap_err().kind, ErrorKind::Exists);
        }
        for kind in [FileKind::CharDevice, FileKind::BlockDevice, FileKind::File, FileKind::Dir, FileKind::Symlink] {
            assert_eq!(s.make_node("x", kind, 0o600).unwrap_err().kind, ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn hard_links() {
        let (_dir, s) = share();
        fs::write(s.root.join("a"), "x").unwrap();
        fs::create_dir(s.root.join("d")).unwrap();
        let attr = s.link("a", "d/b").unwrap();
        assert_eq!((attr.nlink, attr.version), (2, s.stat("a").unwrap().version));
        assert_eq!(s.link("a", "d/b").unwrap_err().kind, ErrorKind::Exists);
        assert!(s.link("d", "e").is_err() && s.link("../secret.txt", "e").is_err());
        // Never the target of a symlink, which may be outside of the share.
        s.symlink("link", "../secret.txt").unwrap();
        assert_eq!(s.link("link", "link2").unwrap().kind, FileKind::Symlink);
        // A client sees two files, one of which replaces the other.
        assert_eq!(s.rename("a", "d/b", true, None).unwrap_err().kind, ErrorKind::Exists);
        assert_eq!(s.rename("a", "d/b", false, None).unwrap().nlink, 1);
        assert_eq!(s.stat("a").unwrap_err().kind, ErrorKind::NotFound);
        assert_eq!(fs::read(s.root.join("d/b")).unwrap(), b"x");
    }

    /// An upload replaces the file, but it stays the same one to its users.
    #[test]
    fn xattrs_survive_an_upload() {
        let (_dir, s) = share();
        fs::write(s.root.join("f"), "old").unwrap();
        let tag = |value: &[u8]| Xattr { name: "user.tag".into(), value: value.to_vec() };
        if s.set_xattr("f", "user.tag", Some(b"1")).is_err_and(|e| e.kind == ErrorKind::Unsupported) {
            return eprintln!("SKIPPED: no extended attributes here");
        }
        let base = s.stat("f").unwrap().version;
        let up = started(s.begin_upload("f", UploadMode::Full, Some(base), &GO_ON).unwrap());
        // During the upload.
        s.set_xattr("f", "user.tag", Some(b"\xff\0")).unwrap();
        let done = s.commit_upload(&up, Final { base: Some(base), perm: 0o640, ..Final::default() }).unwrap();
        assert!(matches!(done, Commit::Done(..)));
        assert_eq!(s.xattrs("f").unwrap().1, [tag(b"\xff\0")]);
        assert_eq!(s.stat("f").unwrap().perm, 0o640);
        assert!(!s.list("", true).unwrap()[0].no_xattrs);
        s.set_xattr("f", "user.tag", None).unwrap();
        s.set_xattr("f", "user.tag", None).unwrap();
        assert!(s.xattrs("f").unwrap().1.is_empty() && s.list("", true).unwrap()[0].no_xattrs);
    }

    #[test]
    fn attributes_of_the_system_are_not_shared() {
        let (dir, s) = share();
        fs::write(s.root.join("f"), "").unwrap();
        for name in ["security.capability", "trusted.x", "system.nfs4_acl", "user.", "tag", ""] {
            assert_eq!(s.set_xattr("f", name, Some(b"x")).unwrap_err().kind, ErrorKind::PermissionDenied, "{name}");
        }
        s.symlink("link", secret(&dir).to_str().unwrap()).unwrap();
        assert!(s.set_xattr("link", "user.x", Some(b"x")).is_err(), "links are not followed");
        assert_eq!(s.xattrs("link").unwrap().1, []);
    }

    /// Clients try again after an `Io` error.
    #[test]
    fn hopeless_requests_are_no_io_errors() {
        let (_dir, s) = share();
        assert_eq!(s.create(&"x".repeat(256), 0o644, true, None).unwrap_err().kind, ErrorKind::InvalidArgument);
        assert_eq!(FsError::from(io::Error::from_raw_os_error(libc::EFBIG)).kind, ErrorKind::InvalidArgument);
    }

    #[test]
    fn dotdot_is_rejected() {
        let (dir, s) = share();
        secret(&dir);
        for p in ["..", "../secret.txt", "a/../../secret.txt", "./x", "a/./b"] {
            assert_eq!(s.stat(p).unwrap_err().kind, ErrorKind::InvalidPath, "{p}");
            assert_eq!(s.read(p, 0, 100, None).unwrap_err().kind, ErrorKind::InvalidPath, "{p}");
        }
    }

    #[test]
    fn symlink_to_outside_dir_is_not_traversed() {
        let (dir, s) = share();
        secret(&dir);
        // A client may create any symlink through the protocol...
        s.symlink("evil", dir.path().to_str().unwrap()).unwrap();
        s.symlink("rel", "..").unwrap();
        // ...but the server never walks through it.
        for p in ["evil/secret.txt", "rel/secret.txt"] {
            assert_eq!(s.read(p, 0, 100, None).unwrap_err().kind, ErrorKind::NotDir, "{p}");
            assert!(s.read_dir(p.split('/').next().unwrap()).is_err());
            assert!(s.create(&format!("{}/new", p.split('/').next().unwrap()), 0o644, true, None).is_err());
        }
        assert!(!dir.path().join("new").exists());
        // The symlinks themselves are visible as symlinks.
        assert_eq!(s.stat("evil").unwrap().kind, FileKind::Symlink);
        assert_eq!(s.read_link("rel").unwrap(), "..");
    }

    #[test]
    fn final_symlink_is_never_followed() {
        let (dir, s) = share();
        let secret = secret(&dir);
        s.symlink("link", secret.to_str().unwrap()).unwrap();
        assert!(s.read("link", 0, 100, None).is_err());
        assert!(s.set_attr("link", Some(0o777), None, None, None).is_err());
        assert_eq!(std::fs::metadata(&secret).unwrap().permissions().mode() & 0o777, 0o644);
        let loc = s.locate("link").unwrap();
        assert!(s.truncate(&loc, 0, None).is_err());
        assert_eq!(std::fs::read(&secret).unwrap(), b"top secret");
        // Uploads replace the link itself, not its target.
        let up = started(s.begin_upload("link", UploadMode::Full, None, &GO_ON).unwrap());
        assert!(matches!(s.commit_upload(&up, Final { base: None, perm: 0o644, size: 0, mtime: None, force: true, ..Final::default() }).unwrap(), Commit::Done(..)));
        assert_eq!(std::fs::read(&secret).unwrap(), b"top secret");
        // Deleting the link deletes only the link.
        s.unlink(&s.locate("link").unwrap(), None).unwrap();
        assert!(secret.exists());
    }

    #[test]
    fn directory_swap_after_locate_cannot_escape() {
        // Simulates the race: the parent directory is replaced by a symlink to
        // the outside between path resolution and the actual operation.
        let (dir, s) = share();
        secret(&dir);
        s.mkdir("d", 0o755).unwrap();
        let loc = s.locate("d/secret.txt").unwrap();
        std::fs::rename(s.root.join("d"), s.root.join("d-moved")).unwrap();
        std::os::unix::fs::symlink(dir.path(), s.root.join("d")).unwrap();
        // The held directory fd still points at the original (now d-moved) dir.
        assert_eq!(loc.attr().unwrap_err().kind, ErrorKind::NotFound);
        assert!(s.read("d/secret.txt", 0, 10, None).is_err());
    }

    fn started(b: Begin) -> UploadFile {
        match b {
            Begin::Started(u) => u,
            Begin::Conflict(_) => panic!("unexpected conflict"),
        }
    }

    #[test]
    fn upload_conflict_detection() {
        let (_dir, s) = share();
        let attr = s.create("f.txt", 0o644, true, None).unwrap().0;

        let up = started(s.begin_upload("f.txt", UploadMode::Full, Some(attr.version), &GO_ON).unwrap());
        up.file.write_all_at(b"hello", 0).unwrap();
        let new = match s.commit_upload(&up, Final { base: Some(attr.version), perm: 0o640, size: 5, mtime: None, force: false, ..Final::default() }).unwrap() {
            Commit::Done(a, _) => a,
            Commit::Conflict(_) => panic!("unexpected conflict"),
        };
        assert_eq!((new.size, new.perm), (5, 0o640));
        assert_eq!(s.read("f.txt", 0, 100, None).unwrap().unwrap(), b"hello");

        let up = started(s.begin_upload("f.txt", UploadMode::Full, Some(attr.version), &GO_ON).unwrap());
        match s.commit_upload(&up, Final { base: Some(attr.version), perm: 0o644, size: 0, mtime: None, force: false, ..Final::default() }).unwrap() {
            Commit::Conflict(Some(cur)) => assert_eq!(cur.version, new.version),
            _ => panic!("expected conflict"),
        }
        drop(up);
        let names: Vec<_> = s.read_dir("").unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, vec!["f.txt"]);
        assert_eq!(s.stat(&format!("{TMP_PREFIX}1.1")).unwrap_err().kind, ErrorKind::InvalidPath);
        // Versioned reads detect a changed file.
        assert!(s.read("f.txt", 0, 10, Some(new.version)).unwrap().is_ok());
        assert!(s.read("f.txt", 0, 10, Some(attr.version)).unwrap().is_err());
    }

    #[test]
    fn patch_upload() {
        let (_dir, s) = share();
        s.create("p.bin", 0o644, true, None).unwrap();
        let up = started(s.begin_upload("p.bin", UploadMode::Full, None, &GO_ON).unwrap());
        up.file.write_all_at(b"0123456789", 0).unwrap();
        let Commit::Done(v1, _) = s.commit_upload(&up, Final { base: None, perm: 0o644, size: 10, mtime: None, force: true, ..Final::default() }).unwrap() else { panic!() };

        // Keep the first 8 bytes, patch bytes 2..4, append, final size 12.
        let up = started(s.begin_upload("p.bin", UploadMode::Patch { keep: 8 }, Some(v1.version), &GO_ON).unwrap());
        up.file.write_all_at(b"AB", 2).unwrap();
        up.file.write_all_at(b"XY", 10).unwrap();
        let Commit::Done(v2, _) = s.commit_upload(&up, Final { base: Some(v1.version), perm: 0o644, size: 12, mtime: None, force: false, ..Final::default() }).unwrap() else { panic!() };
        assert_eq!(s.read("p.bin", 0, 100, None).unwrap().unwrap(), b"01AB4567\0\0XY");
        assert_eq!(v2.size, 12);

        // A patch against a stale base is refused before any data is sent.
        assert!(matches!(
            s.begin_upload("p.bin", UploadMode::Patch { keep: 1 }, Some(v1.version), &GO_ON).unwrap(),
            Begin::Conflict(Some(_))
        ));
        assert!(s.begin_upload("p.bin", UploadMode::Patch { keep: 100 }, Some(v2.version), &GO_ON).is_err());
    }

    #[test]
    fn concurrent_uploads_do_not_collide() {
        let (_dir, s) = share();
        // As two sessions would do it, in one directory and to one file.
        let ups: Vec<_> = ["a", "b", "b"].map(|p| started(s.begin_upload(p, UploadMode::Full, None, &GO_ON).unwrap())).into();
        for (i, up) in ups.iter().enumerate() {
            up.file.write_all_at(&[b'0' + i as u8], 0).unwrap();
        }
        for up in &ups[..2] {
            assert!(matches!(s.commit_upload(up, Final { perm: 0o644, size: 1, ..Final::default() }).unwrap(), Commit::Done(..)));
        }
        assert!(matches!(s.commit_upload(&ups[2], Final { perm: 0o644, size: 1, ..Final::default() }).unwrap(), Commit::Conflict(_)));
        assert_eq!(s.read("a", 0, 9, None).unwrap().unwrap(), b"0");
        assert_eq!(s.read("b", 0, 9, None).unwrap().unwrap(), b"1");
        // A committed file is not left locked while the upload still exists.
        assert!(FileLock::try_new(s.locate("a").unwrap().open_rw().unwrap()).unwrap().is_some());
    }

    /// Run two operations at the same time, as two sessions would, and return
    /// how many succeeded.
    fn race(a: impl FnOnce() -> bool + Send, b: impl FnOnce() -> bool + Send) -> usize {
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            let a = s.spawn(|| {
                start.wait();
                a()
            });
            let b = s.spawn(|| {
                start.wait();
                b()
            });
            [a.join().unwrap(), b.join().unwrap()].into_iter().filter(|done| *done).count()
        })
    }

    /// Of two uploads based on the same version only one may replace it: the
    /// other client has to hear of the conflict.
    #[test]
    fn simultaneous_commits_conflict() {
        let (_dir, s) = share();
        for i in 0..20 {
            let name = format!("f{i}");
            let base = (i % 2 == 0).then(|| s.create(&name, 0o644, true, None).unwrap().0.version);
            let commit = |data: &'static [u8]| {
                let up = started(s.begin_upload(&name, UploadMode::Full, base, &GO_ON).unwrap());
                up.file.write_all_at(data, 0).unwrap();
                let s = &s;
                move || match s.commit_upload(&up, Final { base, perm: 0o644, size: data.len() as u64, mtime: None, force: false, ..Final::default() }).unwrap() {
                    Commit::Done(attr, _) => {
                        assert_eq!(attr.size, data.len() as u64, "the reply describes the other file");
                        true
                    }
                    Commit::Conflict(current) => {
                        assert!(current.is_some());
                        false
                    }
                }
            };
            assert_eq!(race(commit(b"1"), commit(b"22")), 1, "round {i}");
        }
    }

    /// The same for renames over a certain version.
    #[test]
    fn simultaneous_replacements_conflict() {
        let (_dir, s) = share();
        for i in 0..3000 {
            let base = s.create("to", 0o644, false, None).unwrap().0.version;
            s.create("a", 0o644, true, None).unwrap();
            s.create("b", 0o644, true, None).unwrap();
            let done = race(|| s.rename("a", "to", true, Some(base)).is_ok(), || s.rename("b", "to", true, Some(base)).is_ok());
            assert_eq!(done, 1, "round {i}");
            for n in ["a", "b", "to"] {
                let _ = s.unlink(&s.locate(n).unwrap(), None);
            }
        }
    }

    #[test]
    fn time_is_only_set_on_the_expected_version() {
        let (_dir, s) = share();
        let old = s.create("f", 0o644, true, None).unwrap().0.version;
        let mtime = Some(Timestamp { secs: 1000, nanos: 5 });
        let Ok(new) = s.set_attr("f", None, None, mtime, Some(old)).unwrap() else { panic!("unexpected conflict") };
        assert_eq!(Some(new.mtime), mtime);
        let Err(current) = s.set_attr("f", None, None, Some(Timestamp::now()), Some(old)).unwrap() else { panic!("no conflict") };
        assert_eq!(current.version, new.version);
        assert_eq!(s.stat("f").unwrap().version, new.version);
    }

    #[test]
    fn stale_uploads_are_removed() {
        let (dir, s) = share();
        s.mkdir("d", 0o755).unwrap();
        s.mkdir("d/e", 0o755).unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let tmp = |id: &str| format!("{TMP_PREFIX}{id}");
        for p in [root.join(tmp("1.1")), root.join("d/e").join(tmp("7.99")), outside.join(tmp("1.1")), root.join("d/keep")] {
            std::fs::write(p, b"x").unwrap();
        }
        // Running uploads: one of this daemon, one of another.
        let up = started(s.begin_upload("d/new", UploadMode::Full, None, &GO_ON).unwrap());
        let other = File::create(root.join("d").join(tmp("2.2"))).unwrap();
        assert_eq!(unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX) }, 0);

        assert_eq!(s.remove_stale_uploads(), 2);
        assert!(outside.join(tmp("1.1")).exists(), "symlinks must not be followed");
        assert!(root.join("d").join(tmp("2.2")).exists());
        assert!(root.join("d/keep").exists());
        assert!(matches!(s.commit_upload(&up, Final { base: None, perm: 0o644, size: 0, mtime: None, force: false, ..Final::default() }).unwrap(), Commit::Done(..)));
        s.rmdir("d/e").unwrap();
    }

    #[test]
    fn clients_cannot_set_setuid_or_setgid() {
        let (dir, s) = share();
        let mode = |p: &str| std::fs::metadata(dir.path().join("root").join(p)).unwrap().mode() & 0o7777;
        assert_eq!(s.create("created", 0o6755, true, None).unwrap().0.perm, 0o755);
        assert_eq!(s.set_attr("created", Some(0o6711), None, None, None).unwrap().unwrap().perm, 0o711);
        let up = started(s.begin_upload("uploaded", UploadMode::Full, None, &GO_ON).unwrap());
        assert!(matches!(s.commit_upload(&up, Final { base: None, perm: 0o4755, size: 0, mtime: None, force: false, ..Final::default() }).unwrap(), Commit::Done(..)));
        assert_eq!(mode("uploaded"), 0o755);
        assert_eq!(s.mkdir("d", 0o7777).unwrap().perm, 0o1777);
        // A setgid directory of the administrator stays one.
        std::fs::set_permissions(dir.path().join("root/d"), fs::Permissions::from_mode(0o2775)).unwrap();
        assert_eq!(s.set_attr("d", Some(0o700), None, None, None).unwrap().unwrap().perm, 0o2700);
    }

    #[test]
    fn rename_and_root_protection() {
        let (_dir, s) = share();
        s.create("a", 0o644, true, None).unwrap();
        s.create("b", 0o644, true, None).unwrap();
        assert_eq!(s.rename("a", "b", true, None).unwrap_err().kind, ErrorKind::Exists);
        s.mkdir("d", 0o755).unwrap();
        s.rename("a", "d/c", true, None).unwrap();
        assert!(s.stat("d/c").is_ok());
        assert!(s.rmdir("").is_err());
        assert!(s.rename("", "x", false, None).is_err());
        assert!(s.unlink(&s.locate("").unwrap(), None).is_err());
    }

    #[test]
    fn rename_replaces_only_the_expected_version() {
        let (_dir, s) = share();
        let a = s.create("a", 0o644, true, None).unwrap().0.version;
        let b = s.create("b", 0o644, true, None).unwrap().0.version;
        for other in [a, Version { size: 1, ..b }] {
            assert_eq!(s.rename("a", "b", true, Some(other)).unwrap_err().kind, ErrorKind::Exists);
        }
        assert_eq!(s.rename("missing", "b", true, Some(b)).unwrap_err().kind, ErrorKind::NotFound);
        assert_eq!(s.stat("b").unwrap().version, b);
        assert_eq!(s.rename("a", "b", true, Some(b)).unwrap().version, a);
        assert!(s.stat("a").is_err());
        // The target is gone already.
        assert_eq!(s.rename("b", "c", true, Some(b)).unwrap().version, a);
    }

    #[test]
    fn ascii_and_unicode_names() {
        let (_dir, s) = share();
        for name in ["plain.txt", "with space.txt", "!#$%&'()+,;=@[]^_`{}~.dat", "-dash", ".hidden", "Тест ✓.txt"] {
            s.create(name, 0o644, true, None).unwrap();
            assert_eq!(s.stat(name).unwrap().kind, FileKind::File, "{name}");
        }
        assert_eq!(s.read_dir("").unwrap().len(), 6);
    }

    /// The directory of an upload is kept open. If it has been moved out of
    /// the share meanwhile, nothing may be written there any more.
    #[test]
    fn upload_does_not_follow_its_directory_out_of_the_share() {
        let (dir, s) = share();
        s.mkdir("proj", 0o755).unwrap();
        let begin = || match s.begin_upload("proj/f", UploadMode::Full, None, &GO_ON).unwrap() {
            Begin::Started(up) => up,
            Begin::Conflict(_) => panic!("conflict"),
        };
        let commit = |up: UploadFile| match s.commit_upload(&up, Final { base: None, perm: 0o644, size: 0, mtime: None, force: true, ..Final::default() }) {
            Ok(_) => None,
            Err(e) => Some(e.kind),
        };
        let private = dir.path().join("private");
        let up = begin();
        fs::rename(s.root.join("proj"), &private).unwrap();
        assert_eq!(commit(up), Some(ErrorKind::Stale));
        assert_eq!(fs::read_dir(&private).unwrap().count(), 0, "nothing is left there");

        // Another directory has taken its place.
        s.mkdir("proj", 0o755).unwrap();
        let up = begin();
        fs::rename(s.root.join("proj"), dir.path().join("private2")).unwrap();
        s.mkdir("proj", 0o755).unwrap();
        assert_eq!(commit(up), Some(ErrorKind::Stale));
        assert_eq!(commit(begin()), None);
    }

    /// `open(2)` with `O_CREAT` leaves the mode of an existing file alone.
    #[test]
    fn create_does_not_change_the_mode_of_an_existing_file() {
        let (_dir, s) = share();
        assert_eq!(s.create("f", 0o600, false, None).unwrap().0.perm, 0o600);
        assert_eq!(s.create("f", 0o666, false, None).unwrap().0.perm, 0o600);
        assert_eq!(s.create("f", 0o666, true, None).unwrap_err().kind, ErrorKind::Exists);
    }

    /// Clients recognize the file they have created by its time.
    #[test]
    fn create_sets_the_time_of_new_files_only() {
        let (_dir, s) = share();
        let time = |secs| Some(Timestamp { secs, nanos: 123_456_789 });
        let (new, file) = s.create("f", 0o600, false, time(1_700_000_000)).unwrap();
        assert!(file.is_some());
        assert_eq!(Some(new.mtime), time(1_700_000_000));
        let (old, file) = s.create("f", 0o600, false, time(1_800_000_000)).unwrap();
        assert!(file.is_none());
        assert_eq!(old.version, new.version);
    }
}
