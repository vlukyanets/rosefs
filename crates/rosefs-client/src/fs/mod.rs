//! FUSE filesystem.
//!
//! Model (close-to-open consistency, block cache):
//! - `open` revalidates against the server. File content is cached in
//!   256 KiB blocks ([`crate::blocks`]) fetched on demand, with read-ahead
//!   for sequential reads; a cached version that is still current is reused.
//! - Opening for writing takes the server's exclusive write lease, so only
//!   one actor writes a file at a time; on the client itself only one
//!   process (thread group) may hold a file open for writing. Violations
//!   fail with `EBUSY` (a "sharing violation"). A file opened for writing is
//!   completed locally first (missing blocks are fetched), unless `O_TRUNC`
//!   discards its content anyway.
//! - Writes go to the local copy; on close the file is queued for upload and
//!   `close()` returns at once. The uploader ([`crate::sync`]) sends only the
//!   changed blocks and keeps the lease until the upload is done. Offline,
//!   the queue simply waits for the server.
//! - Requests are served by a pool of worker threads, so a slow transfer
//!   does not block other file operations. See [`crate::sync`] for the
//!   locking rules.

mod attributes;
mod content;
mod handles;
mod inodes;
mod invalidate;
mod names;
mod pool;
mod xattrs;

use std::{
    collections::HashMap, ffi::OsStr, fs, os::unix::ffi::OsStrExt, path::Path,
    sync::{Arc, Condvar, Mutex, atomic::{AtomicU64, Ordering}},
    time::{Duration, Instant},
};

use fuser::{
    Filesystem, KernelConfig, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry,
    ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, TimeOrNow, consts::FUSE_ATOMIC_O_TRUNC,
};
use rosefs_proto::{Access, StatFs, path::{escape, join, parent, unescape, valid_name}};

use crate::{
    cache::EvictionPolicy, config::MountSpec,
    remote::{RResult, RemoteError},
    sync::{RangeLocks, Shared},
};

use attributes::NewAttr;
use handles::Handle;
use inodes::Inodes;
pub use invalidate::InvalidationTarget;
use names::DirList;
use pool::Pool;

type Res<T> = Result<T, i32>;

struct Inner {
    shared: Arc<Shared>,
    inodes: Mutex<Inodes>,
    handles: Mutex<HashMap<u64, Arc<Handle>>>,
    dirs: Mutex<HashMap<u64, DirList>>,
    next_fh: AtomicU64,
    /// Signalled (with `Shared::writers`) when a file is not being written any more.
    writer_gone: Condvar,
    /// Held while paths change (rename, removal) and while an open file is
    /// accounted for by its path (open, queueing, release). The kernel sends
    /// RELEASE at any time after close(), also during a rename. Taken before
    /// `Shared::cache`, never held across network calls.
    naming: Mutex<()>,
    /// Paths being renamed or removed right now, including the server's part.
    /// Unlike `Shared::ranges` not held during uploads, so that requests on
    /// open files may wait for it. Taken after `Shared::ranges`.
    moving: RangeLocks,
    uid: u32,
    gid: u32,
    ttl: Duration,
    read_only: bool,
    last_statfs: Mutex<StatFs>,
    cache_max_size: u64,
    cache_low_watermark: f64,
    eviction_policy: EvictionPolicy,
    readahead: u64,
    write_fetch_limit: u64,
    last_limit_warning: Mutex<Option<Instant>>,
}

/// Thread-group id of a (possibly non-main) thread: the unit of "one actor".
fn tgid(pid: u32) -> u32 {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("Tgid:")).and_then(|v| v.trim().parse().ok()))
        .unwrap_or(pid)
}

/// What the server answered; `None` if it is not reachable, then the cache and
/// the queue have to do.
fn online<T>(answer: RResult<T>) -> Res<Option<T>> {
    match answer {
        Ok(v) => Ok(Some(v)),
        Err(RemoteError::Offline) => Ok(None),
        Err(e) => Err(e.errno()),
    }
}

fn io_errno(e: std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(libc::EIO)
}

impl Inner {
    fn path_of(&self, ino: u64) -> Res<String> {
        self.inodes.lock().unwrap().path(ino).cloned().ok_or(libc::ENOENT)
    }

    fn child_path(&self, parent: u64, name: &OsStr) -> Res<String> {
        let name = escape(name.as_bytes());
        if !valid_name(&name) {
            return Err(libc::EINVAL);
        }
        Ok(join(&self.path_of(parent)?, &name))
    }

    fn writable(&self) -> Res<()> {
        let access = self.shared.remote.access().or(self.shared.cache().access());
        if self.read_only || access == Some(Access::ReadOnly) { Err(libc::EROFS) } else { Ok(()) }
    }

    /// Whether `paths` must be handled locally: offline, or queued changes
    /// involve them (the server does not reflect those yet).
    fn local_only(&self, paths: &[&str]) -> bool {
        if !self.shared.remote.is_online() {
            return true;
        }
        let cache = self.shared.cache();
        paths.iter().any(|p| cache.journal_touches(p))
    }

    /// The kernel may keep what could not be written in its page cache, and show
    /// it to readers. To be called after the reply: until then the pages are
    /// locked.
    fn forget_failed_write(&self, ino: u64, offset: u64, len: usize) {
        if let Some(inv) = self.shared.invalidator.get() {
            inv.content(ino, offset, len as u64);
        }
    }

    /// Created offline, and nothing is queued for it as it is still open.
    fn unknown_to_server(&self, path: &str) -> bool {
        self.shared.cache().get(path).is_some_and(|e| e.local_only)
    }
}

/// Of the kernel's `fuse.h`; our version of `fuser` does not know it.
const FUSE_HANDLE_KILLPRIV_V2: u32 = 1 << 28;

fn parent_path(p: &str) -> &str {
    parent(p)
}

pub struct RoseFs {
    inner: Arc<Inner>,
    pool: Pool,
}

impl RoseFs {
    pub fn new(shared: Arc<Shared>, spec: &MountSpec) -> Self {
        let inner = Arc::new(Inner {
            shared,
            inodes: Mutex::new(Inodes::new()),
            handles: Mutex::default(),
            dirs: Mutex::default(),
            next_fh: AtomicU64::new(1),
            writer_gone: Condvar::new(),
            naming: Mutex::new(()),
            moving: RangeLocks::default(),
            uid: spec.uid,
            gid: spec.gid,
            ttl: spec.attr_ttl,
            read_only: spec.read_only,
            last_statfs: Mutex::new(StatFs { bsize: 4096, namelen: 255, ..Default::default() }),
            cache_max_size: spec.cache_max_size,
            cache_low_watermark: spec.cache_low_watermark,
            eviction_policy: spec.eviction_policy,
            readahead: spec.readahead,
            write_fetch_limit: spec.write_fetch_limit,
            last_limit_warning: Mutex::new(None),
        });
        RoseFs { inner, pool: Pool::new(spec.threads) }
    }

    /// Handle to connect kernel cache invalidation once the session exists.
    pub fn invalidation_target(&self) -> InvalidationTarget {
        InvalidationTarget(self.inner.clone())
    }

    fn run(&self, f: impl FnOnce(&Inner) + Send + 'static) {
        let inner = self.inner.clone();
        self.pool.run(Box::new(move || f(&inner)));
    }

    /// Not in this thread, which takes the requests: others may be writing to the
    /// same pages, and then these stay locked until we answer.
    fn forget_failed_write(&self, ino: u64, offset: u64, len: usize) {
        self.run(move |fs| fs.forget_failed_write(ino, offset, len));
    }
}

impl Filesystem for RoseFs {
    fn init(&mut self, _req: &Request<'_>, config: &mut KernelConfig) -> Result<(), libc::c_int> {
        // Pass O_TRUNC to `open`. Otherwise the kernel opens the file first and
        // truncates it then: we would fetch content only to discard it.
        if config.add_capabilities(FUSE_ATOMIC_O_TRUNC).is_err() {
            tracing::debug!("the kernel does not support FUSE_ATOMIC_O_TRUNC");
        }
        // Else the kernel asks for `security.capability` before every write, to
        // remove it. Nobody can set it through us, and an upload comes without
        // setuid and setgid.
        if config.add_capabilities(FUSE_HANDLE_KILLPRIV_V2).is_err() {
            tracing::debug!("the kernel does not support FUSE_HANDLE_KILLPRIV_V2");
        }
        Ok(())
    }

    fn destroy(&mut self) {
        // Background threads keep running: the mount daemon drains the upload
        // queue before it exits (see `mount::run_foreground`).
        let shared = &self.inner.shared;
        if let Err(e) = shared.cache().save() {
            tracing::error!("saving cache state: {e}");
        }
    }

    fn lookup(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEntry) {
        let name = name.to_owned();
        self.run(move |fs| {
            let path = match fs.child_path(parent, &name) {
                Ok(p) => p,
                Err(e) => return reply.error(e),
            };
            // No negative caching: a name missing from the cache is always
            // looked up on the server, so files created by others appear at once.
            match fs.lookup_path(&path) {
                Ok(attr) => {
                    let ino = fs.inodes.lock().unwrap().lookup(&path);
                    let attr = fs.fuse_attr(ino, &attr);
                    reply.entry(&fs.entry_ttl(&attr), &attr, 0)
                }
                Err(e) => reply.error(e),
            }
        });
    }

    fn forget(&mut self, _req: &Request<'_>, ino: u64, nlookup: u64) {
        self.inner.inodes.lock().unwrap().forget(ino, nlookup);
    }

    fn getattr(&mut self, _req: &Request<'_>, ino: u64, _fh: Option<u64>, reply: ReplyAttr) {
        self.run(move |fs| match fs.do_getattr(ino) {
            Ok(a) => reply.attr(&fs.ttl, &a),
            Err(e) => reply.error(e),
        });
    }

    fn setattr(
        &mut self,
        req: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<std::time::SystemTime>,
        fh: Option<u64>,
        _crtime: Option<std::time::SystemTime>,
        _chgtime: Option<std::time::SystemTime>,
        _bkuptime: Option<std::time::SystemTime>,
        _flags: Option<u32>,
        reply: ReplyAttr,
    ) {
        let pid = req.pid();
        let change = NewAttr { mode, uid, gid, size, atime, mtime, fh };
        self.run(move |fs| match fs.do_setattr(pid, ino, change) {
            Ok(a) => reply.attr(&fs.ttl, &a),
            Err(e) => reply.error(e),
        });
    }

    fn readlink(&mut self, _req: &Request<'_>, ino: u64, reply: ReplyData) {
        self.run(move |fs| match fs.readlink(ino) {
            Ok(l) => reply.data(&unescape(&l)),
            Err(e) => reply.error(e),
        });
    }

    fn mkdir(&mut self, _req: &Request<'_>, parent: u64, name: &OsStr, mode: u32, umask: u32, reply: ReplyEntry) {
        let name = name.to_owned();
        self.run(move |fs| match fs.do_mkdir(parent, &name, mode, umask) {
            Ok(a) => reply.entry(&fs.entry_ttl(&a), &a, 0),
            Err(e) => reply.error(e),
        });
    }

    fn unlink(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let (name, pid) = (name.to_owned(), req.pid());
        self.run(move |fs| match fs.do_remove(tgid(pid), parent, &name, false) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        });
    }

    fn rmdir(&mut self, req: &Request<'_>, parent: u64, name: &OsStr, reply: ReplyEmpty) {
        let (name, pid) = (name.to_owned(), req.pid());
        self.run(move |fs| match fs.do_remove(tgid(pid), parent, &name, true) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        });
    }

    fn symlink(&mut self, _req: &Request<'_>, parent: u64, link_name: &OsStr, target: &Path, reply: ReplyEntry) {
        let (name, target) = (link_name.to_owned(), target.to_path_buf());
        self.run(move |fs| match fs.symlink(parent, &name, &target) {
            Ok(a) => reply.entry(&fs.entry_ttl(&a), &a, 0),
            Err(e) => reply.error(e),
        });
    }

    fn mknod(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _rdev: u32,
        reply: ReplyEntry,
    ) {
        let (name, pid) = (name.to_owned(), req.pid());
        self.run(move |fs| match fs.make_node(tgid(pid), parent, &name, mode, umask) {
            Ok(a) => reply.entry(&fs.entry_ttl(&a), &a, 0),
            Err(e) => reply.error(e),
        });
    }

    fn link(&mut self, _req: &Request<'_>, ino: u64, newparent: u64, newname: &OsStr, reply: ReplyEntry) {
        let name = newname.to_owned();
        self.run(move |fs| match fs.link(ino, newparent, &name) {
            Ok(a) => reply.entry(&fs.entry_ttl(&a), &a, 0),
            Err(e) => reply.error(e),
        });
    }

    fn getxattr(&mut self, _req: &Request<'_>, ino: u64, name: &OsStr, size: u32, reply: ReplyXattr) {
        // Answered inline: the kernel asks for `security.capability` before every write.
        let Some(name) = xattrs::shared_name(name) else { return reply.error(libc::EOPNOTSUPP) };
        self.run(move |fs| xattrs::answer(fs.get_xattr(ino, &name), size, reply));
    }

    fn listxattr(&mut self, _req: &Request<'_>, ino: u64, size: u32, reply: ReplyXattr) {
        self.run(move |fs| xattrs::answer(fs.list_xattrs(ino), size, reply));
    }

    fn setxattr(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        name: &OsStr,
        value: &[u8],
        flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        let Some(name) = xattrs::shared_name(name) else { return reply.error(libc::EOPNOTSUPP) };
        let value = value.to_vec();
        self.run(move |fs| match fs.set_xattr(ino, &name, Some(value), flags) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        });
    }

    fn removexattr(&mut self, _req: &Request<'_>, ino: u64, name: &OsStr, reply: ReplyEmpty) {
        let Some(name) = xattrs::shared_name(name) else { return reply.error(libc::EOPNOTSUPP) };
        self.run(move |fs| match fs.set_xattr(ino, &name, None, libc::XATTR_REPLACE) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        });
    }

    fn rename(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        newparent: u64,
        newname: &OsStr,
        flags: u32,
        reply: ReplyEmpty,
    ) {
        let (name, newname, pid) = (name.to_owned(), newname.to_owned(), req.pid());
        self.run(move |fs| match fs.do_rename(tgid(pid), parent, &name, newparent, &newname, flags) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        });
    }

    fn open(&mut self, req: &Request<'_>, ino: u64, flags: i32, reply: ReplyOpen) {
        let pid = req.pid();
        self.run(move |fs| match fs.do_open(tgid(pid), ino, flags) {
            Ok(fh) => reply.opened(fh, 0),
            Err(e) => reply.error(e),
        });
    }

    fn read(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        offset: i64,
        size: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyData,
    ) {
        self.run(move |fs| match fs.read(fh, offset.max(0) as u64, size) {
            Ok(d) => reply.data(&d),
            Err(e) => reply.error(e),
        });
    }

    fn write(
        &mut self,
        _req: &Request<'_>,
        ino: u64,
        fh: u64,
        offset: i64,
        data: &[u8],
        _write_flags: u32,
        _flags: i32,
        _lock_owner: Option<u64>,
        reply: ReplyWrite,
    ) {
        let offset = offset.max(0) as u64;
        if self.inner.may_have_to_fetch(fh) {
            let data = data.to_vec();
            return self.run(move |fs| match fs.write(fh, offset, &data) {
                Ok(n) => reply.written(n),
                Err(e) => {
                    reply.error(e);
                    fs.forget_failed_write(ino, offset, data.len());
                }
            });
        }
        // Local I/O only: answered inline, no thread hop.
        match self.inner.write(fh, offset, data) {
            Ok(n) => reply.written(n),
            Err(e) => {
                reply.error(e);
                self.forget_failed_write(ino, offset, data.len());
            }
        }
    }

    fn flush(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _lock_owner: u64, reply: ReplyEmpty) {
        self.run(move |fs| match fs.handle(fh) {
            Ok(h) => {
                fs.queue_handle(&h, true);
                reply.ok()
            }
            Err(e) => reply.error(e),
        });
    }

    fn fsync(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, datasync: bool, reply: ReplyEmpty) {
        // Durable in the local cache; the upload follows when the file is closed.
        self.run(move |fs| match fs.handle(fh) {
            Ok(h) => {
                let r = if datasync { h.file.sync_data() } else { h.file.sync_all() };
                // Without the state nobody would know of a new file.
                match r.and_then(|()| fs.save_written(&h)) {
                    Ok(()) => reply.ok(),
                    Err(e) => reply.error(io_errno(e)),
                }
            }
            Err(e) => reply.error(e),
        });
    }

    fn release(
        &mut self,
        _req: &Request<'_>,
        _ino: u64,
        fh: u64,
        _flags: i32,
        _lock_owner: Option<u64>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        if let Ok(h) = self.inner.handle(fh) {
            // At once: the next request may be that of another program.
            h.closing.store(true, Ordering::Release);
        }
        self.run(move |fs| {
            fs.release(fh);
            reply.ok()
        });
    }

    fn opendir(&mut self, _req: &Request<'_>, ino: u64, _flags: i32, reply: ReplyOpen) {
        self.run(move |fs| match fs.list_dir(ino) {
            Ok(list) => {
                let fh = fs.next_fh.fetch_add(1, Ordering::Relaxed);
                fs.dirs.lock().unwrap().insert(fh, list);
                reply.opened(fh, 0)
            }
            Err(e) => reply.error(e),
        });
    }

    fn readdir(&mut self, _req: &Request<'_>, ino: u64, fh: u64, offset: i64, reply: ReplyDirectory) {
        let list = self.inner.dirs.lock().unwrap().get(&fh).cloned();
        let serve = move |list: DirList, mut reply: ReplyDirectory| {
            for (i, (ino, kind, name)) in list.iter().enumerate().skip(offset.max(0) as usize) {
                if reply.add(*ino, (i + 1) as i64, *kind, OsStr::from_bytes(&unescape(name))) {
                    break;
                }
            }
            reply.ok()
        };
        match list {
            Some(list) => serve(list, reply),
            // Without a snapshot from opendir (should not happen): list now.
            None => self.run(move |fs| match fs.list_dir(ino) {
                Ok(list) => serve(list, reply),
                Err(e) => {
                    reply.error(e);
                }
            }),
        }
    }

    fn releasedir(&mut self, _req: &Request<'_>, _ino: u64, fh: u64, _flags: i32, reply: ReplyEmpty) {
        self.inner.dirs.lock().unwrap().remove(&fh);
        reply.ok();
    }

    fn statfs(&mut self, _req: &Request<'_>, _ino: u64, reply: ReplyStatfs) {
        self.run(move |fs| {
            if let Ok(s) = fs.shared.remote.statfs() {
                *fs.last_statfs.lock().unwrap() = s;
            }
            let s = *fs.last_statfs.lock().unwrap();
            reply.statfs(s.blocks, s.bfree, s.bavail, s.files, s.ffree, s.bsize, s.namelen, s.bsize);
        });
    }

    fn create(
        &mut self,
        req: &Request<'_>,
        parent: u64,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let (name, pid) = (name.to_owned(), req.pid());
        self.run(move |fs| match fs.do_create(tgid(pid), parent, &name, mode, umask, flags) {
            Ok((attr, fh)) => reply.created(&fs.entry_ttl(&attr), &attr, 0, fh, 0),
            Err(e) => reply.error(e),
        });
    }
}

#[cfg(test)]
mod tests;
