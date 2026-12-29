//! What a logged in client may ask for: every request is checked against the
//! rights of the session and the single-writer rule, then carried out on the
//! [`Share`]. Everything here blocks.

use std::{
    collections::HashMap,
    fs::File,
    os::unix::fs::{FileExt, MetadataExt},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use rosefs_proto::{
    Access, Attr, DirEntry, ErrorKind, FileKind, LeaseId, MAX_DIR_PAGE, Request, Response, Timestamp, UploadMode, Version, features,
    path::{has_escapes, normalize},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{
    leases::SessionId,
    limits::take,
    locks::{FileLock, flocked},
    share::{Begin, Commit, Final, FsError, FsResult, Loc, Share, UploadFile},
    state::ServerState,
};

struct Upload {
    path: String,
    file: UploadFile,
    base: Option<Version>,
    lease: Option<LeaseId>,
    perm: u16,
    /// Count the open files (temp file and directory) and the upload.
    _slots: [OwnedSemaphorePermit; 2],
}

struct Created {
    file: File,
    /// Counts the open file.
    _slot: OwnedSemaphorePermit,
}

/// Snapshot of a directory used to serve its pages consistently.
struct Listing {
    taken: Instant,
    entries: Arc<Vec<DirEntry>>,
}

const LISTING_TTL: Duration = Duration::from_secs(60);
const MAX_LISTINGS: usize = 16;
/// Unfinished uploads of one session. Our client has one at a time.
const MAX_UPLOADS: usize = 128;
pub struct Session {
    pub id: SessionId,
    share: Arc<Share>,
    access: Access,
    holder: String,
    /// What the client supports of what this server does.
    features: Vec<String>,
    uploads: Mutex<HashMap<u64, Arc<Upload>>>,
    next_upload: AtomicU64,
    upload_slots: Arc<Semaphore>,
    listings: Mutex<HashMap<String, Listing>>,
    /// Files this session has created with a mode that does not let us open
    /// them again: who creates a file may write it all the same.
    created: Mutex<HashMap<String, Created>>,
    /// The client is gone: requests that take long may stop.
    ended: AtomicBool,
}

/// Opening a file failed for a reason that says nothing about the file.
fn out_of_resources(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM))
}

fn err(kind: ErrorKind, msg: &str) -> FsError {
    FsError::new(kind, msg)
}

/// Some invalid numbers of nanoseconds mean "now" or "leave it" to the kernel.
fn check_time(t: Option<Timestamp>) -> FsResult<()> {
    match t {
        Some(t) if !t.is_valid() => Err(err(ErrorKind::InvalidArgument, "invalid time")),
        _ => Ok(()),
    }
}

impl Session {
    pub fn new(id: SessionId, share: Arc<Share>, access: Access, holder: String, features: Vec<String>) -> Session {
        Session {
            id,
            share,
            access,
            holder,
            features,
            uploads: Mutex::default(),
            next_upload: AtomicU64::new(1),
            upload_slots: Arc::new(Semaphore::new(MAX_UPLOADS)),
            listings: Mutex::default(),
            created: Mutex::default(),
            ended: AtomicBool::new(false),
        }
    }

    /// The client is gone: requests that take long may stop.
    pub fn end(&self) {
        self.ended.store(true, Ordering::Relaxed);
    }

    /// Give back what the client held. No request may be running any more, or
    /// what it is about to acquire stays behind.
    pub fn clean_up(&self, st: &ServerState) {
        st.leases.release_session(self.id);
        self.uploads.lock().unwrap().clear();
        self.created.lock().unwrap().clear();
    }

    pub fn handle(&self, st: &ServerState, req: Request) -> Response {
        let write_op = !matches!(
            req,
            Request::Ping | Request::Stat { .. } | Request::ReadDir { .. } | Request::Read { .. } | Request::ReadLink { .. } | Request::StatFs | Request::GetXattrs { .. }
        );
        if write_op && !self.access.can_write() {
            return Response::Error { kind: ErrorKind::ReadOnly, message: "share is read-only for this client".into() };
        }
        if let Err((kind, message)) = req.check_features(|f| self.has(f)) {
            return Response::Error { kind, message: message.into() };
        }
        match self.dispatch(st, req) {
            Ok(r) => self.for_client(r),
            // Names in it may come from the client.
            Err(e) => Response::Error { kind: e.kind, message: e.message.chars().take(1000).collect() },
        }
    }

    fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    /// Leave out what the client does not know.
    fn for_client(&self, mut resp: Response) -> Response {
        if !self.has(features::SPECIAL_FILES) {
            let known = |attr: &mut Attr| {
                if !matches!(attr.kind, FileKind::File | FileKind::Dir | FileKind::Symlink) {
                    attr.kind = FileKind::File;
                }
            };
            match &mut resp {
                Response::Attr(attr) | Response::Lease { attr, .. } | Response::Conflict { current: Some(attr) } => known(attr),
                Response::Entries { entries, .. } => entries.iter_mut().for_each(|e| known(&mut e.attr)),
                _ => {}
            }
        }
        match resp {
            Response::Link(target) if has_escapes(&target) && !self.has(features::RAW_NAMES) => {
                Response::Error { kind: ErrorKind::InvalidArgument, message: "non-UTF-8 link target".into() }
            }
            resp => resp,
        }
    }

    fn not_leased(&self, st: &ServerState, path: &str) -> FsResult<()> {
        st.leases.ensure_not_leased_by_others(&self.share.name, path, self.id)
    }

    /// Writing without a lease requires that nobody else (remote or local) writes the file.
    fn check_write(&self, st: &ServerState, loc: &Loc, lease: Option<LeaseId>) -> FsResult<()> {
        match lease {
            Some(l) => st.leases.check(l, self.id, &self.share.name, &loc.rel),
            None => {
                self.not_leased(st, &loc.rel)?;
                self.not_locked_locally(st, loc)
            }
        }
    }

    /// Fail with `Locked` if a local program holds a lock on the file. The
    /// lock of this session's own lease does not count.
    fn not_locked_locally(&self, st: &ServerState, loc: &Loc) -> FsResult<()> {
        // Opening a device may do something to it.
        if loc.metadata().is_ok_and(|m| !m.is_file()) {
            return Ok(());
        }
        let own = |f: &File| st.leases.holds_lock(&self.share.name, &loc.rel, self.id, f);
        let file = match loc.open_rw() {
            Ok(f) => f,
            Err(e) if out_of_resources(&e) => return Err(e.into()),
            // Not ours to write, but in a directory of ours.
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return match loc.open(libc::O_RDONLY | libc::O_NONBLOCK, 0) {
                    Ok(f) if flocked(&f) && !own(&f) => Err(err(ErrorKind::Locked, "file is in use by another user on the server")),
                    _ => Ok(()),
                };
            }
            // Nothing to lock (missing file, directory, symlink).
            Err(_) => return Ok(()),
        };
        if file.metadata().is_ok_and(|m| m.is_file()) && !own(&file) && FileLock::try_new(file)?.is_none() {
            return Err(err(ErrorKind::Locked, "file is in use by a local program on the server"));
        }
        Ok(())
    }

    /// Remember a file for [`Self::open_to_write`], if there is room.
    fn note_created(&self, st: &ServerState, path: String, file: File) {
        /// Our client asks for the lease at once.
        const MAX: usize = 16;
        let mut created = self.created.lock().unwrap();
        if let (true, Ok(slot)) = (created.len() < MAX, take(&st.limits.leases, 1, "files open for writing")) {
            created.insert(path, Created { file, _slot: slot });
        }
    }

    fn open_to_write(&self, loc: &Loc) -> FsResult<File> {
        loc.open_rw().or_else(|e| {
            let created = self.created.lock().unwrap();
            match (created.get(&loc.rel), loc.metadata()) {
                (Some(c), Ok(now)) if e.kind() == std::io::ErrorKind::PermissionDenied && c.file.metadata()?.ino() == now.ino() => {
                    Ok(c.file.try_clone()?)
                }
                _ => Err(e.into()),
            }
        })
    }

    /// One page of a directory listing, served from a per-session snapshot
    /// so a large directory is read once, not once per page.
    fn read_dir_page(&self, path: &str, cursor: Option<String>, limit: u32) -> FsResult<Response> {
        let path = normalize(path)?;
        let limit = limit.clamp(1, MAX_DIR_PAGE) as usize;
        let mut listings = self.listings.lock().unwrap();
        let fresh = |l: &Listing| l.taken.elapsed() < LISTING_TTL;
        let entries = match (&cursor, listings.get(&path)) {
            (Some(_), Some(l)) if fresh(l) => l.entries.clone(),
            _ => {
                drop(listings);
                let mut entries = self.share.list(&path, self.has(features::XATTRS))?;
                if !self.has(features::RAW_NAMES) {
                    entries.retain(|e| !has_escapes(&e.name));
                    entries.iter_mut().for_each(|e| e.link = e.link.take().filter(|l| !has_escapes(l)));
                }
                let entries = Arc::new(entries);
                listings = self.listings.lock().unwrap();
                listings.retain(|_, l| fresh(l));
                if listings.len() >= MAX_LISTINGS {
                    if let Some(oldest) = listings.iter().min_by_key(|(_, l)| l.taken).map(|(k, _)| k.clone()) {
                        listings.remove(&oldest);
                    }
                }
                listings.insert(path.clone(), Listing { taken: Instant::now(), entries: entries.clone() });
                entries
            }
        };
        let start = match &cursor {
            Some(c) => entries.partition_point(|e| e.name.as_str() <= c.as_str()),
            None => 0,
        };
        let end = (start + limit).min(entries.len());
        let page = entries[start..end].to_vec();
        let next = if end < entries.len() { page.last().map(|e| e.name.clone()) } else { None };
        if next.is_none() {
            listings.remove(&path);
        }
        Ok(Response::Entries { entries: page, next })
    }

    fn dispatch(&self, st: &ServerState, req: Request) -> FsResult<Response> {
        let share = self.share.clone();
        Ok(match req {
            Request::Ping => Response::Pong {
                next_fingerprints: st.next_fingerprints(),
            },
            Request::Stat { path } => Response::Attr(share.stat(&path)?),
            Request::ReadDir { path, cursor, limit } => self.read_dir_page(&path, cursor, limit)?,
            Request::Read { path, offset, len, expect } => match share.read(&path, offset, len, expect)? {
                Ok(data) => Response::Data(data),
                Err(current) => Response::Conflict { current: Some(current) },
            },
            Request::ReadLink { path } => Response::Link(share.read_link(&path)?),
            Request::StatFs => Response::StatFs(share.statfs()?),

            Request::AcquireLease { path } => {
                let loc = share.locate(&path)?;
                if loc.attr()?.kind != FileKind::File {
                    return Err(err(ErrorKind::InvalidArgument, "leases apply to regular files only"));
                }
                // Uploads replace the file. Better to fail now than after the
                // program that writes it has been told that all is well.
                loc.check_replaceable()?;
                let lease = st.leases.acquire(&share.name, &loc.rel, || self.open_to_write(&loc), self.id, &self.holder)?;
                self.created.lock().unwrap().remove(&loc.rel);
                Response::Lease { lease, attr: loc.attr()? }
            }
            Request::ReleaseLease { lease } => {
                st.leases.release(lease, self.id)?;
                Response::Ok
            }
            Request::Create { path, perm, exclusive, mtime } => {
                check_time(mtime)?;
                let path = normalize(&path)?;
                self.not_leased(st, &path)?;
                let (attr, new) = share.create(&path, perm, exclusive, mtime)?;
                if let Some(file) = new.filter(|_| perm & 0o600 != 0o600) {
                    self.note_created(st, path, file);
                }
                Response::Attr(attr)
            }
            Request::BeginUpload { path, base, lease, perm, mode } => {
                let path = normalize(&path)?;
                self.check_write(st, &share.locate(&path)?, lease)?;
                if let (UploadMode::Patch { .. }, None) = (mode, base) {
                    return Err(err(ErrorKind::InvalidArgument, "a patch upload needs a base version"));
                }
                let slots = [take(&self.upload_slots, 1, "unfinished uploads")?, take(&st.limits.uploads, 2, "unfinished uploads")?];
                let id = self.next_upload.fetch_add(1, Ordering::Relaxed);
                match share.begin_upload(&path, mode, base, &self.ended)? {
                    Begin::Started(file) => {
                        self.uploads.lock().unwrap().insert(id, Arc::new(Upload { path, file, base, lease, perm, _slots: slots }));
                        Response::Upload(id)
                    }
                    Begin::Conflict(current) => Response::Conflict { current },
                }
            }
            Request::UploadChunk { upload, offset, data } => {
                let up = self.uploads.lock().unwrap().get(&upload).cloned();
                let up = up.ok_or_else(|| err(ErrorKind::Stale, "unknown upload"))?;
                if let Err(e) = up.file.file.write_all_at(&data, offset) {
                    self.uploads.lock().unwrap().remove(&upload);
                    return Err(e.into());
                }
                Response::Ok
            }
            Request::CommitUpload { upload, size, mtime, force } => {
                let up = self.uploads.lock().unwrap().remove(&upload);
                let up = up.ok_or_else(|| err(ErrorKind::Stale, "unknown upload"))?;
                check_time(mtime)?;
                let result = self
                    .check_write(st, &up.file.target, up.lease)
                    .and_then(|_| {
                        let stay_locked = up.lease.is_some();
                        share.commit_upload(&up.file, Final { base: up.base, force, perm: up.perm, size, mtime, stay_locked })
                    });
                match result {
                    Ok(Commit::Done(attr, lock)) => {
                        if let (Some(l), Some(lock)) = (up.lease, lock) {
                            st.leases.replace_lock(l, lock);
                        }
                        tracing::debug!(session = self.id, path = %up.path, size = attr.size, "upload committed");
                        Response::Attr(attr)
                    }
                    Ok(Commit::Conflict(current)) => {
                        tracing::info!(session = self.id, path = %up.path, "upload conflict");
                        Response::Conflict { current }
                    }
                    Err(e) => return Err(e),
                }
            }
            Request::AbortUpload { upload } => {
                self.uploads.lock().unwrap().remove(&upload);
                Response::Ok
            }
            Request::Truncate { path, size, lease, expect } => {
                let loc = share.locate(&path)?;
                self.check_write(st, &loc, lease)?;
                match share.truncate(&loc, size, expect)? {
                    Ok(attr) => Response::Attr(attr),
                    Err(current) => Response::Conflict { current: Some(current) },
                }
            }
            Request::SetAttr { path, perm, atime, mtime, expect } => {
                check_time(atime)?;
                check_time(mtime)?;
                if mtime.is_some() {
                    // That makes a new version of a file: it counts as writing.
                    let loc = share.locate(&path)?;
                    if loc.attr()?.kind == FileKind::File {
                        self.check_write(st, &loc, None)?;
                    }
                }
                match share.set_attr(&path, perm, atime, mtime, expect)? {
                    Ok(attr) => Response::Attr(attr),
                    Err(current) => Response::Conflict { current: Some(current) },
                }
            }
            Request::Mkdir { path, perm } => Response::Attr(share.mkdir(&path, perm)?),
            Request::Unlink { path, base } => {
                let loc = share.locate(&path)?;
                self.not_leased(st, &loc.rel)?;
                self.not_locked_locally(st, &loc)?;
                match share.unlink(&loc, base)? {
                    None => {
                        st.leases.forget_path(&share.name, &loc.rel, self.id);
                        Response::Ok
                    }
                    Some(current) => Response::Conflict { current: Some(current) },
                }
            }
            Request::Rmdir { path } => {
                let path = normalize(&path)?;
                self.not_leased(st, &path)?;
                share.rmdir(&path)?;
                Response::Ok
            }
            Request::Rename { from, to, noreplace, replace } => {
                let (from, to) = (normalize(&from)?, normalize(&to)?);
                self.not_leased(st, &from)?;
                self.not_leased(st, &to)?;
                if st.leases.leased_elsewhere(&share, &from, self.id)? {
                    return Err(err(ErrorKind::Locked, "another client is writing to it"));
                }
                // Otherwise an existing `to` is an error anyway.
                let may_replace = !noreplace || replace.is_some();
                if may_replace {
                    // The same rules as for the removal of `to`.
                    self.not_locked_locally(st, &share.locate(&to)?)?;
                }
                let attr = share.rename(&from, &to, noreplace, replace)?;
                if may_replace {
                    st.leases.forget_path(&share.name, &to, self.id);
                }
                st.leases.rename(&share.name, &from, &to);
                Response::Attr(attr)
            }
            Request::Symlink { path, target } => Response::Attr(share.symlink(&path, &target)?),
            Request::MakeNode { path, kind, perm } => Response::Attr(share.make_node(&path, kind, perm)?),
            Request::Link { from, to } => Response::Attr(share.link(&from, &to)?),
            Request::GetXattrs { path } => {
                let (attr, xattrs) = share.xattrs(&path)?;
                Response::Xattrs { attr, xattrs }
            }
            Request::SetXattr { path, name, value } => {
                let (attr, xattrs) = share.set_xattr(&path, &name, value.as_deref())?;
                Response::Xattrs { attr, xattrs }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    use super::*;

    /// Clients that do not know what is newer than they are get what they did before.
    #[test]
    fn older_clients_see_what_they_know() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::write(root.join("a"), "").unwrap();
        std::fs::write(root.join(OsStr::from_bytes(b"\xff")), "").unwrap();
        std::os::unix::fs::symlink(OsStr::from_bytes(b"\xfe"), root.join("link")).unwrap();
        let share = Arc::new(Share::new("t", root, false).unwrap());
        share.make_node("pipe", FileKind::Fifo, 0o600).unwrap();
        let session = |features: &[&str]| {
            Session::new(1, share.clone(), Access::ReadWrite, "test".into(), features.iter().map(|f| f.to_string()).collect())
        };
        let list = |s: &Session| match s.read_dir_page("", None, 100).map(|r| s.for_client(r)).unwrap() {
            Response::Entries { entries, .. } => {
                entries.into_iter().map(|e| (e.name, e.attr.kind, e.link, e.no_xattrs)).collect::<Vec<_>>()
            }
            r => panic!("{r:?}"),
        };
        let entry = |name: &str, kind, link: Option<&str>, new| (name.to_string(), kind, link.map(str::to_string), new);
        assert_eq!(list(&session(&[])), [
            entry("a", FileKind::File, None, false),
            entry("link", FileKind::Symlink, None, false),
            entry("pipe", FileKind::File, None, false),
        ]);
        assert_eq!(list(&session(&features::CONTENTS)), [
            entry("a", FileKind::File, None, true),
            entry("link", FileKind::Symlink, Some("\u{10fefe}"), true),
            entry("pipe", FileKind::Fifo, None, true),
            entry("\u{10feff}", FileKind::File, None, true),
        ]);
        let raw = Request::Stat { path: "\u{10feff}".into() };
        assert!(raw.check_features(|f| session(&[]).has(f)).is_err());
        assert!(raw.check_features(|f| session(&features::CONTENTS).has(f)).is_ok());
    }

    /// Without a file descriptor to look at the file nobody knows whether a
    /// local program has locked it.
    #[test]
    fn lack_of_resources_does_not_mean_unlocked() {
        for (code, expected) in [(libc::EMFILE, true), (libc::ENFILE, true), (libc::ENOENT, false), (libc::EISDIR, false)] {
            assert_eq!(out_of_resources(&std::io::Error::from_raw_os_error(code)), expected);
        }
    }
}
