//! Symlinks, FIFOs and sockets created here while the server could not be asked.

use rosefs_proto::{Attr, ErrorKind, FileKind, Version, path::parent};

use crate::{cache::{Cache, JournalOp}, config::ConflictPolicy, remote::{RResult, RemoteError}};
use super::{Shared, conflict::{name_of_copy, newest}, io_err};

/// Apply the queued `op`: create the symlink `path` to `target`. If the server
/// has something else there by now, that is a conflict like one of files.
pub(super) fn create_symlink(shared: &Shared, op: &JournalOp, path: &str, target: &str) -> RResult<()> {
    if is_removed_later(shared, op, path) {
        return settle_removal(shared, op, path, |current| {
            Ok(current.kind == FileKind::Symlink && leads_to(shared, path, target)?)
        });
    }
    let r = &shared.remote;
    match r.symlink(path, target) {
        Err(RemoteError::Server(ErrorKind::Exists, _)) => {}
        result => {
            created(shared, op, path, target, result?);
            return Ok(());
        }
    }
    let current = match r.stat(path) {
        // Removed just now: try again later.
        Err(RemoteError::Server(ErrorKind::NotFound, m)) => return Err(RemoteError::Server(ErrorKind::Busy, m)),
        result => result?,
    };
    if current.kind == FileKind::Symlink && leads_to(shared, path, target)? {
        // Done before, and the reply was lost, or by somebody else.
        created(shared, op, path, target, current);
        return Ok(());
    }
    resolve(shared, op, path, target, current)
}

/// Apply the queued `op`: create the FIFO or socket `path`. It has no content
/// that could be lost: if the server has something there, that stays.
pub(super) fn make_node(shared: &Shared, op: &JournalOp, path: &str, kind: FileKind, perm: u16) -> RResult<()> {
    if is_removed_later(shared, op, path) {
        return settle_removal(shared, op, path, |current| Ok(current.kind == kind));
    }
    let r = &shared.remote;
    let attr = match r.make_node(path, kind, perm) {
        Err(RemoteError::Server(ErrorKind::Exists, _)) => r.stat(path)?,
        result => result?,
    };
    if attr.kind != kind {
        tracing::warn!(path, "the server has something else where a FIFO or socket was created here: that stays");
        shared.status.lock().unwrap().conflicts += 1;
    }
    adopt(&mut shared.cache(), op, path, attr);
    Ok(())
}

/// Only still queued because the server may have created it, unnoticed by us:
/// see `Cache::note_unconfirmed`.
fn is_removed_later(shared: &Shared, op: &JournalOp, path: &str) -> bool {
    shared.cache().name_after(op, path).is_none()
}

/// If the server has what `op` creates (`is_ours`), let the removal queued
/// behind it find that version. Nothing is created just to be removed.
fn settle_removal(shared: &Shared, op: &JournalOp, path: &str, is_ours: impl Fn(&Attr) -> RResult<bool>) -> RResult<()> {
    match shared.remote.stat(path) {
        Ok(current) if is_ours(&current)? => {
            if let Some(base) = shared.cache().later_removal_base(op, path) {
                *base = current.version;
            }
            Ok(())
        }
        Ok(_) | Err(RemoteError::Server(ErrorKind::NotFound, _)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Apply the queued removal of version `base` of `path` and `op`, which creates
/// a symlink there, in one step, so that the name is never missing: the link is
/// renamed over it. Returns whether that is done, else the two have to be
/// applied one by one.
pub(super) fn replace_by_symlink(shared: &Shared, op: &JournalOp, path: &str, target: &str, base: Version) -> RResult<bool> {
    let r = &shared.remote;
    let current = match r.stat(path) {
        Err(RemoteError::Server(ErrorKind::NotFound, _)) => None,
        result => Some(result?),
    };
    // Not worth a failure: it is only one link too many.
    let clean_up = || {
        let copy = shared.cache().copy_name(path).cloned();
        if let Some(copy) = copy.filter(|c| leads_to(shared, c, target).unwrap_or(false)) {
            let _ = r.unlink(&copy, None);
        }
        shared.cache().set_copy_name(path, None);
    };
    if current.is_none_or(|a| a.version != base || a.kind == FileKind::Dir) || is_removed_later(shared, op, path) {
        clean_up();
        return Ok(false);
    }
    let copy = name_of_copy(shared, path)?;
    match r.symlink(&copy, target) {
        Err(RemoteError::Server(ErrorKind::Exists, _)) if !leads_to(shared, &copy, target)? => {
            // Not ours: another name next time.
            shared.cache().set_copy_name(path, None);
            return Ok(false);
        }
        // Left over from a try that broke off.
        Ok(_) | Err(RemoteError::Server(ErrorKind::Exists, _)) => {}
        Err(e) => return Err(e),
    }
    match r.rename_over(&copy, path, base) {
        Ok(attr) => {
            created(shared, op, path, target, attr);
            Ok(true)
        }
        Err(RemoteError::Offline) => Err(RemoteError::Offline),
        Err(e) => {
            clean_up();
            match e.kind() {
                // Changed just now, or an old server.
                Some(ErrorKind::Exists | ErrorKind::IsDir | ErrorKind::NotFound) => Ok(false),
                _ => Err(e),
            }
        }
    }
}

fn leads_to(shared: &Shared, path: &str, target: &str) -> RResult<bool> {
    match shared.remote.read_link(path) {
        Ok(link) => Ok(link == target),
        Err(RemoteError::Offline) => Err(RemoteError::Offline),
        Err(_) => Ok(false),
    }
}

/// The server has the symlink as `attr`.
fn created(shared: &Shared, op: &JournalOp, path: &str, target: &str, attr: Attr) {
    let mut cache = shared.cache();
    cache.set_copy_name(path, None);
    adopt(&mut cache, op, path, attr);
    if let Some(e) = cache.name_after(op, path).and_then(|name| cache.get_mut(&name)) {
        // A new version has forgotten it.
        e.link = Some(target.to_string());
    }
}

/// The entry that `op` created becomes what the server has.
fn adopt(cache: &mut Cache, op: &JournalOp, path: &str, attr: Attr) {
    let Some(name) = cache.name_after(op, path) else { return };
    if let Some(e) = cache.get_mut(&name) {
        // First: a local change would not give way to something of another kind.
        e.local_only = false;
        cache.update_attr(&name, attr);
    }
}

/// Keep the symlink in the directory for local versions.
pub(super) fn preserve_link(cache: &Cache, path: &str, target: &str) -> RResult<()> {
    let saved = cache.preserve_link(path, target).map_err(|e| {
        tracing::error!(path, "could not preserve local symlink: {e}");
        io_err(e)
    })?;
    tracing::warn!(path, saved = %saved.display(), "local symlink preserved in the cache");
    Ok(())
}

/// The server has `current` at `path`, which is something else.
fn resolve(shared: &Shared, op: &JournalOp, path: &str, target: &str, current: Attr) -> RResult<()> {
    let r = &shared.remote;
    let policy = match shared.policy {
        ConflictPolicy::NewestWins => {
            let cache = shared.cache();
            let ours = cache.name_after(op, path).and_then(|name| cache.get(&name)).map(|e| e.attr.mtime);
            newest(ours, &current)
        }
        p => p,
    };
    tracing::warn!(path, ?policy, "a symlink created here conflicts with what the server has");
    if policy == ConflictPolicy::ServerWins {
        let mut cache = shared.cache();
        preserve_link(&cache, path, target)?;
        adopt(&mut cache, op, path, current);
    } else {
        // Also if it is to replace the other one: that way the name is never missing.
        let copy = name_of_copy(shared, path)?;
        match r.symlink(&copy, target) {
            Err(RemoteError::Server(ErrorKind::Exists, m)) if !leads_to(shared, &copy, target)? => {
                // Not ours: take another name next time.
                shared.cache().set_copy_name(path, None);
                return Err(RemoteError::Server(ErrorKind::Busy, m));
            }
            Ok(_) | Err(RemoteError::Server(ErrorKind::Exists, _)) => {}
            Err(e) => return Err(e),
        }
        let mut replaced = None;
        // A directory may hold anything.
        if policy == ConflictPolicy::ClientWins && current.kind != FileKind::Dir {
            replaced = match r.rename_over(&copy, path, current.version) {
                Ok(attr) => Some(attr),
                // Changed again just now, or an old server: keep both.
                Err(RemoteError::Server(ErrorKind::Exists | ErrorKind::IsDir, _)) => None,
                Err(e) => return Err(e),
            };
        }
        if let Some(attr) = replaced {
            created(shared, op, path, target, attr);
        } else {
            tracing::warn!(path, copy, "kept both: the symlink created here got another name");
            let mut cache = shared.cache();
            cache.set_copy_name(path, None);
            adopt(&mut cache, op, path, current);
            cache.mark_outdated(parent(path));
        }
    }
    // Only now: until this has succeeded it is tried again.
    shared.status.lock().unwrap().conflicts += 1;
    Ok(())
}
