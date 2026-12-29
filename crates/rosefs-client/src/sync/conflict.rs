//! What to do if both sides have changed a file.

use std::fs;

use rosefs_proto::{Attr, Timestamp, path::{file_name, join, parent}};

use crate::{cache::{Cache, JournalOp, XattrList}, config::ConflictPolicy, remote::{RResult, RemoteError}};
use super::{Shared, io_err, upload::{OwnUpload, mark_synced, note_outcome, own_upload, upload_whole}};

/// Forget the local copy of `path` so the server version is fetched next time.
fn drop_local_copy(cache: &mut Cache, path: &str, current: Option<Attr>) {
    let data = cache.data_path(path);
    let _ = fs::remove_file(&data);
    match current {
        Some(attr) => {
            if let Some(e) = cache.get_mut(path) {
                e.drop_content();
                e.dirty = false;
                e.local_only = false;
            }
            cache.update_attr(path, attr);
        }
        None => cache.remove_tree(path),
    }
}

/// Move the local data of `path` into the cache's `conflicts/` directory so
/// it is never silently lost, and mark the entry clean. If that fails, the
/// data must stay where it is.
pub(super) fn preserve_local(cache: &mut Cache, path: &str) -> RResult<()> {
    match cache.preserve(path) {
        Ok(Some(saved)) => tracing::warn!(path, saved = %saved.display(), "local version preserved in the cache"),
        Ok(None) => {}
        Err(e) => {
            tracing::error!(path, "could not preserve local version: {e}");
            return Err(io_err(e));
        }
    }
    Ok(())
}

/// `2026-12-03 10-15-00`, in UTC: a time as part of a file name.
pub(super) fn utc_stamp(secs: i64) -> String {
    // SAFETY: plain data, for which zero is valid, and valid pointers.
    let t = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        libc::gmtime_r(&(secs as libc::time_t), &mut t);
        t
    };
    let (year, month) = (t.tm_year + 1900, t.tm_mon + 1);
    format!("{year:04}-{month:02}-{:02} {:02}-{:02}-{:02}", t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec)
}

/// `dir/name.ext` → `dir/name (conflict from HOST 2026-12-03 10-15-00).ext`
pub fn conflict_name(path: &str, client: &str) -> String {
    let stamp = utc_stamp(Timestamp::now().secs);
    let client: String = client.chars().map(|c| if c == '/' { '_' } else { c }).collect();
    let name = file_name(path);
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    join(parent(path), &format!("{stem} (conflict from {client} {stamp}){ext}"))
}

/// The name of the conflict copy of `path`: the same one until
/// `set_copy_name` forgets it.
pub(super) fn name_of_copy(shared: &Shared, path: &str) -> RResult<String> {
    if let Some(copy) = shared.cache().copy_name(path) {
        return Ok(copy.clone());
    }
    let copy = conflict_name(path, &shared.client_name);
    shared.cache().set_copy_name(path, Some(copy.clone()));
    // Before it is sent: after a restart it would get another name.
    shared.save().map_err(io_err)?;
    Ok(copy)
}

/// `NewestWins` for a change made here at `ours` to what the server has as
/// `current`.
pub(super) fn newest(ours: Option<Timestamp>, current: &Attr) -> ConflictPolicy {
    if ours.is_some_and(|t| t > current.mtime) { ConflictPolicy::ClientWins } else { ConflictPolicy::ServerWins }
}

/// Upload the local copy of `path` as a conflict copy next to it and return
/// the copy's name. If the connection breaks, the retry continues with the
/// same name.
fn upload_conflict_copy(shared: &Shared, path: &str) -> RResult<String> {
    let copy = name_of_copy(shared, path)?;
    let data = shared.cache().data_path(path);
    let md = fs::metadata(&data).map_err(io_err)?;
    let (size, mtime) = (md.len(), md.modified().ok().map(Timestamp::from_system_time));
    let mut result = upload_whole(shared, path, &copy, None, false);
    if let Err(RemoteError::Conflict(Some(current))) = &result {
        match own_upload(shared, &copy, current, size, mtime) {
            Some(OwnUpload::Same) => result = Ok(current.clone()),
            Some(OwnUpload::Earlier) => result = upload_whole(shared, path, &copy, Some(current.version), false),
            None => {}
        }
    }
    note_outcome(shared, &copy, size, mtime, &result);
    if result.is_ok() {
        // If that breaks off, the retry finds the copy and does it again.
        send_xattrs(shared, path, &copy)?;
    }
    if matches!(result, Ok(_) | Err(RemoteError::Conflict(_))) {
        shared.cache().set_copy_name(path, None);
    }
    result.map(|_| copy)
}

/// Give the conflict copy the extended attributes of our version.
fn send_xattrs(shared: &Shared, path: &str, copy: &str) -> RResult<()> {
    let ours = known_xattrs(&shared.cache(), path);
    for (name, value) in ours {
        match shared.remote.set_xattr(copy, &name, Some(&value)) {
            Err(RemoteError::Offline) => return Err(RemoteError::Offline),
            Err(e) => tracing::warn!(copy, name, "the conflict copy lacks an extended attribute: {e}"),
            Ok(_) => {}
        }
    }
    Ok(())
}

fn known_xattrs(cache: &Cache, path: &str) -> XattrList {
    cache.get(path).and_then(|e| e.xattrs.as_ref()).map(|x| x.list.clone()).unwrap_or_default()
}

/// `path`, which was removed on the server, is there again with our content.
/// The rest of our version follows.
fn restored(shared: &Shared, path: &str, attr: Attr) {
    let mut cache = shared.cache();
    let ours = known_xattrs(&cache, path);
    mark_synced(&mut cache, path, attr);
    for (name, value) in ours {
        shared.enqueue(&mut cache, JournalOp::SetXattr { path: path.to_string(), name, value: Some(value) });
    }
}

/// The version that the incomplete file `path` was based on is gone: nobody can
/// complete it any more. Whatever the policy, the server's version stays, and
/// what we have of ours goes to `conflicts/`.
pub(super) fn give_up_incomplete(shared: &Shared, path: &str, current: Option<Attr>) -> RResult<()> {
    tracing::warn!(path, server_deleted = current.is_none(), "write conflict of a file that is not complete here");
    let mut cache = shared.cache();
    preserve_local(&mut cache, path)?;
    cache.drop_attribute_ops(path);
    drop_local_copy(&mut cache, path, current);
    drop(cache);
    shared.status.lock().unwrap().conflicts += 1;
    shared.record_error(path, "changed on the server meanwhile: our version is incomplete, what there is of it was preserved".into());
    Ok(())
}

/// Resolve a write conflict between the local data of `path` and the server
/// state `current` (`None` = deleted on the server).
pub fn resolve_conflict(shared: &Shared, path: &str, current: Option<Attr>) -> RResult<()> {
    let data = shared.cache().data_path(path);
    let local_mtime = fs::metadata(&data).and_then(|m| m.modified()).ok().map(Timestamp::from_system_time);
    let policy = match shared.policy {
        ConflictPolicy::NewestWins => current.as_ref().map_or(ConflictPolicy::ClientWins, |c| newest(local_mtime, c)),
        p => p,
    };
    tracing::warn!(path, ?policy, server_deleted = current.is_none(), "write conflict");
    if shared.cache().copy_name(path).is_none() {
        // Otherwise this is a retry, counted before.
        shared.status.lock().unwrap().conflicts += 1;
    }
    match policy {
        ConflictPolicy::ClientWins => {
            let attr = upload_whole(shared, path, path, None, true)?;
            if current.is_none() {
                restored(shared, path, attr);
            } else {
                mark_synced(&mut shared.cache(), path, attr);
            }
            Ok(())
        }
        ConflictPolicy::KeepBoth | ConflictPolicy::NewestWins => {
            if current.is_none() {
                // Deleted remotely while we changed it: keep our data under the original name.
                let result = upload_whole(shared, path, path, None, false);
                if let (Ok(md), Some(m)) = (fs::metadata(&data), local_mtime) {
                    note_outcome(shared, path, md.len(), Some(m), &result);
                }
                match result {
                    Ok(attr) => {
                        restored(shared, path, attr);
                        return Ok(());
                    }
                    Err(RemoteError::Conflict(_)) => {} // re-created meanwhile: fall through to a copy
                    Err(e) => return Err(e),
                }
            }
            let copy = upload_conflict_copy(shared, path)?;
            tracing::warn!(path, copy, "kept both versions: local changes saved as conflict copy");
            let current = match current {
                Some(c) => Some(c),
                None => shared.remote.stat(path).ok(),
            };
            let mut cache = shared.cache();
            cache.drop_attribute_ops(path);
            drop_local_copy(&mut cache, path, current);
            if let Some(p) = cache.get_mut(parent(path)) {
                p.listed_ms = 0;
            }
            Ok(())
        }
        ConflictPolicy::ServerWins => {
            let mut cache = shared.cache();
            preserve_local(&mut cache, path)?;
            cache.drop_attribute_ops(path);
            drop_local_copy(&mut cache, path, current);
            Ok(())
        }
    }
}
