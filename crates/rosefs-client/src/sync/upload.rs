//! Writing changed files back to the server.

use std::{fs::File, time::SystemTime};

use rosefs_proto::{Attr, CHUNK_SIZE, ErrorKind, FileKind, LeaseId, Timestamp, UploadMode};

use crate::{
    blocks::{BLOCK_SIZE, blocks_for},
    cache::{Cache, Entry},
    remote::{RResult, RemoteError, UploadPlan},
};
use super::{Shared, conflict::{give_up_incomplete, resolve_conflict}, io_err};

pub(super) fn local_mtime(file: &File) -> Option<Timestamp> {
    file.metadata().and_then(|m| m.modified()).ok().map(Timestamp::from_system_time)
}

/// Decide what to send for the local copy (`size` bytes) of `entry`: only
/// the changed blocks if the base version is known and that saves enough, or
/// if there is no more than that here.
pub fn plan_upload(entry: &Entry, size: u64) -> UploadPlan {
    let (false, Some(base), Some(dirty)) = (entry.local_only, entry.content, &entry.dirty_blocks) else {
        return UploadPlan::full(size);
    };
    let keep = base.size.min(size).min(entry.keep_limit.unwrap_or(u64::MAX));
    let nblocks = blocks_for(size);
    let mut send = dirty.clone();
    if size > keep {
        // Everything after `keep` is new (or zero-filled) data.
        send.insert_range(keep / BLOCK_SIZE..nblocks);
    }
    send.truncate(nblocks);
    let ranges: Vec<(u64, u64)> = send
        .present_runs(0..nblocks, CHUNK_SIZE as u64 / BLOCK_SIZE)
        .into_iter()
        .map(|r| {
            let start = r.start * BLOCK_SIZE;
            (start, (r.end * BLOCK_SIZE).min(size) - start)
        })
        .collect();
    let plan = UploadPlan { mode: UploadMode::Patch { keep }, ranges };
    if !entry.is_incomplete() && (keep == 0 || plan.bytes() * 2 > size) { UploadPlan::full(size) } else { plan }
}

pub(super) enum OwnUpload {
    /// The local copy as it is now.
    Same,
    /// A former state of the local copy, which was changed again since.
    Earlier,
}

/// Whether the server's `current` version of `dest` is not someone else's but
/// our own: an earlier attempt was committed and the connection broke before
/// we got the reply. Uploads keep our mtime (in ns), so size and mtime
/// identify what we sent. `size` and `mtime` are those of the local copy.
pub(super) fn own_upload(shared: &Shared, dest: &str, current: &Attr, size: u64, mtime: Option<Timestamp>) -> Option<OwnUpload> {
    let theirs = (current.size, current.mtime);
    let own = if mtime.is_some_and(|m| (size, m) == theirs) {
        OwnUpload::Same
    } else if shared.cache().was_sent(dest, theirs) {
        OwnUpload::Earlier
    } else {
        return None;
    };
    tracing::info!(dest, "an earlier upload had already been committed");
    Some(own)
}

/// Remember an upload to `dest` whose outcome is unknown, or forget the
/// earlier ones once it is known.
pub(super) fn note_outcome(shared: &Shared, dest: &str, size: u64, mtime: Option<Timestamp>, result: &RResult<Attr>) {
    match (result, mtime) {
        (Err(RemoteError::Offline), Some(m)) => {
            shared.cache().note_sent(dest, (size, m));
            // Before the local copy may change.
            if let Err(e) = shared.save() {
                tracing::error!("saving cache state: {e}");
            }
        }
        // Postponed (e.g. locked): still unknown.
        (Err(RemoteError::Server(..) | RemoteError::Offline), _) => {}
        (Ok(_) | Err(RemoteError::Conflict(_)), _) => shared.cache().forget_sent(dest),
    }
}

/// Upload the cached data of `path`. On success the entry is clean and in
/// sync with the server. Conflicts are resolved according to the policy.
/// Returns `Err(Offline)` if the server is unreachable (the op stays queued).
/// The caller holds the path's [`PathLocks`] entry and no writer has it open.
pub fn writeback(shared: &Shared, path: &str, lease: Option<LeaseId>) -> RResult<()> {
    let (entry, data) = {
        let cache = shared.cache();
        let Some(entry) = cache.get(path).cloned() else { return Ok(()) };
        (entry, cache.data_path(path))
    };
    if !entry.dirty || entry.attr.kind != FileKind::File {
        return Ok(());
    }
    if !entry.has_data && !entry.is_incomplete() {
        // Must not happen, but if it does somebody has to know.
        return Err(RemoteError::Server(ErrorKind::NotFound, "the changed content is missing in the local cache".into()));
    }
    let file = File::open(&data).map_err(|e| io_err(format!("{}: {e}", data.display())))?;
    let size = file.metadata().map_err(io_err)?.len();
    let base = if entry.local_only { None } else { entry.content };
    let mtime = local_mtime(&file);
    let plan = plan_upload(&entry, size);
    if entry.is_incomplete() {
        let nblocks = blocks_for(size);
        let unknown = |r: &(u64, u64)| entry.lacks(r.0 / BLOCK_SIZE..(r.0 + r.1).div_ceil(BLOCK_SIZE).min(nblocks));
        if plan.mode == UploadMode::Full || plan.ranges.iter().any(unknown) {
            // Must not happen: holes would be sent as zeros.
            return Err(RemoteError::Server(ErrorKind::Unsupported, "parts of the changed file are unknown".into()));
        }
    }
    if let UploadMode::Patch { keep } = plan.mode {
        tracing::debug!(path, size, keep, sent = plan.bytes(), "delta upload");
    }
    let r = &shared.remote;
    let mut result = r.upload(path, base, lease, entry.attr.perm, mtime, &file, size, &plan, false);
    if lease.is_some() && matches!(result, Err(RemoteError::Server(ErrorKind::Stale, _))) {
        // Lease lost (e.g. reconnect); the version check still protects us.
        result = r.upload(path, base, None, entry.attr.perm, mtime, &file, size, &plan, false);
    }
    if let Err(RemoteError::Conflict(Some(current))) = &result {
        match own_upload(shared, path, current, size, mtime) {
            Some(OwnUpload::Same) => result = Ok(current.clone()),
            Some(OwnUpload::Earlier) => {
                let base = Some(current.version);
                // It has the same blocks in common with ours as the version before.
                let plan = if entry.is_incomplete() { &plan } else { &UploadPlan::full(size) };
                result = r.upload(path, base, None, entry.attr.perm, mtime, &file, size, plan, false);
            }
            None => {}
        }
    }
    note_outcome(shared, path, size, mtime, &result);
    match result {
        Ok(attr) => {
            mark_synced(&mut shared.cache(), path, attr);
            let mut st = shared.status.lock().unwrap();
            st.uploads += 1;
            st.last_upload = Some(SystemTime::now());
            Ok(())
        }
        Err(RemoteError::Conflict(current)) if entry.is_incomplete() => give_up_incomplete(shared, path, current),
        Err(RemoteError::Conflict(current)) => resolve_conflict(shared, path, current),
        Err(e) => Err(e),
    }
}

pub(super) fn mark_synced(cache: &mut Cache, path: &str, attr: Attr) {
    let version = attr.version;
    if let Some(e) = cache.get_mut(path) {
        // Clean from now on: all attributes are the server's.
        e.set_synced(version);
    }
    cache.update_attr(path, attr);
    cache.record_cached(path);
}

/// Upload the whole local copy of `path` as `dest`.
pub(super) fn upload_whole(shared: &Shared, path: &str, dest: &str, base: Option<rosefs_proto::Version>, force: bool) -> RResult<Attr> {
    let (data, perm) = {
        let cache = shared.cache();
        (cache.data_path(path), cache.get(path).map(|e| e.attr.perm).unwrap_or(0o644))
    };
    let file = File::open(&data).map_err(io_err)?;
    let size = file.metadata().map_err(io_err)?.len();
    shared.remote.upload(dest, base, None, perm, local_mtime(&file), &file, size, &UploadPlan::full(size), force)
}
