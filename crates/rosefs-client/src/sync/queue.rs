//! The uploader: applies the journal in order.

use std::{collections::HashSet, sync::atomic::Ordering};

use rosefs_proto::{ErrorKind, FileKind, LeaseId, path::parent};

use crate::{cache::{Cache, JournalOp, PathSet}, remote::{RResult, RemoteError}};
use super::{
    Shared, attributes::apply_time, conflict::preserve_local, objects::{create_symlink, make_node, preserve_link, replace_by_symlink}, upload::writeback,
};

/// Apply one queued operation. `Err(Offline)` / `Err(Locked)` mean "retry later".
fn apply(shared: &Shared, op: &JournalOp, lease: Option<LeaseId>) -> RResult<()> {
    let r = &shared.remote;
    let ignore = |res: RResult<()>, ok_kinds: &[ErrorKind], what: &str| -> RResult<()> {
        match res {
            Err(RemoteError::Server(k, m)) if ok_kinds.contains(&k) => {
                tracing::info!("{what}: {m} (ignored)");
                Ok(())
            }
            other => other,
        }
    };
    match op {
        JournalOp::Mkdir { path, perm } => {
            let attr = match r.mkdir(path, *perm) {
                Ok(attr) => attr,
                Err(RemoteError::Server(ErrorKind::Exists, _)) => {
                    let attr = r.stat(path)?;
                    if attr.kind != FileKind::Dir {
                        tracing::error!(path, "queued mkdir conflicts with a file on the server");
                        let mut cache = shared.cache();
                        if let Some(e) = cache.name_after(op, path).and_then(|name| cache.get_mut(&name)) {
                            // What is in it may only exist here, it does not.
                            e.local_only = false;
                        }
                    }
                    attr
                }
                Err(e) => return Err(e),
            };
            let mut cache = shared.cache();
            if let Some(name) = cache.name_after(op, path) {
                cache.update_attr(&name, attr);
            }
            Ok(())
        }
        JournalOp::Put { path } => writeback(shared, path, lease),
        JournalOp::Unlink { path, base: Some(sent) } if op.is_unlink_own() => {
            let current = match r.stat(path) {
                Ok(a) => a,
                Err(RemoteError::Server(ErrorKind::NotFound, _)) => return Ok(()),
                Err(e) => return Err(e),
            };
            if (sent.size, sent.mtime) != (current.size, current.mtime) {
                return Ok(());
            }
            tracing::info!(path, "removing our own upload that was committed unnoticed");
            match r.unlink(path, Some(current.version)) {
                // Replaced by someone else just now.
                Err(RemoteError::Conflict(_)) => Ok(()),
                other => ignore(other, &[ErrorKind::NotFound], &format!("unlink {path}")),
            }
        }
        JournalOp::Unlink { path, base } => match r.unlink(path, *base) {
            Ok(()) => Ok(()),
            Err(RemoteError::Conflict(Some(current))) => {
                tracing::warn!(path, "not deleting: file was modified on the server meanwhile");
                shared.cache().update_attr(path, current);
                Ok(())
            }
            other => ignore(other, &[ErrorKind::NotFound], &format!("unlink {path}")),
        },
        JournalOp::Rmdir { path } => {
            ignore(r.rmdir(path), &[ErrorKind::NotFound, ErrorKind::NotEmpty], &format!("rmdir {path}"))
        }
        JournalOp::Rename { from, to } => match r.rename(from, to, true) {
            Ok(_) => Ok(()),
            Err(RemoteError::Server(ErrorKind::Exists, _)) => {
                tracing::warn!(from, to, "queued rename: target was created on the server; keeping both");
                Ok(())
            }
            other => ignore(other.map(|_| ()), &[ErrorKind::NotFound], &format!("rename {from} -> {to}")),
        },
        JournalOp::SetAttr { path, perm, mtime } => {
            let result = match mtime {
                Some(_) => apply_time(shared, op, path, *perm, *mtime),
                None => r.set_attr(path, *perm, None, None, None).map(|_| ()),
            };
            match result {
                Err(RemoteError::Server(ErrorKind::NotFound, _)) => Ok(()),
                other => other,
            }
        }
        JournalOp::Symlink { path, target } => create_symlink(shared, op, path, target),
        JournalOp::MakeNode { path, kind, perm } => make_node(shared, op, path, (*kind).into(), *perm),
        JournalOp::SetXattr { path, name, value } => match r.set_xattr(path, name, value.as_deref()) {
            Err(RemoteError::Server(ErrorKind::NotFound, _)) => Ok(()),
            // What the file has now is asked when somebody wants to know: its
            // `ctime` is another one.
            other => other.map(|_| ()),
        },
    }
}

/// Something renamed over a file or an empty directory is queued as the removal
/// of the target followed by the rename (or creation, if it is a new symlink). Both are applied in one step, so that
/// the target is never missing on the server, and postponed together.
fn is_replacement(removal: &JournalOp, rename: Option<&JournalOp>) -> bool {
    match (removal, rename) {
        (JournalOp::Unlink { path, base: Some(_) }, Some(JournalOp::Rename { to, .. })) => {
            path == to && !removal.is_unlink_own()
        }
        (JournalOp::Unlink { path, base: Some(_) }, Some(JournalOp::Symlink { path: new, .. })) => {
            path == new && !removal.is_unlink_own()
        }
        (JournalOp::Rmdir { path }, Some(JournalOp::Rename { to, .. })) => path == to,
        _ => false,
    }
}

/// Apply such a pair. Returns whether that is done; otherwise its ops have to
/// be applied one by one.
fn apply_replacement(shared: &Shared, removal: &JournalOp, rename: &JournalOp) -> RResult<bool> {
    if let (JournalOp::Unlink { base: Some(base), .. }, JournalOp::Symlink { path, target }) = (removal, rename) {
        return replace_by_symlink(shared, rename, path, target, *base);
    }
    let JournalOp::Rename { from, to } = rename else { return Ok(false) };
    let base = match removal {
        JournalOp::Unlink { base: Some(base), .. } => *base,
        JournalOp::Rmdir { path } => match shared.remote.stat(path) {
            Ok(a) if a.kind == FileKind::Dir => a.version,
            Err(RemoteError::Offline) => return Err(RemoteError::Offline),
            _ => return Ok(false),
        },
        _ => return Ok(false),
    };
    match shared.remote.rename_over(from, to, base) {
        Ok(_) => Ok(true),
        // It is not empty any more, or one of them is no directory any more.
        Err(RemoteError::Server(ErrorKind::NotEmpty | ErrorKind::IsDir | ErrorKind::NotDir, _)) => Ok(false),
        // Changed on the server (then the removal does nothing), or an old server.
        Err(RemoteError::Server(ErrorKind::Exists, _)) => Ok(false),
        // Done before and the reply was lost, or removed on the server: then
        // there is nothing to replace the target with.
        Err(RemoteError::Server(ErrorKind::NotFound, m)) => {
            tracing::info!("rename {from} -> {to}: {m} (ignored)");
            Ok(true)
        }
        Err(e) => Err(e),
    }
}

/// The paths an op needs exclusive use of.
fn op_paths(op: &JournalOp) -> Vec<String> {
    op.paths().map(str::to_string).collect()
}

/// The next op to apply, or the two of a replacement; empty if there is none.
/// What comes after a postponed op and has to do with the same paths waits for
/// it, and so does what builds on that in turn.
pub(super) fn next_ops(journal: &[JournalOp], postponed: &HashSet<JournalOp>) -> Vec<JournalOp> {
    let mut blocked = PathSet::default();
    for (i, op) in journal.iter().enumerate() {
        let n = if is_replacement(op, journal.get(i + 1)) { 2 } else { 1 };
        let ops = &journal[i..i + n];
        if !postponed.contains(op) && !ops.iter().flat_map(JournalOp::paths).any(|p| blocked.touches(p)) {
            return ops.to_vec();
        }
        ops.iter().flat_map(JournalOp::paths).for_each(|p| blocked.insert(p));
    }
    Vec::new()
}

/// Whether applying `op` failed for a reason that has nothing to do with it,
/// like a full disk: later it may succeed.
fn may_pass(shared: &Shared, op: &JournalOp, e: &RemoteError) -> bool {
    if !matches!(e.kind(), Some(ErrorKind::NoSpace | ErrorKind::Io | ErrorKind::Stale)) {
        return false;
    }
    match op {
        // Without the local copy there is nothing to send, ever.
        JournalOp::Put { path } => shared.cache().data_path(path).is_file(),
        _ => true,
    }
}

/// Apply queued ops in order until the queue is empty, we go offline, or
/// only postponed ops and those depending on them remain. Returns whether
/// anything was applied.
pub fn process_queue(shared: &Shared) -> bool {
    // In this pass.
    let mut postponed = shared.pausing_ops();
    let mut progress = false;
    while !shared.shutdown.load(Ordering::SeqCst) && shared.remote.is_online() {
        let mut ops = next_ops(shared.cache().journal(), &postponed);
        let Some(op) = ops.first().cloned() else { break };
        let paths: Vec<String> = ops.iter().flat_map(op_paths).collect();
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        let _range = shared.ranges.lock(&refs);
        // The queue may have changed while we waited.
        if next_ops(shared.cache().journal(), &postponed) != ops {
            continue;
        }
        let mut _file_lock = None;
        let mut lease = None;
        if let JournalOp::Put { path } = &op {
            _file_lock = Some(shared.locks.lock(path));
            if shared.writers.lock().unwrap().contains_key(path) {
                // Still open for writing: uploaded after the writer closes it.
                postponed.insert(op);
                continue;
            }
            let generation = shared.remote.generation();
            lease = shared.held_leases.lock().unwrap().get(path).filter(|(_, g)| *g == generation).map(|(l, _)| *l);
        }
        let done = match apply_next(shared, &mut ops, lease) {
            Ok(()) => {
                shared.forget_failure(&op, paths.first().map_or("", String::as_str));
                true
            }
            Err(RemoteError::Offline) => {
                let mut cache = shared.cache();
                ops.iter().filter_map(JournalOp::creates).for_each(|p| cache.note_unconfirmed(p));
                break;
            }
            Err(e) => give_up_or_postpone(shared, &op, &e, &mut postponed),
        };
        if done {
            progress = true;
            finish(shared, &ops);
        }
    }
    progress
}

/// Apply `ops`, one or the two of a replacement. If those have to be applied
/// one by one, only the first is, and the other is taken out of `ops`.
fn apply_next(shared: &Shared, ops: &mut Vec<JournalOp>, lease: Option<LeaseId>) -> RResult<()> {
    if let [removal, rename] = ops.as_slice() {
        if apply_replacement(shared, removal, rename)? {
            return Ok(());
        }
        ops.truncate(1);
    }
    apply(shared, &ops[0], lease)
}

/// Decide what becomes of `op`, which failed with `e`: it is tried again later
/// (`postponed`), or given up. Returns whether it is to be removed from the queue.
fn give_up_or_postpone(shared: &Shared, op: &JournalOp, e: &RemoteError, postponed: &mut HashSet<JournalOp>) -> bool {
    let path = op.paths().next().unwrap_or("");
    if may_pass(shared, op, e) {
        let pause = shared.note_failure(op).as_secs();
        tracing::warn!(?op, "failed, trying again in {pause} s: {e}");
        shared.record_error(path, format!("{e} (will be tried again)"));
        if e.kind() == Some(ErrorKind::NoSpace) {
            // Do not try all others in vain, but removals: they make room.
            let needs_space = |op: &&JournalOp| {
                matches!(op, JournalOp::Put { .. } | JournalOp::Mkdir { .. } | JournalOp::Symlink { .. } | JournalOp::MakeNode { .. })
            };
            postponed.extend(shared.cache().journal().iter().filter(needs_space).cloned());
        }
    } else if let RemoteError::Server(ErrorKind::Locked | ErrorKind::Busy, m) = e {
        tracing::info!(?op, "postponed: {m}");
    } else {
        shared.record_error(path, e.to_string());
        if keep_unappliable(shared, op) {
            tracing::error!(?op, "dropping queued change that cannot be applied: {e}");
            return true;
        }
    }
    postponed.insert(op.clone());
    false
}

/// Save what `op`, which can never be applied, would have brought to the
/// server. Returns `false` if that failed: then it must stay in the queue.
fn keep_unappliable(shared: &Shared, op: &JournalOp) -> bool {
    let mut cache = shared.cache();
    match op {
        JournalOp::Put { path } => {
            if preserve_local(&mut cache, path).is_err() {
                return false;
            }
            if cache.get(path).is_some_and(|e| e.local_only) {
                // It does not exist anywhere else.
                cache.remove_tree(path);
            }
        }
        JournalOp::Mkdir { path, .. } => {
            // Gone as soon as nothing that exists only here is left in it.
            if let Some(name) = cache.name_after(op, path) {
                if let Some(e) = cache.get_mut(&name) {
                    e.local_only = false;
                }
                cache.mark_outdated(&name);
                cache.mark_outdated(parent(&name));
            }
        }
        JournalOp::Symlink { path, target } => {
            if preserve_link(&cache, path, target).is_err() {
                return false;
            }
            remove_local_only(&mut cache, op, path);
        }
        JournalOp::MakeNode { path, .. } => remove_local_only(&mut cache, op, path),
        _ => {}
    }
    true
}

/// Remove what `op` created here: it does not exist anywhere else.
fn remove_local_only(cache: &mut Cache, op: &JournalOp, path: &str) {
    if let Some(name) = cache.name_after(op, path).filter(|n| cache.get(n).is_some_and(|e| e.local_only)) {
        cache.remove_tree(&name);
    }
}

/// Remove `ops`, which are done, from the queue and save that.
fn finish(shared: &Shared, ops: &[JournalOp]) {
    let uploaded = match ops {
        [JournalOp::Put { path }] => Some(path),
        _ => None,
    };
    if let Some(path) = uploaded {
        // Its own statement: not locked during the network call.
        let held = shared.held_leases.lock().unwrap().remove(path);
        if let Some((l, _)) = held {
            let _ = shared.remote.release_lease(l);
        }
    }
    let mut cache = shared.cache();
    for op in ops {
        cache.remove_op(op);
    }
    if cache.journal().is_empty() {
        tracing::info!("all changes synchronized");
    }
    // After a power loss a forgotten upload is repeated and recognized
    // as our own. Anything else must not be done twice.
    let repeatable = uploaded.is_some_and(|path| cache.get(path).is_some_and(|e| e.has_data && !e.dirty));
    let mut saved = cache.append();
    drop(cache);
    if !repeatable {
        saved = saved.and_then(|_| shared.save());
    }
    if let Err(e) = saved {
        tracing::error!("saving cache state: {e}");
    }
    shared.queue_cv.notify_all();
}
