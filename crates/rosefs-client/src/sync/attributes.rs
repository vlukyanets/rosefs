//! Times and permissions set on the server.

use rosefs_proto::{Attr, FileKind, Timestamp, Version};

use crate::{cache::{Entry, JournalOp}, remote::{RResult, RemoteError}};
use super::Shared;

/// Set the times (or permissions) of `path` on the server. A new mtime makes
/// it a new version: the cached content becomes that, if (and only if) it is
/// what the server has. Returns the attributes after.
pub fn set_attr(
    shared: &Shared,
    path: &str,
    perm: Option<u16>,
    atime: Option<Timestamp>,
    mtime: Option<Timestamp>,
) -> RResult<Attr> {
    let r = &shared.remote;
    let content = shared.cache().get(path).filter(|e| e.attr.kind == FileKind::File).and_then(|e| e.content);
    let Some(content) = content.filter(|_| mtime.is_some()) else {
        return r.set_attr(path, perm, atime, mtime, None);
    };
    let (before, after) = set_time(shared, path, perm, atime, mtime, &[content])?;
    if let Some(e) = shared.cache().get_mut(path) {
        follow_version(e, content, before, after.version);
    }
    Ok(after)
}

/// Set the mtime of `path` on the server. Returns the version it had before,
/// if that is one of the `known` ones and nobody can have changed the file
/// between, and the attributes after.
fn set_time(
    shared: &Shared,
    path: &str,
    perm: Option<u16>,
    atime: Option<Timestamp>,
    mtime: Option<Timestamp>,
    known: &[Version],
) -> RResult<(Option<Version>, Attr)> {
    let r = &shared.remote;
    // Asked first, as an older server does not check what we expect.
    let current = r.stat(path)?.version;
    let expect = Some(current).filter(|v| known.contains(v));
    match r.set_attr(path, perm, atime, mtime, expect) {
        Err(RemoteError::Conflict(_)) if expect.is_some() => Ok((None, r.set_attr(path, perm, atime, mtime, None)?)),
        result => Ok((expect, result?)),
    }
}

/// The server's version `before` of the file has become `after`. `content` is
/// what the entry was based on when we asked for that.
fn follow_version(e: &mut Entry, content: Version, before: Option<Version>, after: Version) {
    if e.content != Some(content) {
        return;
    }
    if before == Some(content) {
        e.content = Some(after);
    } else {
        // Even if the versions look alike now: the time may be the one the
        // cached version had.
        e.disown_content();
    }
}

/// Apply a queued change of the time. What is queued behind it was done to the
/// version it makes, but refers to the one before, and the file may have another
/// name here by now.
pub(super) fn apply_time(shared: &Shared, op: &JournalOp, path: &str, perm: Option<u16>, mtime: Option<Timestamp>) -> RResult<()> {
    let (name, content, seen, removal) = {
        let mut cache = shared.cache();
        let name = cache.name_after(op, path);
        let entry = name.as_ref().and_then(|n| cache.get(n));
        let content = entry.filter(|e| e.attr.kind == FileKind::File).and_then(|e| e.content);
        let seen = entry.map(|e| e.attr.version);
        (name, content, seen, cache.later_removal_base(op, path).copied())
    };
    let known: Vec<Version> = content.into_iter().chain(seen).chain(removal).collect();
    let (before, after) = set_time(shared, path, perm, None, mtime, &known)?;
    let mut cache = shared.cache();
    if let Some(e) = name.and_then(|n| cache.get_mut(&n)) {
        if let Some(content) = content {
            follow_version(e, content, before, after.version);
        }
        if before == Some(e.attr.version) {
            e.attr.version = after.version;
        }
    }
    if before.is_some() && before == removal {
        if let Some(base) = cache.later_removal_base(op, path) {
            *base = after.version;
        }
    }
    Ok(())
}
