//! Extended attributes and ACLs. What a file has is known here completely or
//! not at all ([`crate::cache::Entry::xattrs`]).

use std::ffi::OsStr;

use fuser::ReplyXattr;
use rosefs_proto::{ACL_ACCESS, ErrorKind, FileKind, is_shared_xattr};

use crate::{cache::{JournalOp, XattrList}, remote::RemoteError};
use super::{Inner, Res, attributes::MAX_STALE_ANSWERS, online};

/// `None` for attributes that are not shared, like `security.*`.
pub(super) fn shared_name(name: &OsStr) -> Option<String> {
    name.to_str().filter(|n| is_shared_xattr(n)).map(str::to_string)
}

/// Asked for with `size` 0 the answer is only how long it is.
pub(super) fn answer(value: Res<Vec<u8>>, size: u32, reply: ReplyXattr) {
    match value {
        Ok(v) if size == 0 => reply.size(v.len() as u32),
        Ok(v) if v.len() > size as usize => reply.error(libc::ERANGE),
        Ok(v) => reply.data(&v),
        Err(e) => reply.error(e),
    }
}

/// Tags of the entries of an ACL that the permission bits are taken from.
const USER_OBJ: u16 = 0x01;
const GROUP_OBJ: u16 = 0x04;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;

/// `acl` of a file that got the permissions `perm`, as the kernel changes it.
pub(super) fn acl_after_chmod(acl: &[u8], perm: u16) -> Vec<u8> {
    let mut acl = acl.to_vec();
    let Some((_, entries)) = acl.split_at_mut_checked(4) else { return acl };
    let tag = |e: &[u8]| u16::from_le_bytes([e[0], e[1]]);
    let has_mask = entries.chunks_exact(8).any(|e| tag(e) == MASK);
    for e in entries.chunks_exact_mut(8) {
        let bits = match tag(e) {
            USER_OBJ => perm >> 6,
            MASK => perm >> 3,
            GROUP_OBJ if !has_mask => perm >> 3,
            OTHER => perm,
            _ => continue,
        };
        e[2..4].copy_from_slice(&(bits & 7).to_le_bytes());
    }
    acl
}

/// The permission bits that go with an access ACL, as the kernel computes them.
fn acl_perm(acl: &[u8]) -> Option<u16> {
    // A version, then entries of a tag, permissions and a number.
    let (_, entries) = acl.split_at_checked(4)?;
    let perm = |tag: u16| {
        let mut entries = entries.chunks_exact(8);
        entries.find(|e| u16::from_le_bytes([e[0], e[1]]) == tag).map(|e| u16::from_le_bytes([e[2], e[3]]) & 7)
    };
    Some(perm(USER_OBJ)? << 6 | perm(MASK).or(perm(GROUP_OBJ))? << 3 | perm(OTHER)?)
}

impl Inner {
    /// All that `path` has. `EOPNOTSUPP` if that is not known offline: programs
    /// take that for "none", while other errors would keep them from working.
    fn known_xattrs(&self, path: &str) -> Res<XattrList> {
        let shared = &self.shared;
        for _ in 0..MAX_STALE_ANSWERS {
            self.stat_path(path, false)?;
            let is_online = shared.remote.is_online();
            let asked = {
                let cache = shared.cache();
                let e = cache.get(path).ok_or(libc::ENOENT)?;
                if !matches!(e.attr.kind, FileKind::File | FileKind::Dir) {
                    return Ok(XattrList::new());
                }
                let ours = !is_online || e.local_only || cache.journal_touches(path);
                if let Some(x) = e.xattrs.as_ref().filter(|x| ours || x.ctime == e.attr.ctime) {
                    return Ok(x.list.clone());
                }
                cache.moment()
            };
            if !is_online {
                break;
            }
            let (attr, list) = match self.ask_by_server_name(path, |name| shared.remote.xattrs(name)) {
                Ok(answer) => answer,
                Err(RemoteError::Offline) => break,
                Err(e) => return Err(e.errno()),
            };
            let mut cache = shared.cache();
            if cache.changed_since(asked, path, false) {
                continue;
            }
            let ctime = attr.ctime;
            if !cache.journal_touches(path) {
                cache.update_attr(path, attr);
            }
            if let Some(e) = cache.get_mut(path) {
                e.set_xattrs(ctime, list.clone());
            }
            cache.check_answer(asked, path, false);
            return Ok(list);
        }
        Err(libc::EOPNOTSUPP)
    }

    pub(super) fn get_xattr(&self, ino: u64, name: &str) -> Res<Vec<u8>> {
        // Removed, but still open.
        let Ok(path) = self.path_of(ino) else { return Err(libc::ENODATA) };
        self.known_xattrs(&path)?.remove(name).ok_or(libc::ENODATA)
    }

    /// The names, each followed by NUL.
    pub(super) fn list_xattrs(&self, ino: u64) -> Res<Vec<u8>> {
        let Ok(path) = self.path_of(ino) else { return Ok(Vec::new()) };
        Ok(self.known_xattrs(&path)?.into_keys().flat_map(|name| [name.as_bytes(), b"\0"].concat()).collect())
    }

    /// Set an extended attribute, or remove it without `value`.
    pub(super) fn set_xattr(&self, ino: u64, name: &str, value: Option<Vec<u8>>, flags: i32) -> Res<()> {
        let path = self.path_of(ino).map_err(|_| libc::EOPNOTSUPP)?;
        self.writable()?;
        let shared = &self.shared;
        let _range = shared.ranges.lock(&[&path]);
        let mut list = self.known_xattrs(&path)?;
        let kind = shared.cache().get(&path).ok_or(libc::ENOENT)?.attr.kind;
        if !matches!(kind, FileKind::File | FileKind::Dir) {
            return Err(libc::EPERM);
        }
        if flags & libc::XATTR_CREATE != 0 && list.contains_key(name) {
            return Err(libc::EEXIST);
        }
        if flags & libc::XATTR_REPLACE != 0 && !list.contains_key(name) {
            return Err(libc::ENODATA);
        }
        if !self.local_only(&[&path]) && !self.unknown_to_server(&path) {
            let answer = shared.remote.set_xattr(&path, name, value.as_deref());
            if matches!(answer.as_ref().err().and_then(RemoteError::kind), Some(ErrorKind::PermissionDenied)) {
                return Err(libc::EPERM);
            }
            if let Some((attr, list)) = online(answer)? {
                let mut cache = shared.cache();
                cache.note_change(&path);
                let ctime = attr.ctime;
                cache.update_attr(&path, attr);
                if let Some(e) = cache.get_mut(&path) {
                    e.set_xattrs(ctime, list);
                }
                return Ok(());
            }
        }
        let mut cache = shared.cache();
        let e = cache.get_mut(&path).ok_or(libc::ENOENT)?;
        if let (ACL_ACCESS, Some(perm)) = (name, value.as_deref().and_then(acl_perm)) {
            let perm = e.attr.perm & 0o7000 | perm;
            if e.dirty { e.set_own_perm(perm) } else { e.attr.perm = perm }
        }
        match &value {
            Some(v) => drop(list.insert(name.to_string(), v.clone())),
            None => drop(list.remove(name)),
        }
        let ctime = e.attr.ctime;
        e.set_xattrs(ctime, list);
        if e.local_only && kind == FileKind::File {
            // It may still be open: the server has to get the file before.
            shared.enqueue(&mut cache, JournalOp::Put { path: path.clone() });
        }
        shared.enqueue(&mut cache, JournalOp::SetXattr { path: path.clone(), name: name.to_string(), value });
        cache.save().map_err(super::io_errno)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_of_an_acl() {
        let entry = |tag: u16, perm: u16| [tag.to_le_bytes(), perm.to_le_bytes(), [0xff; 2], [0xff; 2]].concat();
        let acl = |entries: &[Vec<u8>]| [2u32.to_le_bytes().to_vec(), entries.concat()].concat();
        let (user, group, other) = (entry(1, 6), entry(4, 5), entry(0x20, 4));
        assert_eq!(acl_perm(&acl(&[user.clone(), group.clone(), other.clone()])), Some(0o654));
        assert_eq!(acl_perm(&acl(&[user.clone(), entry(2, 7), group, entry(0x10, 2), other])), Some(0o624));
        let after = |entries: &[Vec<u8>], perm| acl_perm(&acl_after_chmod(&acl(entries), perm));
        assert_eq!(after(&[entry(1, 6), entry(4, 5), entry(0x20, 4)], 0o4731), Some(0o731));
        assert_eq!(after(&[entry(1, 6), entry(2, 7), entry(4, 5), entry(0x10, 2), entry(0x20, 4)], 0o640), Some(0o640));
        assert_eq!(acl_after_chmod(&[2, 0, 0], 0o640), [2, 0, 0]);
        for bad in [&[][..], &[2, 0, 0], &acl(&[user])] {
            assert_eq!(acl_perm(bad), None);
        }
    }
}
