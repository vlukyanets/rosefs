//! Extended attributes and ACLs of files in a share. Only those of
//! [`is_shared_xattr`] exist for clients.
//!
//! Files are given by an open file, also `O_PATH`: the system calls get its
//! magic link in `/proc`, which leads to exactly that file.

use std::{ffi::{CStr, CString}, fs::{File, Metadata}, io, os::fd::AsRawFd};

use rosefs_proto::{ACL_ACCESS, ErrorKind, Xattr, is_shared_xattr};

use crate::share::{FsError, FsResult};

/// Most bytes for the attributes of one file: they are sent in one message.
const MAX_TOTAL: usize = 1 << 20;

fn magic_link(file: &File) -> CString {
    CString::new(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap()
}

/// Call `get` with a buffer that is large enough for the answer; asked for
/// with an empty one it tells the size.
fn sized(get: impl Fn(*mut libc::c_void, usize) -> isize) -> io::Result<Vec<u8>> {
    loop {
        let size = usize::try_from(get(std::ptr::null_mut(), 0)).map_err(|_| io::Error::last_os_error())?;
        if size == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0; size];
        match usize::try_from(get(buf.as_mut_ptr().cast(), size)) {
            Ok(n) => {
                buf.truncate(n);
                return Ok(buf);
            }
            // Larger by now.
            Err(_) if io::Error::last_os_error().raw_os_error() == Some(libc::ERANGE) => {}
            Err(_) => return Err(io::Error::last_os_error()),
        }
    }
}

fn is_missing(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENODATA | libc::EOPNOTSUPP))
}

fn shared_names(list: &[u8]) -> Vec<CString> {
    let names = list.split_inclusive(|b| *b == 0).filter_map(|n| CStr::from_bytes_with_nul(n).ok());
    names.filter(|n| n.to_str().is_ok_and(is_shared_xattr)).map(CStr::to_owned).collect()
}

fn names(link: &CStr) -> io::Result<Vec<CString>> {
    // SAFETY: valid C string, and a buffer of the given size.
    match sized(|buf, len| unsafe { libc::listxattr(link.as_ptr(), buf.cast(), len) }) {
        Ok(list) => Ok(shared_names(&list)),
        Err(e) if is_missing(&e) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// `None` if it has been removed.
fn value(link: &CStr, name: &CStr) -> io::Result<Option<Vec<u8>>> {
    // SAFETY: valid C strings, and a buffer of the given size.
    match sized(|buf, len| unsafe { libc::getxattr(link.as_ptr(), name.as_ptr(), buf, len) }) {
        Ok(v) => Ok(Some(v)),
        Err(e) if is_missing(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn store(link: &CStr, name: &CStr, value: Option<&[u8]>) -> io::Result<()> {
    // SAFETY: valid C strings and buffer.
    let r = unsafe {
        match value {
            Some(v) => libc::setxattr(link.as_ptr(), name.as_ptr(), v.as_ptr().cast(), v.len(), 0),
            None => libc::removexattr(link.as_ptr(), name.as_ptr()),
        }
    };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// Only files and directories have any that are shared.
fn may_have(md: &Metadata) -> bool {
    md.is_file() || md.is_dir()
}

/// Whether the entry `name` of `dir`, which is `md`, has none; `false` if in doubt.
pub fn none(dir: &File, name: &CStr, md: &Metadata) -> bool {
    if !may_have(md) {
        return true;
    }
    let path = [magic_link(dir).as_bytes(), b"/", name.to_bytes()].concat();
    let Ok(path) = CString::new(path) else { return false };
    // SAFETY: valid C string, and a buffer of the given size.
    match sized(|buf, len| unsafe { libc::llistxattr(path.as_ptr(), buf.cast(), len) }) {
        Ok(list) => shared_names(&list).is_empty(),
        Err(e) => is_missing(&e),
    }
}

/// All of `file`, which is `md`.
pub fn read(file: &File, md: &Metadata) -> FsResult<Vec<Xattr>> {
    let mut found = Vec::new();
    if !may_have(md) {
        return Ok(found);
    }
    let link = magic_link(file);
    let mut size = 0;
    for name in names(&link)? {
        let Some(value) = value(&link, &name)? else { continue };
        size += name.as_bytes().len() + value.len();
        if size > MAX_TOTAL {
            return Err(FsError::new(ErrorKind::InvalidArgument, "too many extended attributes"));
        }
        found.push(Xattr { name: name.to_string_lossy().into_owned(), value });
    }
    Ok(found)
}

/// Set `name`, or remove it without `value`: it does not matter whether it exists.
pub fn set(file: &File, name: &str, value: Option<&[u8]>) -> FsResult<()> {
    let md = file.metadata()?;
    if !is_shared_xattr(name) || !may_have(&md) {
        return Err(FsError::new(ErrorKind::PermissionDenied, "no such extended attribute can be set"));
    }
    let name = CString::new(name).map_err(|_| FsError::new(ErrorKind::InvalidArgument, "NUL in name"))?;
    match store(&magic_link(file), &name, value) {
        Err(e) if value.is_none() && e.raw_os_error() == Some(libc::ENODATA) => Ok(()),
        result => Ok(result?),
    }
}

/// Give `new`, which is to replace `old`, the same ones.
pub fn copy(old: &File, new: &File) -> io::Result<()> {
    let (from, to) = (magic_link(old), magic_link(new));
    let names = names(&from)?;
    for name in &names {
        if let Some(v) = value(&from, name)? {
            store(&to, name, Some(&v))?;
        }
    }
    // It may have got one from the directory it was created in.
    let acl = CString::new(ACL_ACCESS).unwrap();
    if !names.contains(&acl) {
        match store(&to, &acl, None) {
            Err(e) if !is_missing(&e) => return Err(e),
            _ => {}
        }
    }
    Ok(())
}
