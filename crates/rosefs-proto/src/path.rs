//! Share-relative path rules shared by client and server.
//!
//! A normalized path is a `/`-joined list of components, none of which is
//! empty, `.`, `..` or contains `/` or NUL. The share root is `""`.
//!
//! Names on disk are bytes, those in messages are strings. Bytes that are not
//! UTF-8 are written as private characters, see [`escape`].

use std::borrow::Cow;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid path: {0:?}")]
pub struct InvalidPath(String);

impl InvalidPath {
    /// The other side may have sent `path`: only its beginning is kept.
    fn new(path: &str) -> Self {
        InvalidPath(path.chars().take(200).collect())
    }
}

/// Byte `b` (0x80 to 0xff) of a name that is not UTF-8 is the character
/// `ESCAPED + b`.
const ESCAPED: u32 = 0x10_fe00;

fn escaped_byte(c: char) -> Option<u8> {
    (c as u32).checked_sub(ESCAPED).and_then(|b| u8::try_from(b).ok()).filter(|b| *b >= 0x80)
}

/// `bytes` as a string. UTF-8 stays as it is, except for the characters that
/// stand for other bytes: these are taken for such bytes themselves, so that
/// no two names become the same string.
///
/// Only bytes above 0x7f are escaped: whoever looks for `/`, NUL, `..` or an
/// ASCII prefix in the string finds everything that is in the name.
pub fn escape(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if !has_escapes(s) {
            return Cow::Borrowed(s);
        }
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    let escaped = |b: &u8| char::from_u32(ESCAPED + *b as u32).unwrap();
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match escaped_byte(c) {
                Some(_) => out.extend(c.encode_utf8(&mut [0; 4]).as_bytes().iter().map(escaped)),
                None => out.push(c),
            }
        }
        out.extend(chunk.invalid().iter().map(escaped));
    }
    Cow::Owned(out)
}

/// The bytes that [`escape`] was given.
pub fn unescape(s: &str) -> Cow<'_, [u8]> {
    if !has_escapes(s) {
        return Cow::Borrowed(s.as_bytes());
    }
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        match escaped_byte(c) {
            Some(b) => out.push(b),
            None => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    Cow::Owned(out)
}

/// Whether `s` stands for something that is not UTF-8.
pub fn has_escapes(s: &str) -> bool {
    // All of them start with this byte.
    s.as_bytes().contains(&0xf4) && s.chars().any(|c| escaped_byte(c).is_some())
}

/// Longest path in bytes. Far beyond what programs can use (`PATH_MAX` is 4096).
pub const MAX_PATH_LEN: usize = 64 << 10;

/// Normalize a client-supplied path. Leading/trailing/duplicate slashes are
/// tolerated; `.` and `..` components are rejected (never resolved).
pub fn normalize(path: &str) -> Result<String, InvalidPath> {
    if path.len() > MAX_PATH_LEN {
        return Err(InvalidPath::new(path));
    }
    let mut out = String::with_capacity(path.len());
    for comp in path.split('/') {
        if comp.is_empty() {
            continue;
        }
        if !valid_name(comp) {
            return Err(InvalidPath::new(path));
        }
        if !out.is_empty() {
            out.push('/');
        }
        out.push_str(comp);
    }
    Ok(out)
}

/// Whether `name` is acceptable as a single path component. A file has only
/// one name: escapes for what need not be escaped are not acceptable.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\0')
        && (!has_escapes(name) || escape(&unescape(name)) == name)
}

/// Whether `path` is normalized (see the module documentation).
pub fn is_normalized(path: &str) -> bool {
    path.is_empty() || path.split('/').all(valid_name)
}

/// Join a normalized parent with a single component.
pub fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() { name.to_string() } else { format!("{parent}/{name}") }
}

/// Parent of a normalized path (`""` for top-level entries and the root).
pub fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[..i],
        None => "",
    }
}

/// Last component of a normalized path (`""` for the root).
pub fn file_name(path: &str) -> &str {
    match path.rfind('/') {
        Some(i) => &path[i + 1..],
        None => path,
    }
}

/// Whether `path` equals `prefix` or lies below it.
pub fn is_within(path: &str, prefix: &str) -> bool {
    prefix.is_empty()
        || path == prefix
        || (path.len() > prefix.len() && path.starts_with(prefix) && path.as_bytes()[prefix.len()] == b'/')
}

/// Rewrite `path` (which must be within `from`) to live under `to`.
pub fn rebase(path: &str, from: &str, to: &str) -> String {
    debug_assert!(is_within(path, from));
    let rest = &path[from.len()..];
    let rest = rest.strip_prefix('/').unwrap_or(rest);
    if rest.is_empty() { to.to_string() } else { join(to, rest) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalized() {
        for p in ["", "a", "a/b c", "..a/...", ".rosefs"] {
            assert!(is_normalized(p), "{p:?}");
        }
        for p in ["/", "/a", "a/", "a//b", "..", "a/../b", ".", "a\0"] {
            assert!(!is_normalized(p), "{p:?}");
        }
    }

    #[test]
    fn any_bytes_can_be_a_name() {
        let names: [&[u8]; 6] = [b"plain", "\u{e9}\u{1f600}".as_bytes(), b"caf\xe9.txt", b"\xff\xfe", b"\xc3(", "a\u{10fee9}\u{10fe7f}b".as_bytes()];
        for name in names {
            let s = escape(name);
            assert_eq!(unescape(&s), name, "{s:?}");
            assert!(valid_name(&s), "{s:?}");
            assert_eq!(has_escapes(&s), name.len() != s.len() || name != s.as_bytes(), "{s:?}");
        }
        assert_eq!(escape(b"caf\xe9"), "caf\u{10fee9}");
        // Two strings for one name: the second is refused.
        assert_eq!(unescape("\u{10fec3}\u{10fea9}"), "\u{e9}".as_bytes());
        assert!(!valid_name("\u{10fec3}\u{10fea9}"));
    }

    #[test]
    fn normalize_ok() {
        assert_eq!(normalize("").unwrap(), "");
        assert_eq!(normalize("/").unwrap(), "");
        assert_eq!(normalize("/a//b/").unwrap(), "a/b");
        assert_eq!(normalize("a b/c.txt").unwrap(), "a b/c.txt");
    }

    #[test]
    fn normalize_rejects_traversal() {
        assert!(normalize("..").is_err());
        assert!(normalize("a/../b").is_err());
        assert!(normalize("./a").is_err());
        assert!(normalize("a\0b").is_err());
    }

    #[test]
    fn helpers() {
        assert_eq!(join("", "a"), "a");
        assert_eq!(join("a", "b"), "a/b");
        assert_eq!(parent("a/b/c"), "a/b");
        assert_eq!(parent("a"), "");
        assert_eq!(file_name("a/b/c"), "c");
        assert!(is_within("a/b", "a"));
        assert!(is_within("a", "a"));
        assert!(!is_within("ab", "a"));
        assert!(is_within("x", ""));
        assert_eq!(rebase("a/b/c", "a/b", "z"), "z/c");
        assert_eq!(rebase("a/b", "a/b", "z/y"), "z/y");
    }
}
