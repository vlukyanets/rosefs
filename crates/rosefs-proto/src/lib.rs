//! RoseFS wire protocol, version 1.
//!
//! A connection has three layers, from the most to the least stable:
//!
//! 1. **Preamble** ([`preamble`]), frozen forever: the client sends the magic
//!    `ROSEFS` and the range of protocol versions it speaks, the server answers
//!    with the version it chose. Everything after the preamble belongs to that
//!    version, so a future version may change any of it.
//! 2. **Frames** ([`frame`]): `u32` big-endian length, one flags byte (zstd,
//!    padding, sealed), then the payload. With `encryption = "token"` every
//!    frame after the handshake is sealed (encrypted) by [`seal`].
//! 3. **Messages** ([`msg`]): MessagePack with *named* struct fields and enum
//!    variants. A [`Hello`] from the client is answered by a [`ServerHello`];
//!    then the connection is multiplexed: [`ClientFrame`]s carry a request id,
//!    [`ServerFrame`]s carry responses (any order) and notifications.
//!
//! # Evolving version 1
//!
//! Version 1 is meant to last. Peers of different releases interoperate as long
//! as every change follows these rules (the wire test in `msg.rs` and
//! `tests/wire-v1.txt` catch accidental breaks):
//!
//! - **Never** rename, remove or change the type of a field, variant or
//!   feature name, and never change the meaning of an existing value.
//! - New struct fields get `#[serde(default)]` (an older peer does not send
//!   them); receivers ignore fields they do not know. Do not use
//!   `skip_serializing_if`: some of these types are also stored by the client, without names.
//! - New requests are only sent when the server announced the feature that
//!   introduced them (see [`features`]) — or the client accepts the
//!   [`ErrorKind::Unsupported`] answer an older server gives to any request
//!   it cannot decode, without dropping the connection.
//! - New responses, notifications, error kinds, file kinds or other enum
//!   values are only sent to clients that announced the feature introducing
//!   them. As a safety net, clients treat an unknown notification as
//!   [`Notification::Overflow`], an unknown response as a protocol error of
//!   that one request, and an unknown error kind as [`ErrorKind::Io`].
//! - Optional behaviour is negotiated with [`Hello::features`] /
//!   [`Welcome::features`], sizes with [`Welcome::limits`], not with version
//!   numbers.
//! - Anything that cannot follow these rules (a new encoding, framing,
//!   handshake or semantics) is protocol version 2: both sides may speak
//!   several versions, the preamble picks the highest common one.

pub mod auth;
pub mod frame;
pub mod msg;
pub mod path;
pub mod preamble;
pub mod seal;

pub use msg::*;

/// Newest protocol version this build speaks.
pub const PROTOCOL_VERSION: u16 = 1;
/// Oldest protocol version this build still speaks.
pub const MIN_PROTOCOL_VERSION: u16 = 1;
/// Default TCP port of `rosefsd`.
pub const DEFAULT_PORT: u16 = 7420;
/// Hard upper bound for one frame this build accepts, protects both sides
/// from memory blow-up. Peers announce theirs in [`Limits::max_frame`].
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
/// Largest frame a server accepts before the client has logged in.
pub const MAX_HANDSHAKE_FRAME: usize = 16 * 1024;
/// Maximum data length of one `Read` / `UploadChunk` this build uses; the
/// server's own is [`Limits::max_chunk`].
pub const CHUNK_SIZE: u32 = 4 * 1024 * 1024;
/// Maximum entries per `ReadDir` page this build uses; the server's own is
/// [`Limits::max_dir_page`].
pub const MAX_DIR_PAGE: u32 = 4096;
/// Longest symlink target sent with a listing: a page of entries with such
/// targets fits into a frame.
pub const MAX_LISTED_LINK: usize = 1024;
/// File-name prefix of server-side temporary upload files; hidden from listings.
pub const TMP_PREFIX: &str = ".rosefs-tmp.";

/// SHA-256 fingerprint of a DER certificate, formatted as `sha256:<hex>`.
pub fn fingerprint(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    format!("sha256:{}", hex::encode(Sha256::digest(der)))
}

/// Canonical form `sha256:<64 lowercase hex>` of a fingerprint written with
/// any case, optional `sha256:` prefix and optional `:` separators.
pub fn normalize_fingerprint(s: &str) -> Option<String> {
    let s = s.trim();
    let s = s.strip_prefix("sha256:").or_else(|| s.strip_prefix("SHA256:")).unwrap_or(s);
    let hex: String = s.chars().filter(|c| *c != ':').flat_map(|c| c.to_lowercase()).collect();
    (hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())).then(|| format!("sha256:{hex}"))
}

/// Compares fingerprints ignoring case, `:` separators and the `sha256:` prefix.
pub fn fingerprint_matches(a: &str, b: &str) -> bool {
    matches!((normalize_fingerprint(a), normalize_fingerprint(b)), (Some(a), Some(b)) if a == b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_compare() {
        let f = fingerprint(b"hello");
        assert!(fingerprint_matches(&f, &f.to_uppercase()));
        let hex = &f.as_bytes()["sha256:".len()..];
        let colons = hex.chunks(2).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(":");
        assert!(fingerprint_matches(&f, &colons));
        assert!(!fingerprint_matches(&f, &fingerprint(b"other")));
        assert!(!fingerprint_matches("", ""));
    }
}
