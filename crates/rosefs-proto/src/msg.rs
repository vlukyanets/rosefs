//! Protocol messages. All paths are share-relative, `/`-separated, normalized
//! with [`crate::path::normalize`]; the share root is the empty string.
//!
//! After the handshake ([`Hello`] → [`ServerHello`]) the connection is
//! multiplexed: the client sends [`ClientFrame`]s tagged with a request id,
//! the server answers each with a [`ServerFrame::Response`] carrying the same
//! id, in *any* order, and may interleave [`ServerFrame::Notify`] pushes.
//! A client must not send a request that depends on another one before that
//! one's response has arrived.
//!
//! Encoded as MessagePack with named fields; see the crate docs for the rules
//! that keep version 1 compatible across releases.

use serde::{Deserialize, Serialize};

pub type LeaseId = u64;
pub type UploadId = u64;
pub type RequestId = u64;

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    // Only for clients with `features::SPECIAL_FILES`, others get `File`.
    Fifo,
    Socket,
    CharDevice,
    BlockDevice,
}

/// Seconds + nanoseconds since the Unix epoch.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Timestamp {
    pub secs: i64,
    pub nanos: u32,
}

impl Timestamp {
    pub fn is_valid(self) -> bool {
        self.nanos < 1_000_000_000
    }

    pub fn to_system_time(self) -> std::time::SystemTime {
        use std::time::{Duration, UNIX_EPOCH};
        // It may come from the other side: whatever it is, this must not panic.
        let nanos = self.nanos.min(999_999_999);
        let secs = Duration::from_secs(self.secs.max(-i64::MAX).unsigned_abs());
        let t = if self.secs >= 0 { UNIX_EPOCH.checked_add(secs) } else { UNIX_EPOCH.checked_sub(secs) };
        t.and_then(|t| t.checked_add(Duration::from_nanos(nanos as u64))).unwrap_or(UNIX_EPOCH)
    }

    pub fn from_system_time(t: std::time::SystemTime) -> Self {
        use std::time::UNIX_EPOCH;
        match t.duration_since(UNIX_EPOCH) {
            Ok(d) => Timestamp { secs: d.as_secs() as i64, nanos: d.subsec_nanos() },
            Err(e) => {
                let d = e.duration();
                let mut secs = 0i64.saturating_sub_unsigned(d.as_secs());
                let mut nanos = 0;
                if d.subsec_nanos() > 0 {
                    secs = secs.saturating_sub(1);
                    nanos = 1_000_000_000 - d.subsec_nanos();
                }
                Timestamp { secs, nanos }
            }
        }
    }

    pub fn now() -> Self {
        Self::from_system_time(std::time::SystemTime::now())
    }
}

/// Identity of a file's *content*. Used for cache validation and optimistic
/// concurrency (write-back). Deliberately excludes ctime so that renames and
/// chmod do not invalidate cached content.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Version {
    pub ino: u64,
    pub size: u64,
    pub mtime: Timestamp,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    pub kind: FileKind,
    pub size: u64,
    /// Permission bits (`0o7777` mask).
    pub perm: u16,
    pub nlink: u32,
    pub atime: Timestamp,
    pub mtime: Timestamp,
    pub ctime: Timestamp,
    pub version: Version,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DirEntry {
    pub name: String,
    pub attr: Attr,
    /// Target of a symlink, so that it is known offline. Missing if it is
    /// longer than [`crate::MAX_LISTED_LINK`] or the server is older than this.
    #[serde(default)]
    pub link: Option<String>,
    /// It has no extended attributes, so there is no need to ask. `false` says
    /// nothing.
    #[serde(default)]
    pub no_xattrs: bool,
}

/// An extended attribute that clients may see: see [`is_shared_xattr`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Xattr {
    pub name: String,
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// The access control lists of a file and, for a directory, of what is created
/// in it. They name users and groups by their numbers on the server.
pub const ACL_ACCESS: &str = "system.posix_acl_access";
pub const ACL_DEFAULT: &str = "system.posix_acl_default";

/// Whether an extended attribute is part of a share: those of users, and ACLs.
/// Others mean something to the system they are on (`security.*`, `trusted.*`):
/// a client must neither set them there nor believe them here.
pub fn is_shared_xattr(name: &str) -> bool {
    let user = name.strip_prefix("user.").is_some_and(|n| !n.is_empty());
    (user || name == ACL_ACCESS || name == ACL_DEFAULT) && name.len() <= 255 && !name.contains('\0')
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    ReadOnly,
    ReadWrite,
}

impl Access {
    pub fn can_write(self) -> bool {
        self == Access::ReadWrite
    }
}

/// What a session may compress (configured per share on the server).
///
/// Compressing secret and attacker-controlled data in one frame leaks
/// information through the frame length, even under TLS (CRIME/BREACH).
/// `Metadata` keeps file contents uncompressed and compresses only
/// listings, attributes and notifications.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Compression {
    Off,
    Metadata,
    #[default]
    All,
}

impl Compression {
    /// Whether a frame may be compressed; `content`: it carries file data.
    pub fn allows(self, content: bool) -> bool {
        match self {
            Compression::Off => false,
            Compression::Metadata => !content,
            Compression::All => true,
        }
    }
}

impl std::fmt::Display for Compression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Compression::Off => "off",
            Compression::Metadata => "metadata",
            Compression::All => "all",
        })
    }
}

/// Optional protocol features. The client lists those it supports in
/// [`Hello::features`]; the server answers with those it enables for the
/// session ([`Welcome::features`], a subset). A feature is active only if the
/// server named it. Unknown names are ignored.
pub mod features {
    /// The server pushes [`super::Notification`]s for the share.
    pub const NOTIFY: &str = "notify";
    /// Names and symlink targets that are not UTF-8: see [`crate::path::escape`].
    /// Without it the server hides such names.
    pub const RAW_NAMES: &str = "raw-names";
    /// The [`super::FileKind`]s other than files, directories and symlinks, and
    /// [`super::Request::MakeNode`].
    pub const SPECIAL_FILES: &str = "special-files";
    /// [`super::Request::Link`]
    pub const HARD_LINKS: &str = "hard-links";
    /// [`super::Request::GetXattrs`] and [`super::Request::SetXattr`]
    pub const XATTRS: &str = "xattrs";

    /// Those that say what a share can hold.
    pub const CONTENTS: [&str; 4] = [RAW_NAMES, SPECIAL_FILES, HARD_LINKS, XATTRS];
}

/// Sizes the server accepts. A client keeps its requests within the smaller
/// of these and its own limits.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(default)]
pub struct Limits {
    /// Largest frame (after the length prefix) the server accepts.
    pub max_frame: u32,
    /// Largest `Read::len` / `UploadChunk::data` the server serves in one piece.
    pub max_chunk: u32,
    /// Largest `ReadDir::limit` the server honours.
    pub max_dir_page: u32,
    /// Requests the server runs concurrently per connection; more are queued.
    pub max_in_flight: u32,
}

impl Default for Limits {
    /// The limits of this build (also assumed if a server sends none).
    fn default() -> Self {
        Limits {
            max_frame: crate::MAX_FRAME as u32,
            max_chunk: crate::CHUNK_SIZE,
            max_dir_page: crate::MAX_DIR_PAGE,
            max_in_flight: 32,
        }
    }
}

/// First message of the client. Carries no secret: the token is proven
/// with [`Challenge`] / [`Auth`] (see [`crate::auth`]).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Hello {
    pub share: String,
    /// Stable per-mount identifier of the client (survives reconnects).
    pub client_id: String,
    /// Human readable name, shown to other actors in lock errors.
    pub client_name: String,
    /// Software and version, for logs (e.g. `rosefs 0.1.0`).
    #[serde(default)]
    pub software: String,
    /// Client would like zstd-compressed frames.
    #[serde(default)]
    pub compression: bool,
    /// Features the client supports and wants (see [`features`]).
    #[serde(default)]
    pub features: Vec<String>,
    /// Client nonce ([`crate::auth::NONCE_LEN`] random bytes).
    #[serde(with = "serde_bytes")]
    pub nonce: Vec<u8>,
    /// Set by a client configured with `encryption = "token"` (see
    /// [`crate::seal`]); a server configured otherwise refuses it.
    #[serde(default)]
    pub encryption: Option<EncryptionOffer>,
}

/// Key exchange offer of a client that wants the connection sealed
/// (`encryption = "token"`, see [`crate::seal`]).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EncryptionOffer {
    /// Key exchange group of `public` ([`crate::seal::GROUP_X25519`]).
    pub group: String,
    /// The client's ephemeral public key.
    #[serde(with = "serde_bytes")]
    pub public: Vec<u8>,
    /// AEAD ciphers the client accepts, preferred first ([`crate::seal::CIPHERS`]).
    pub ciphers: Vec<String>,
}

/// The server's answer to an [`EncryptionOffer`].
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct EncryptionChoice {
    pub group: String,
    /// The server's ephemeral public key.
    #[serde(with = "serde_bytes")]
    pub public: Vec<u8>,
    /// One of the offered ciphers.
    pub cipher: String,
}

/// The server's answer to [`Hello`]: how the client must authenticate.
/// New methods would be new variants, used only when the client announced
/// the feature introducing them.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Challenge {
    /// Prove knowledge of the token ([`crate::auth::client_proof`]).
    Token {
        #[serde(with = "serde_bytes")]
        nonce: Vec<u8>,
        /// Present exactly when the client offered encryption: the
        /// connection is sealed from the server's answer to `Auth` on.
        #[serde(default)]
        encryption: Option<EncryptionChoice>,
    },
    Rejected { kind: ErrorKind, message: String },
}

/// The client's answer to [`Challenge`].
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Auth {
    Token {
        #[serde(with = "serde_bytes")]
        proof: Vec<u8>,
    },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Welcome {
    pub server_name: String,
    /// Software and version, for logs (e.g. `rosefsd 0.1.0`).
    #[serde(default)]
    pub software: String,
    pub session_id: u64,
    pub access: Access,
    pub lease_timeout_secs: u64,
    /// Fingerprints of certificates the server will switch to (staged by
    /// `rosefsd tls stage`). Sent inside the already-verified TLS channel, so
    /// clients may trust them in advance and survive a certificate rotation.
    #[serde(default)]
    pub next_fingerprints: Vec<String>,
    /// What both sides may compress: the share's mode if the client asked
    /// for compression, else `Off`.
    pub compression: Compression,
    /// Features active for this session (see [`features`]).
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub limits: Limits,
    /// The server knows the token's stored key ([`crate::auth::server_proof`]);
    /// clients refuse a Welcome without a valid one.
    #[serde(with = "serde_bytes")]
    pub server_proof: Vec<u8>,
}

impl Welcome {
    pub fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    /// The server pushes [`Notification`]s for this share.
    pub fn notifications(&self) -> bool {
        self.has(features::NOTIFY)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum ServerHello {
    Welcome(Welcome),
    Rejected { kind: ErrorKind, message: String },
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default)]
pub struct StatFs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
}

/// How the temp file of an upload is initialized.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadMode {
    /// Empty: the client sends the whole content.
    Full,
    /// Delta upload: start from the first `keep` bytes of the current file
    /// (which must match `base`); the client sends only changed ranges.
    Patch { keep: u64 },
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Request {
    /// Keep-alive; also renews all leases of the session.
    Ping,
    Stat { path: String },
    /// One page of a directory listing, sorted by name, starting after
    /// `cursor` (the last name of the previous page).
    ReadDir { path: String, cursor: Option<String>, limit: u32 },
    /// Read a range. With `expect`, fails with `Conflict` if the file is no
    /// longer that version (so cached blocks are never mixed across versions).
    Read { path: String, offset: u64, len: u32, expect: Option<Version> },
    ReadLink { path: String },
    StatFs,
    /// Acquire the exclusive write lease of a regular file (single-writer rule).
    /// Fails with [`ErrorKind::Locked`] if another actor writes the file.
    AcquireLease { path: String },
    ReleaseLease { lease: LeaseId },
    /// Create an empty regular file. If it is new, it gets `mtime`, by which the
    /// client recognizes it should the answer be lost. An older server ignores
    /// that.
    Create {
        path: String,
        perm: u16,
        exclusive: bool,
        #[serde(default)]
        mtime: Option<Timestamp>,
    },
    /// Start an atomic upload. `base` is the version the client's content
    /// derives from (`None` = the file must not exist yet).
    BeginUpload { path: String, base: Option<Version>, lease: Option<LeaseId>, perm: u16, mode: UploadMode },
    UploadChunk {
        upload: UploadId,
        offset: u64,
        #[serde(with = "serde_bytes")]
        data: Vec<u8>,
    },
    /// Set the final `size` and atomically replace the target. Returns
    /// [`Response::Conflict`] if the target no longer matches `base`, unless
    /// `force` is set.
    CommitUpload { upload: UploadId, size: u64, mtime: Option<Timestamp>, force: bool },
    AbortUpload { upload: UploadId },
    /// `expect`: see [`Request::SetAttr`].
    Truncate {
        path: String,
        size: u64,
        lease: Option<LeaseId>,
        #[serde(default)]
        expect: Option<Version>,
    },
    /// With `expect`, only if the file is that version, else the answer is
    /// [`Response::Conflict`]. An older server ignores it.
    SetAttr {
        path: String,
        perm: Option<u16>,
        atime: Option<Timestamp>,
        mtime: Option<Timestamp>,
        #[serde(default)]
        expect: Option<Version>,
    },
    Mkdir { path: String, perm: u16 },
    /// Remove a file. With `base`, only if the content still matches it.
    Unlink { path: String, base: Option<Version> },
    Rmdir { path: String },
    /// With `noreplace`, fails with [`ErrorKind::Exists`] if `to` exists, unless
    /// it is the file version `replace`, which is then replaced atomically. An
    /// older server ignores `replace`, so it never replaces anything unasked.
    Rename {
        from: String,
        to: String,
        noreplace: bool,
        #[serde(default)]
        replace: Option<Version>,
    },
    Symlink { path: String, target: String },
    /// Create a FIFO or a socket.
    MakeNode { path: String, kind: FileKind, perm: u16 },
    /// Make `to` another name of the file `from`.
    Link { from: String, to: String },
    /// Answered with [`Response::Xattrs`].
    GetXattrs { path: String },
    /// Set an extended attribute, or remove it. Answered like `GetXattrs`.
    SetXattr {
        path: String,
        name: String,
        #[serde(with = "serde_bytes")]
        value: Option<Vec<u8>>,
    },
}

impl Request {
    /// The paths in it, and the target of a symlink.
    fn names(&self) -> [Option<&str>; 2] {
        match self {
            Request::Ping
            | Request::StatFs
            | Request::ReleaseLease { .. }
            | Request::UploadChunk { .. }
            | Request::CommitUpload { .. }
            | Request::AbortUpload { .. } => [None, None],
            Request::ReadDir { path, cursor, .. } => [Some(path), cursor.as_deref()],
            Request::Stat { path }
            | Request::Read { path, .. }
            | Request::ReadLink { path }
            | Request::AcquireLease { path }
            | Request::Create { path, .. }
            | Request::BeginUpload { path, .. }
            | Request::Truncate { path, .. }
            | Request::SetAttr { path, .. }
            | Request::Mkdir { path, .. }
            | Request::Unlink { path, .. }
            | Request::Rmdir { path }
            | Request::MakeNode { path, .. }
            | Request::GetXattrs { path }
            | Request::SetXattr { path, .. } => [Some(path), None],
            Request::Rename { from, to, .. } | Request::Link { from, to } => [Some(from), Some(to)],
            Request::Symlink { path, target } => [Some(path), Some(target)],
        }
    }

    /// The features (see [`features`]) both sides must have for this request,
    /// and how to fail otherwise.
    pub fn check_features(&self, has: impl Fn(&str) -> bool) -> Result<(), (ErrorKind, &'static str)> {
        let needed = match self {
            Request::MakeNode { .. } => Some(features::SPECIAL_FILES),
            Request::Link { .. } => Some(features::HARD_LINKS),
            Request::GetXattrs { .. } | Request::SetXattr { .. } => Some(features::XATTRS),
            _ => None,
        };
        if needed.is_some_and(|f| !has(f)) {
            return Err((ErrorKind::Unsupported, "not supported by the other side"));
        }
        if self.names().into_iter().flatten().any(crate::path::has_escapes) && !has(features::RAW_NAMES) {
            return Err((ErrorKind::InvalidPath, "the other side does not support names that are not UTF-8"));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Response {
    Ok,
    /// Answer to `Ping`; repeats `Welcome::next_fingerprints` so long-lived
    /// connections learn about a staged certificate, too.
    Pong {
        #[serde(default)]
        next_fingerprints: Vec<String>,
    },
    Attr(Attr),
    /// A page of entries; `next` is the cursor for the following page.
    Entries { entries: Vec<DirEntry>, next: Option<String> },
    Data(#[serde(with = "serde_bytes")] Vec<u8>),
    Link(String),
    StatFs(StatFs),
    Lease { lease: LeaseId, attr: Attr },
    Upload(UploadId),
    /// Optimistic concurrency check failed; `current` is the server state.
    Conflict { current: Option<Attr> },
    Error { kind: ErrorKind, message: String },
    /// All extended attributes, and the attributes of the file at that time:
    /// they are valid as long as its `ctime` stays the same.
    Xattrs { attr: Attr, xattrs: Vec<Xattr> },
}

/// Server push: something in the share changed (by any actor).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum Notification {
    /// These entries were created, modified, removed or renamed; their
    /// parent directories' listings changed accordingly.
    Changed { paths: Vec<String> },
    /// Events were lost: invalidate everything.
    Overflow,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ClientFrame {
    pub id: RequestId,
    pub req: Request,
}

impl ClientFrame {
    /// Carries file contents (see [`Compression::Metadata`]).
    pub fn carries_content(&self) -> bool {
        matches!(self.req, Request::UploadChunk { .. } | Request::SetXattr { .. })
    }
}

/// What a server can still read of a [`ClientFrame`] it cannot decode
/// (a request introduced after it was built): enough to answer
/// [`ErrorKind::Unsupported`] instead of dropping the connection.
#[derive(Deserialize, Debug, Clone, Copy)]
pub struct ClientFrameHead {
    pub id: RequestId,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum ServerFrame {
    Response { id: RequestId, resp: Response },
    Notify(Notification),
}

/// What a client can still read of a [`ServerFrame`] it cannot decode: the
/// request a response belongs to, or that a notification arrived.
#[derive(Deserialize, Debug, Clone, Copy)]
pub enum ServerFrameHead {
    Response { id: RequestId },
    Notify(serde::de::IgnoredAny),
}

impl ServerFrame {
    /// Carries file contents (see [`Compression::Metadata`]).
    pub fn carries_content(&self) -> bool {
        matches!(self, ServerFrame::Response { resp: Response::Data(_) | Response::Xattrs { .. }, .. })
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ErrorKind {
    #[error("not found")]
    NotFound,
    #[error("already exists")]
    Exists,
    #[error("not a directory")]
    NotDir,
    #[error("is a directory")]
    IsDir,
    #[error("directory not empty")]
    NotEmpty,
    #[error("permission denied")]
    PermissionDenied,
    /// Another actor holds the write lease / lock.
    #[error("locked by another actor")]
    Locked,
    #[error("read-only")]
    ReadOnly,
    #[error("invalid path")]
    InvalidPath,
    #[error("invalid argument")]
    InvalidArgument,
    #[error("unauthorized")]
    Unauthorized,
    /// Lease or upload id unknown / expired.
    #[error("stale handle")]
    Stale,
    #[error("no space left")]
    NoSpace,
    #[error("cross-device link")]
    CrossDevice,
    #[error("protocol error")]
    Protocol,
    /// Too many requests in flight on this connection.
    #[error("server busy")]
    Busy,
    /// The server does not know this request (it is older than the client).
    #[error("not supported by the server")]
    Unsupported,
    // New kinds go above: `Io` must stay last (`serde(other)`). Kinds travel
    // by name, so their order does not matter on the wire.
    /// Also every error kind this build does not know.
    #[error("I/O error")]
    #[serde(other)]
    Io,
}

impl ErrorKind {
    /// Map to the closest errno, for the FUSE client.
    pub fn errno(self) -> i32 {
        match self {
            ErrorKind::NotFound => 2,           // ENOENT
            ErrorKind::Exists => 17,            // EEXIST
            ErrorKind::NotDir => 20,            // ENOTDIR
            ErrorKind::IsDir => 21,             // EISDIR
            ErrorKind::NotEmpty => 39,          // ENOTEMPTY
            ErrorKind::PermissionDenied => 13,  // EACCES
            ErrorKind::Locked => 16,            // EBUSY
            ErrorKind::ReadOnly => 30,          // EROFS
            ErrorKind::InvalidPath => 22,       // EINVAL
            ErrorKind::InvalidArgument => 22,   // EINVAL
            ErrorKind::Unauthorized => 13,      // EACCES
            ErrorKind::Stale => 116,            // ESTALE
            ErrorKind::NoSpace => 28,           // ENOSPC
            ErrorKind::CrossDevice => 18,       // EXDEV
            ErrorKind::Protocol => 71,          // EPROTO
            ErrorKind::Busy => 11,              // EAGAIN
            ErrorKind::Io => 5,                 // EIO
            ErrorKind::Unsupported => 95,       // EOPNOTSUPP
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{deserialize, serialize};
    use serde::Serialize;

    #[test]
    fn compression_modes_select_frames() {
        let data = ServerFrame::Response { id: 1, resp: Response::Data(vec![1; 10]) };
        let listing = ServerFrame::Response { id: 2, resp: Response::Entries { entries: vec![], next: None } };
        let notify = ServerFrame::Notify(Notification::Overflow);
        let chunk = ClientFrame { id: 3, req: Request::UploadChunk { upload: 1, offset: 0, data: vec![] } };
        let stat = ClientFrame { id: 4, req: Request::Stat { path: "a".into() } };
        assert!(data.carries_content() && chunk.carries_content());
        assert!(!listing.carries_content() && !notify.carries_content() && !stat.carries_content());
        assert!(Compression::All.allows(true) && Compression::All.allows(false));
        assert!(!Compression::Metadata.allows(true) && Compression::Metadata.allows(false));
        assert!(!Compression::Off.allows(true) && !Compression::Off.allows(false));
        assert_eq!(Compression::default(), Compression::All);
    }

    /// A newer peer sends fields this build does not know: they are ignored.
    #[test]
    fn unknown_fields_are_ignored() {
        #[derive(Serialize)]
        struct FutureHello {
            share: &'static str,
            client_id: &'static str,
            client_name: &'static str,
            software: &'static str,
            compression: bool,
            features: Vec<&'static str>,
            #[serde(with = "serde_bytes")]
            nonce: Vec<u8>,
            quantum_entanglement: Option<u64>,
        }
        let bytes = serialize(&FutureHello {
            share: "docs",
            client_id: "id",
            client_name: "box",
            software: "rosefs 9.0",
            compression: true,
            features: vec!["notify", "teleport"],
            nonce: vec![1; 32],
            quantum_entanglement: Some(42),
        })
        .unwrap();
        let hello: Hello = deserialize(&bytes).unwrap();
        assert_eq!((hello.share.as_str(), hello.compression), ("docs", true));
        assert_eq!(hello.features, ["notify", "teleport"]);
    }

    /// An older peer omits optional fields: they take their defaults.
    #[test]
    fn missing_optional_fields_default() {
        #[derive(Serialize)]
        struct MinimalHello {
            share: &'static str,
            client_id: &'static str,
            client_name: &'static str,
            #[serde(with = "serde_bytes")]
            nonce: Vec<u8>,
        }
        let bytes = serialize(&MinimalHello { share: "s", client_id: "i", client_name: "n", nonce: vec![2; 32] }).unwrap();
        let hello: Hello = deserialize(&bytes).unwrap();
        assert!(!hello.compression && hello.features.is_empty() && hello.software.is_empty());

        #[derive(Serialize)]
        struct MinimalWelcome {
            server_name: &'static str,
            session_id: u64,
            access: Access,
            lease_timeout_secs: u64,
            compression: Compression,
            #[serde(with = "serde_bytes")]
            server_proof: Vec<u8>,
        }
        let w = MinimalWelcome {
            server_name: "srv",
            session_id: 1,
            access: Access::ReadWrite,
            lease_timeout_secs: 60,
            compression: Compression::Off,
            server_proof: vec![3; 32],
        };
        let w: Welcome = deserialize(&serialize(&w).unwrap()).unwrap();
        assert_eq!(w.limits, Limits::default());
        assert!(!w.notifications() && w.next_fingerprints.is_empty());
        let w: ServerHello = deserialize(&serialize(&ServerHello::Welcome(w)).unwrap()).unwrap();
        assert!(matches!(w, ServerHello::Welcome(_)));
    }

    #[derive(Serialize)]
    enum FutureRequest {
        Teleport { path: String },
    }
    #[derive(Serialize)]
    struct FutureClientFrame {
        id: RequestId,
        req: FutureRequest,
    }
    #[derive(Serialize)]
    enum FutureServerFrame {
        Response { id: RequestId, resp: FutureRequest },
        Notify(FutureRequest),
        Gossip(u32),
    }

    /// The server can answer a request it does not know.
    #[test]
    fn unknown_request_keeps_its_id() {
        let req = FutureClientFrame { id: 77, req: FutureRequest::Teleport { path: "a".into() } };
        let bytes = serialize(&req).unwrap();
        assert!(deserialize::<ClientFrame>(&bytes).is_err());
        assert_eq!(deserialize::<ClientFrameHead>(&bytes).unwrap().id, 77);
    }

    /// The client survives responses and notifications it does not know.
    #[test]
    fn unknown_server_frames_are_recognised() {
        let teleport = || FutureRequest::Teleport { path: "a".into() };
        let resp = serialize(&FutureServerFrame::Response { id: 5, resp: teleport() }).unwrap();
        assert!(deserialize::<ServerFrame>(&resp).is_err());
        assert!(matches!(deserialize::<ServerFrameHead>(&resp).unwrap(), ServerFrameHead::Response { id: 5 }));
        let notify = serialize(&FutureServerFrame::Notify(teleport())).unwrap();
        assert!(deserialize::<ServerFrame>(&notify).is_err());
        assert!(matches!(deserialize::<ServerFrameHead>(&notify).unwrap(), ServerFrameHead::Notify(_)));
        let gossip = serialize(&FutureServerFrame::Gossip(1)).unwrap();
        assert!(deserialize::<ServerFrameHead>(&gossip).is_err());
    }

    #[test]
    fn unknown_error_kind_is_io() {
        #[derive(Serialize)]
        enum FutureErrorKind {
            QuotaExceeded,
        }
        #[derive(Serialize)]
        enum FutureResponse {
            Error { kind: FutureErrorKind, message: String },
        }
        let bytes = serialize(&FutureResponse::Error { kind: FutureErrorKind::QuotaExceeded, message: "m".into() }).unwrap();
        match deserialize::<Response>(&bytes).unwrap() {
            Response::Error { kind, message } => assert_eq!((kind, message.as_str()), (ErrorKind::Io, "m")),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn samples_attr() -> (Attr, Version) {
        let t = |secs| Timestamp { secs, nanos: 500 };
        let version = Version { ino: 42, size: 1000, mtime: t(1_700_000_000) };
        let attr = Attr {
            kind: FileKind::File,
            size: 1000,
            perm: 0o644,
            nlink: 1,
            atime: t(1_700_000_001),
            mtime: t(1_700_000_000),
            ctime: t(1_700_000_002),
            version,
        };
        (attr, version)
    }

    /// One sample of every message, request, response and notification.
    /// `covers_*` fail to compile when a variant is added without a sample.
    fn wire_samples() -> Vec<(String, Vec<u8>)> {
        let (attr, version) = samples_attr();
        let p = || "dir/file.txt".to_string();
        let requests = vec![
            Request::Ping,
            Request::Stat { path: p() },
            Request::ReadDir { path: "dir".into(), cursor: Some("b".into()), limit: 100 },
            Request::Read { path: p(), offset: 4096, len: 8192, expect: Some(version) },
            Request::ReadLink { path: p() },
            Request::StatFs,
            Request::AcquireLease { path: p() },
            Request::ReleaseLease { lease: 3 },
            Request::Create { path: p(), perm: 0o644, exclusive: true, mtime: None },
            Request::BeginUpload { path: p(), base: Some(version), lease: Some(3), perm: 0o600, mode: UploadMode::Full },
            Request::BeginUpload { path: p(), base: None, lease: None, perm: 0o600, mode: UploadMode::Patch { keep: 512 } },
            Request::UploadChunk { upload: 9, offset: 0, data: b"abc".to_vec() },
            Request::CommitUpload { upload: 9, size: 3, mtime: Some(version.mtime), force: false },
            Request::AbortUpload { upload: 9 },
            Request::Truncate { path: p(), size: 10, lease: None, expect: None },
            Request::SetAttr { path: p(), perm: Some(0o755), atime: None, mtime: Some(version.mtime), expect: None },
            Request::Mkdir { path: "dir".into(), perm: 0o755 },
            Request::Unlink { path: p(), base: Some(version) },
            Request::Rmdir { path: "dir".into() },
            Request::Rename { from: p(), to: "other.txt".into(), noreplace: true, replace: None },
            Request::Symlink { path: "link".into(), target: "../x".into() },
            Request::Rename { from: p(), to: "other.txt".into(), noreplace: true, replace: Some(version) },
            Request::SetAttr { path: p(), perm: None, atime: None, mtime: Some(version.mtime), expect: Some(version) },
            Request::Truncate { path: p(), size: 10, lease: None, expect: Some(version) },
            Request::MakeNode { path: "pipe".into(), kind: FileKind::Fifo, perm: 0o600 },
            Request::Link { from: p(), to: "other.txt".into() },
            Request::GetXattrs { path: p() },
            Request::SetXattr { path: p(), name: "user.tag".into(), value: Some(b"\xff".to_vec()) },
            Request::SetXattr { path: p(), name: "user.tag".into(), value: None },
            Request::Create { path: p(), perm: 0o644, exclusive: false, mtime: Some(version.mtime) },
        ];
        fn covers_request(r: &Request) {
            match r {
                Request::Ping
                | Request::Stat { .. }
                | Request::ReadDir { .. }
                | Request::Read { .. }
                | Request::ReadLink { .. }
                | Request::StatFs
                | Request::AcquireLease { .. }
                | Request::ReleaseLease { .. }
                | Request::Create { .. }
                | Request::BeginUpload { .. }
                | Request::UploadChunk { .. }
                | Request::CommitUpload { .. }
                | Request::AbortUpload { .. }
                | Request::Truncate { .. }
                | Request::SetAttr { .. }
                | Request::Mkdir { .. }
                | Request::Unlink { .. }
                | Request::Rmdir { .. }
                | Request::Rename { .. }
                | Request::Symlink { .. }
                | Request::MakeNode { .. }
                | Request::Link { .. }
                | Request::GetXattrs { .. }
                | Request::SetXattr { .. } => {}
            }
        }
        let dir = Attr { kind: FileKind::Dir, perm: 0o755, nlink: 2, ..attr.clone() };
        let link = Attr { kind: FileKind::Symlink, perm: 0o777, ..attr.clone() };
        let responses = vec![
            Response::Ok,
            Response::Pong { next_fingerprints: vec![crate::fingerprint(b"next")] },
            Response::Attr(attr.clone()),
            Response::Entries {
                entries: vec![
                    DirEntry { name: "a".into(), attr: dir, link: None, no_xattrs: false },
                    DirEntry { name: "b".into(), attr: link.clone(), link: None, no_xattrs: false },
                ],
                next: Some("b".into()),
            },
            Response::Data(b"abc".to_vec()),
            Response::Link("../x".into()),
            Response::StatFs(StatFs { blocks: 100, bfree: 50, bavail: 40, files: 10, ffree: 5, bsize: 4096, namelen: 255 }),
            Response::Lease { lease: 3, attr: attr.clone() },
            Response::Upload(9),
            Response::Conflict { current: Some(attr.clone()) },
            Response::Conflict { current: None },
            Response::Error { kind: ErrorKind::Locked, message: "in use".into() },
            Response::Entries { entries: vec![DirEntry { name: "b".into(), attr: link, link: Some("../x".into()), no_xattrs: true }], next: None },
            Response::Xattrs { attr: attr.clone(), xattrs: vec![Xattr { name: "user.tag".into(), value: b"\xff".to_vec() }] },
            Response::Attr(Attr { kind: FileKind::Fifo, ..attr.clone() }),
            Response::Attr(Attr { kind: FileKind::Socket, ..attr.clone() }),
            Response::Attr(Attr { kind: FileKind::CharDevice, ..attr.clone() }),
            Response::Attr(Attr { kind: FileKind::BlockDevice, ..attr.clone() }),
        ];
        fn covers_response(r: &Response) {
            match r {
                Response::Ok
                | Response::Pong { .. }
                | Response::Attr(_)
                | Response::Entries { .. }
                | Response::Data(_)
                | Response::Link(_)
                | Response::StatFs(_)
                | Response::Lease { .. }
                | Response::Upload(_)
                | Response::Conflict { .. }
                | Response::Error { .. }
                | Response::Xattrs { .. } => {}
            }
        }
        let errors = [
            ErrorKind::NotFound,
            ErrorKind::Exists,
            ErrorKind::NotDir,
            ErrorKind::IsDir,
            ErrorKind::NotEmpty,
            ErrorKind::PermissionDenied,
            ErrorKind::Locked,
            ErrorKind::ReadOnly,
            ErrorKind::InvalidPath,
            ErrorKind::InvalidArgument,
            ErrorKind::Unauthorized,
            ErrorKind::Stale,
            ErrorKind::NoSpace,
            ErrorKind::CrossDevice,
            ErrorKind::Protocol,
            ErrorKind::Busy,
            ErrorKind::Io,
            ErrorKind::Unsupported,
        ];
        fn covers_error(e: ErrorKind) {
            match e {
                ErrorKind::NotFound
                | ErrorKind::Exists
                | ErrorKind::NotDir
                | ErrorKind::IsDir
                | ErrorKind::NotEmpty
                | ErrorKind::PermissionDenied
                | ErrorKind::Locked
                | ErrorKind::ReadOnly
                | ErrorKind::InvalidPath
                | ErrorKind::InvalidArgument
                | ErrorKind::Unauthorized
                | ErrorKind::Stale
                | ErrorKind::NoSpace
                | ErrorKind::CrossDevice
                | ErrorKind::Protocol
                | ErrorKind::Busy
                | ErrorKind::Io
                | ErrorKind::Unsupported => {}
            }
        }
        let notifications = vec![Notification::Changed { paths: vec![p(), "dir".into()] }, Notification::Overflow];
        fn covers_notification(n: &Notification) {
            match n {
                Notification::Changed { .. } | Notification::Overflow => {}
            }
        }
        let hello = Hello {
            share: "docs".into(),
            client_id: "c0ffee".into(),
            client_name: "laptop".into(),
            software: "rosefs 0.1.0".into(),
            compression: true,
            features: vec![features::NOTIFY.into()],
            nonce: vec![0xc1; crate::auth::NONCE_LEN],
            encryption: None,
        };
        let hello_token = Hello {
            encryption: Some(EncryptionOffer {
                group: crate::seal::GROUP_X25519.into(),
                public: vec![0xe1; 32],
                ciphers: crate::seal::CIPHERS.iter().map(|c| c.to_string()).collect(),
            }),
            ..hello.clone()
        };
        let welcome = Welcome {
            server_name: "nas".into(),
            software: "rosefsd 0.1.0".into(),
            session_id: 12,
            access: Access::ReadWrite,
            lease_timeout_secs: 60,
            next_fingerprints: vec![],
            compression: Compression::Metadata,
            features: vec![features::NOTIFY.into()],
            limits: Limits::default(),
            server_proof: vec![0x5e; 32],
        };

        let enc = |v: &dyn erased::Ser| v.bytes();
        let mut out: Vec<(String, Vec<u8>)> = vec![
            ("hello".into(), enc(&hello)),
            ("server_hello.welcome".into(), enc(&ServerHello::Welcome(welcome))),
            ("server_hello.rejected".into(), enc(&ServerHello::Rejected { kind: ErrorKind::Unauthorized, message: "no".into() })),
            ("challenge.token".into(), enc(&Challenge::Token { nonce: vec![0x5c; crate::auth::NONCE_LEN], encryption: None })),
            ("challenge.rejected".into(), enc(&Challenge::Rejected { kind: ErrorKind::Busy, message: "later".into() })),
            ("auth.token".into(), enc(&Auth::Token { proof: vec![0xa0; 16] })),
            ("hello.token_encryption".into(), enc(&hello_token)),
            (
                "challenge.token_encryption".into(),
                enc(&Challenge::Token {
                    nonce: vec![0x5c; crate::auth::NONCE_LEN],
                    encryption: Some(EncryptionChoice {
                        group: crate::seal::GROUP_X25519.into(),
                        public: vec![0xe5; 32],
                        cipher: crate::seal::AES_256_GCM.into(),
                    }),
                }),
            ),
        ];
        fn covers_handshake(c: &Challenge, a: &Auth) {
            match c {
                Challenge::Token { .. } | Challenge::Rejected { .. } => {}
            }
            match a {
                Auth::Token { .. } => {}
            }
        }
        covers_handshake(&Challenge::Token { nonce: vec![], encryption: None }, &Auth::Token { proof: vec![] });
        for (i, r) in requests.into_iter().enumerate() {
            covers_request(&r);
            out.push((format!("client_frame.{i}"), enc(&ClientFrame { id: i as u64 + 1, req: r })));
        }
        for (i, r) in responses.into_iter().enumerate() {
            covers_response(&r);
            out.push((format!("server_frame.response.{i}"), enc(&ServerFrame::Response { id: i as u64 + 1, resp: r })));
        }
        for (i, n) in notifications.into_iter().enumerate() {
            covers_notification(&n);
            out.push((format!("server_frame.notify.{i}"), enc(&ServerFrame::Notify(n))));
        }
        for e in errors {
            covers_error(e);
            out.push((format!("error_kind.{e:?}"), enc(&e)));
        }
        for c in [Compression::Off, Compression::Metadata, Compression::All] {
            out.push((format!("compression.{c}"), enc(&c)));
        }
        for a in [Access::ReadOnly, Access::ReadWrite] {
            out.push((format!("access.{a:?}"), enc(&a)));
        }
        out
    }

    mod erased {
        pub trait Ser {
            fn bytes(&self) -> Vec<u8>;
        }
        impl<T: serde::Serialize> Ser for T {
            fn bytes(&self) -> Vec<u8> {
                crate::frame::serialize(self).unwrap()
            }
        }
    }

    /// Parse a line of `tests/wire-v1.txt`: rmpv's text rendering is JSON
    /// apart from `nil` (no sample string contains that word).
    fn parse_sample(text: &str) -> serde_json::Value {
        serde_json::from_str(&text.replace("nil", "null")).unwrap()
    }

    /// `new` encodes everything `old` did: same values, maybe more fields.
    fn extends(old: &serde_json::Value, new: &serde_json::Value) -> bool {
        use serde_json::Value::*;
        match (old, new) {
            (Object(o), Object(n)) => o.iter().all(|(k, v)| n.get(k).is_some_and(|nv| extends(v, nv))),
            (Array(o), Array(n)) => o.len() == n.len() && o.iter().zip(n).all(|(a, b)| extends(a, b)),
            (o, n) => o == n,
        }
    }

    fn decodes(name: &str, bytes: &[u8]) -> bool {
        match name.split('.').next().unwrap() {
            "hello" => deserialize::<Hello>(bytes).is_ok(),
            "server_hello" => deserialize::<ServerHello>(bytes).is_ok(),
            "challenge" => deserialize::<Challenge>(bytes).is_ok(),
            "auth" => deserialize::<Auth>(bytes).is_ok(),
            "client_frame" => deserialize::<ClientFrame>(bytes).is_ok(),
            "server_frame" => deserialize::<ServerFrame>(bytes).is_ok(),
            "error_kind" => deserialize::<ErrorKind>(bytes).is_ok(),
            "compression" => deserialize::<Compression>(bytes).is_ok(),
            "access" => deserialize::<Access>(bytes).is_ok(),
            other => panic!("unknown sample kind {other}"),
        }
    }

    /// The wire format of protocol version 1, recorded in
    /// `tests/wire-v1.txt` (append-only). Checks that
    /// - every recorded message still decodes with today's types, and
    /// - today's encoding of each sample extends the recorded one: fields may
    ///   be added, none may disappear or change.
    ///
    /// A failure means a change breaks released peers: it needs protocol 2.
    /// New samples (new requests, responses, ...) are appended with
    /// `ROSEFS_BLESS_WIRE=1 cargo test -p rosefs-proto`; existing lines are
    /// never rewritten.
    #[test]
    fn wire_format_v1() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/wire-v1.txt");
        let recorded = std::fs::read_to_string(&path).unwrap_or_default();
        let recorded: Vec<(&str, &str)> = recorded
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| l.split_once(" = ").expect("`name = value` lines"))
            .collect();
        let samples = wire_samples();

        let mut broken = Vec::new();
        for (name, text) in &recorded {
            let old = parse_sample(text);
            let bytes = serialize(&old).unwrap();
            if !decodes(name, &bytes) {
                broken.push(format!("{name}: the recorded message no longer decodes"));
            }
            match samples.iter().find(|(n, _)| n == name) {
                Some((_, now)) => {
                    let now = rmpv::decode::read_value(&mut now.as_slice()).unwrap().to_string();
                    if !extends(&old, &parse_sample(&now)) {
                        broken.push(format!("{name}: encoding changed\n  recorded: {text}\n  now:      {now}"));
                    }
                }
                None => broken.push(format!("{name}: sample removed")),
            }
        }
        assert!(broken.is_empty(), "incompatible change of the v1 wire format:\n{}", broken.join("\n"));

        let new: Vec<String> = samples
            .iter()
            .filter(|(name, _)| !recorded.iter().any(|(r, _)| r == name))
            .map(|(name, bytes)| format!("{name} = {}\n", rmpv::decode::read_value(&mut bytes.as_slice()).unwrap()))
            .collect();
        if new.is_empty() {
            return;
        }
        if std::env::var_os("ROSEFS_BLESS_WIRE").is_none() {
            panic!("samples missing from {}; append them with ROSEFS_BLESS_WIRE=1:\n{}", path.display(), new.concat());
        }
        let mut file = std::fs::read_to_string(&path).unwrap_or_else(|_| {
            "# RoseFS protocol v1 wire samples (MessagePack rendered as text), checked by\n\
             # `wire_format_v1` in src/msg.rs. Append-only: never edit or remove a line.\n"
                .into()
        });
        file.push_str(&new.concat());
        std::fs::write(&path, file).unwrap();
    }

    #[test]
    fn sample_parser_roundtrips() {
        for (name, bytes) in wire_samples() {
            let text = rmpv::decode::read_value(&mut bytes.as_slice()).unwrap().to_string();
            assert!(decodes(&name, &serialize(&parse_sample(&text)).unwrap()), "{name}");
        }
    }

    /// Timestamps come from the other side: none may cause a panic.
    #[test]
    fn any_timestamp_can_be_converted() {
        for secs in [i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX] {
            for nanos in [0, 1, 999_999_999, 1_000_000_000, u32::MAX] {
                let t = Timestamp { secs, nanos };
                let back = Timestamp::from_system_time(t.to_system_time());
                assert!(back.is_valid());
                if t.is_valid() && secs > i64::MIN + 1 {
                    assert_eq!(back, t);
                }
            }
        }
    }
}
