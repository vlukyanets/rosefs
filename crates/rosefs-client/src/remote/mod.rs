//! Connection to `rosefsd` and typed request helpers.
//!
//! The transport runs on a small tokio runtime: one task writes frames, one
//! reads responses and dispatches them by request id (the protocol is
//! multiplexed), and pushes server [`Notification`]s to a channel. Callers
//! are plain threads: [`Remote::call`] sends a request and blocks on its own
//! reply channel, so any number of FUSE worker threads share one connection,
//! and large transfers keep several chunks in flight.
//!
//! [`Remote`] owns at most one live [`Connection`]. Any transport error or
//! timeout kills it and every call returns [`RemoteError::Offline`] until the
//! background loop in [`crate::sync`] reconnects. A `generation` counter
//! increases with each new connection so that leases from an older session
//! are recognised as void (the server releases them when the session ends).

mod connection;
mod error;
mod tls;
mod transfer;

use std::{io, sync::{Arc, Mutex, RwLock, mpsc, atomic::{AtomicU64, Ordering}}, time::{Duration, Instant}};

use rosefs_proto::{
    Access, Attr, DirEntry, ErrorKind, FileKind, LeaseId, MAX_DIR_PAGE, Notification, Request, Response, StatFs,
    Timestamp, Version, Welcome, is_shared_xattr, path::valid_name,
};

use crate::{cache::XattrList, flow::Flow, config::{Encryption, MountSpec, SshOptions}};

pub use connection::Connection;
pub use error::{ConnectError, RResult, RemoteError};
pub use tls::{TrustVerifier, probe_fingerprint};
use tls::learn_announced;
pub use transfer::{TransferStats, UploadPlan};

/// Most memory for the listing of one directory, enough for some million files.
const MAX_LISTING: usize = 512 << 20;

/// Connection parameters derived from a [`MountSpec`].
#[derive(Clone)]
pub struct Target {
    pub address: String,
    pub host: String,
    pub share: String,
    pub token: String,
    pub encryption: Encryption,
    pub ssh: SshOptions,
    pub fingerprints: Vec<String>,
    pub revoked_fingerprints: Vec<String>,
    pub ca_file: Option<std::path::PathBuf>,
    pub known_servers: std::path::PathBuf,
    pub accept_rotation: bool,
    pub client_id: String,
    pub client_name: String,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub compression: bool,
}

impl Target {
    pub fn from_spec(spec: &MountSpec, client_id: String) -> Self {
        Target {
            address: spec.address(),
            host: spec.host.clone(),
            share: spec.share.clone(),
            token: spec.token.clone(),
            encryption: spec.encryption,
            ssh: spec.ssh.clone(),
            fingerprints: spec.fingerprints.clone(),
            revoked_fingerprints: spec.revoked_fingerprints.clone(),
            ca_file: spec.ca_file.clone(),
            known_servers: spec.known_servers.clone(),
            accept_rotation: spec.accept_rotation,
            client_id,
            client_name: spec.client_name.clone(),
            connect_timeout: spec.connect_timeout,
            io_timeout: spec.io_timeout,
            compression: spec.compression,
        }
    }
}

/// What `rosefs status` shows about the current connection.
pub struct SessionInfo {
    /// Negotiated protocol version.
    pub protocol: u16,
    pub welcome: Welcome,
    /// Cipher of a token-encrypted connection.
    pub cipher: Option<&'static str>,
    /// When the connection was established.
    pub since: Instant,
}

pub struct Remote {
    pub target: Target,
    conn: RwLock<Option<Arc<Connection>>>,
    generation: AtomicU64,
    access: Mutex<Option<Access>>,
    ping_interval: Mutex<Duration>,
    notify: Mutex<Option<mpsc::Sender<Notification>>>,
    since: Mutex<Option<Instant>>,
    /// File data under way to and from the server. Outlives the connection:
    /// the next one is likely to be as fast.
    up: Flow,
    down: Flow,
    pub stats: Mutex<TransferStats>,
}

impl Remote {
    pub fn new(target: Target) -> Self {
        Remote {
            up: Flow::new(target.io_timeout),
            down: Flow::new(target.io_timeout),
            target,
            conn: RwLock::new(None),
            generation: AtomicU64::new(0),
            access: Mutex::new(None),
            ping_interval: Mutex::new(Duration::from_secs(20)),
            notify: Mutex::new(None),
            since: Mutex::new(None),
            stats: Mutex::default(),
        }
    }

    /// Where server notifications of future connections are delivered.
    pub fn set_notify_sink(&self, tx: mpsc::Sender<Notification>) {
        *self.notify.lock().unwrap() = Some(tx);
    }

    fn live(&self) -> Option<Arc<Connection>> {
        let c = self.conn.read().unwrap().as_ref().cloned()?;
        if c.is_alive() {
            return Some(c);
        }
        // The reader/writer task ended (server closed, network error).
        self.lost(&c, &io::Error::new(io::ErrorKind::ConnectionAborted, "connection closed"));
        None
    }

    pub fn is_online(&self) -> bool {
        self.live().is_some()
    }

    /// The server pushes change notifications on the current connection.
    pub fn notifications_active(&self) -> bool {
        self.live().is_some_and(|c| c.welcome.notifications())
    }

    /// The current connection, if any.
    pub fn session_info(&self) -> Option<SessionInfo> {
        let c = self.live()?;
        Some(SessionInfo {
            protocol: c.protocol,
            welcome: c.welcome.clone(),
            cipher: c.cipher,
            since: (*self.since.lock().unwrap())?,
        })
    }

    fn dir_page(&self) -> u32 {
        let server = self.live().map_or(MAX_DIR_PAGE, |c| c.welcome.limits.max_dir_page);
        MAX_DIR_PAGE.min(server).max(1)
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    pub fn access(&self) -> Option<Access> {
        *self.access.lock().unwrap()
    }

    pub fn ping_interval(&self) -> Duration {
        *self.ping_interval.lock().unwrap()
    }

    pub fn connect(&self) -> Result<Connection, ConnectError> {
        self.connect_within(Duration::MAX)
    }

    pub fn connect_within(&self, limit: Duration) -> Result<Connection, ConnectError> {
        Connection::connect_within(&self.target, self.notify.lock().unwrap().clone(), limit)
    }

    /// End the live connection; requests under way fail.
    pub fn disconnect(&self) {
        if let Some(c) = self.live() {
            c.kill();
        }
    }

    /// Make `conn` the live connection. Returns the new generation.
    pub fn install(&self, conn: Connection) -> u64 {
        *self.access.lock().unwrap() = Some(conn.welcome.access);
        *self.ping_interval.lock().unwrap() = Duration::from_secs((conn.welcome.lease_timeout_secs / 3).max(1));
        *self.since.lock().unwrap() = Some(Instant::now());
        *self.conn.write().unwrap() = Some(Arc::new(conn));
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Drop the connection (it broke or timed out).
    fn lost(&self, c: &Arc<Connection>, e: &io::Error) {
        let mut g = self.conn.write().unwrap();
        if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, c)) {
            tracing::warn!("connection to {} lost: {e}; switching to offline mode", self.target.address);
            c.kill();
            *g = None;
        }
    }

    fn map(resp: Response) -> RResult<Response> {
        match resp {
            Response::Error { kind, message } => Err(RemoteError::Server(kind, message)),
            Response::Conflict { current } => Err(RemoteError::Conflict(current)),
            r => Ok(r),
        }
    }

    pub fn call(&self, req: Request) -> RResult<Response> {
        self.call_on(&self.live().ok_or(RemoteError::Offline)?, req)
    }

    /// Send a request on connection `c` and wait for the answer.
    fn call_on(&self, c: &Arc<Connection>, req: Request) -> RResult<Response> {
        self.call_with_work(c, req, 0)
    }

    fn unexpected<T>(r: Response) -> RResult<T> {
        Err(RemoteError::Server(ErrorKind::Protocol, format!("unexpected response {r:?}")))
    }

    fn attr(&self, req: Request) -> RResult<Attr> {
        match self.call(req)? {
            Response::Attr(a) => Ok(a),
            r => Self::unexpected(r),
        }
    }

    fn ok(&self, req: Request) -> RResult<()> {
        match self.call(req)? {
            Response::Ok => Ok(()),
            r => Self::unexpected(r),
        }
    }

    /// Keep-alive; also records certificates announced for rotation.
    pub fn ping(&self) -> RResult<()> {
        match self.call(Request::Ping)? {
            Response::Pong { next_fingerprints } => {
                if self.target.encryption == Encryption::Tls && self.target.accept_rotation {
                    learn_announced(&self.target, &next_fingerprints);
                }
                Ok(())
            }
            r => Self::unexpected(r),
        }
    }

    pub fn stat(&self, path: &str) -> RResult<Attr> {
        self.attr(Request::Stat { path: path.into() })
    }

    /// The complete listing, fetched page by page.
    pub fn read_dir(&self, path: &str) -> RResult<Vec<DirEntry>> {
        self.read_dir_within(path, MAX_LISTING)
    }

    /// Fails if the listing takes more than `max` bytes of memory.
    pub fn read_dir_within(&self, path: &str, max: usize) -> RResult<Vec<DirEntry>> {
        let invalid = |message: String| Err(RemoteError::Server(ErrorKind::Protocol, message));
        let mut size = 0;
        let mut all = Vec::new();
        let mut cursor = None;
        let limit = self.dir_page();
        loop {
            match self.call(Request::ReadDir { path: path.into(), cursor: cursor.take(), limit })? {
                Response::Entries { entries, next } => {
                    // They become paths in our cache.
                    if let Some(e) = entries.iter().find(|e| !valid_name(&e.name)) {
                        return invalid(format!("the server sent an invalid file name: {:?}", e.name));
                    }
                    size += entries.iter().map(|e| size_of::<DirEntry>() + e.name.len() + e.link.as_ref().map_or(0, String::len)).sum::<usize>();
                    if size > max {
                        return invalid(format!("the listing of {path:?} is too large"));
                    }
                    if entries.is_empty() && next.is_some() {
                        return invalid("the server sent an empty part of a listing".into());
                    }
                    all.extend(entries);
                    match next {
                        Some(n) => cursor = Some(n),
                        None => return Ok(all),
                    }
                }
                r => return Self::unexpected(r),
            }
        }
    }

    pub fn read_link(&self, path: &str) -> RResult<String> {
        match self.call(Request::ReadLink { path: path.into() })? {
            Response::Link(l) => Ok(l),
            r => Self::unexpected(r),
        }
    }

    pub fn statfs(&self) -> RResult<StatFs> {
        match self.call(Request::StatFs)? {
            Response::StatFs(s) => Ok(s),
            r => Self::unexpected(r),
        }
    }

    pub fn acquire_lease(&self, path: &str) -> RResult<(LeaseId, Attr)> {
        match self.call(Request::AcquireLease { path: path.into() })? {
            Response::Lease { lease, attr } => Ok((lease, attr)),
            r => Self::unexpected(r),
        }
    }

    pub fn release_lease(&self, lease: LeaseId) -> RResult<()> {
        self.ok(Request::ReleaseLease { lease })
    }

    /// If the file is new, it gets `mtime` (not from an older server).
    pub fn create(&self, path: &str, perm: u16, exclusive: bool, mtime: Timestamp) -> RResult<Attr> {
        self.attr(Request::Create { path: path.into(), perm, exclusive, mtime: Some(mtime) })
    }

    /// With `expect`, fails with `Conflict` if the file is not that version;
    /// an older server does not check that. The same goes for `set_attr`.
    pub fn truncate(&self, path: &str, size: u64, lease: Option<LeaseId>, expect: Option<Version>) -> RResult<Attr> {
        self.attr(Request::Truncate { path: path.into(), size, lease, expect })
    }

    pub fn set_attr(
        &self,
        path: &str,
        perm: Option<u16>,
        atime: Option<Timestamp>,
        mtime: Option<Timestamp>,
        expect: Option<Version>,
    ) -> RResult<Attr> {
        self.attr(Request::SetAttr { path: path.into(), perm, atime, mtime, expect })
    }

    pub fn mkdir(&self, path: &str, perm: u16) -> RResult<Attr> {
        self.attr(Request::Mkdir { path: path.into(), perm })
    }

    pub fn unlink(&self, path: &str, base: Option<Version>) -> RResult<()> {
        self.ok(Request::Unlink { path: path.into(), base })
    }

    pub fn rmdir(&self, path: &str) -> RResult<()> {
        self.ok(Request::Rmdir { path: path.into() })
    }

    pub fn rename(&self, from: &str, to: &str, noreplace: bool) -> RResult<Attr> {
        self.attr(Request::Rename { from: from.into(), to: to.into(), noreplace, replace: None })
    }

    /// Rename `from` over version `replaced` of `to`. Fails with `Exists` if
    /// `to` is another version, or if the server is too old to know this.
    pub fn rename_over(&self, from: &str, to: &str, replaced: Version) -> RResult<Attr> {
        self.attr(Request::Rename { from: from.into(), to: to.into(), noreplace: true, replace: Some(replaced) })
    }

    pub fn symlink(&self, path: &str, target: &str) -> RResult<Attr> {
        self.attr(Request::Symlink { path: path.into(), target: target.into() })
    }

    pub fn make_node(&self, path: &str, kind: FileKind, perm: u16) -> RResult<Attr> {
        self.attr(Request::MakeNode { path: path.into(), kind, perm })
    }

    pub fn link(&self, from: &str, to: &str) -> RResult<Attr> {
        self.attr(Request::Link { from: from.into(), to: to.into() })
    }

    pub fn xattrs(&self, path: &str) -> RResult<(Attr, XattrList)> {
        self.xattrs_after(Request::GetXattrs { path: path.into() })
    }

    /// Set or remove an extended attribute. Returns what the file has after.
    pub fn set_xattr(&self, path: &str, name: &str, value: Option<&[u8]>) -> RResult<(Attr, XattrList)> {
        self.xattrs_after(Request::SetXattr { path: path.into(), name: name.into(), value: value.map(<[u8]>::to_vec) })
    }

    fn xattrs_after(&self, req: Request) -> RResult<(Attr, XattrList)> {
        match self.call(req)? {
            // Whatever the server claims, it does not decide on `security.*`.
            Response::Xattrs { attr, xattrs } => {
                Ok((attr, xattrs.into_iter().filter(|x| is_shared_xattr(&x.name)).map(|x| (x.name, x.value)).collect()))
            }
            r => Self::unexpected(r),
        }
    }
}
