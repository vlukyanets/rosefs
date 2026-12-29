//! Why a request or a connection failed.

use std::io;

use rosefs_proto::{Attr, ErrorKind};

#[derive(Debug, Clone)]
pub enum RemoteError {
    /// No connection, or it broke during the call.
    Offline,
    Server(ErrorKind, String),
    /// Optimistic concurrency check failed; carries the server's current state.
    Conflict(Option<Attr>),
}

impl RemoteError {
    pub fn errno(&self) -> i32 {
        match self {
            RemoteError::Offline => libc::EIO,
            RemoteError::Server(k, _) => k.errno(),
            RemoteError::Conflict(_) => libc::EIO,
        }
    }

    pub fn kind(&self) -> Option<ErrorKind> {
        match self {
            RemoteError::Server(k, _) => Some(*k),
            _ => None,
        }
    }
}

impl std::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RemoteError::Offline => write!(f, "server unreachable"),
            RemoteError::Server(k, m) => write!(f, "{k}: {m}"),
            RemoteError::Conflict(_) => write!(f, "conflict with a newer server version"),
        }
    }
}

pub type RResult<T> = Result<T, RemoteError>;

#[derive(Debug)]
pub enum ConnectError {
    Network(io::Error),
    /// The server refused us (bad token, unknown share, protocol mismatch).
    Rejected(ErrorKind, String),
    /// The server accepted us but could not prove that it knows the token:
    /// it is not the server the token belongs to.
    Impostor,
    /// The host key of the SSH server has changed or is refused.
    SshHostKey(String),
    /// The SSH server did not let us in. Not to be tried again soon: SSH
    /// servers block machines from which too many logins fail.
    SshLogin(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Network(e) => write!(f, "{e}"),
            ConnectError::Rejected(k, m) => write!(f, "rejected by server ({k}): {m}"),
            ConnectError::SshHostKey(m) | ConnectError::SshLogin(m) => write!(f, "{m}"),
            ConnectError::Impostor => write!(
                f,
                "the server did not prove that it knows the token: it is not the server the token belongs to (impostor or man in the middle?)"
            ),
        }
    }
}

impl From<io::Error> for ConnectError {
    fn from(e: io::Error) -> Self {
        ConnectError::Network(e)
    }
}

pub(super) fn io_local(e: io::Error) -> RemoteError {
    RemoteError::Server(ErrorKind::Io, format!("local cache: {e}"))
}
