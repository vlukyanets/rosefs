//! One client connection after the login: multiplexed request dispatch.
//!
//! Tasks per connection:
//! - the *reader* ([`read_requests`]) decodes [`ClientFrame`]s and spawns one
//!   task per request; a semaphore bounds the requests in flight, so a slow
//!   or hostile client is throttled by TCP back-pressure;
//! - each request runs its filesystem work on the blocking pool and sends
//!   the response to the *writer* task, which owns the write half;
//! - optionally a *notifier* forwards share change notifications.

use std::{
    net::SocketAddr,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use rosefs_proto::{
    CHUNK_SIZE, ClientFrame, ClientFrameHead, Compression, ErrorKind, Limits, MAX_DIR_PAGE, Notification, Request, Response,
    ServerFrame, ServerHello, Welcome, features,
    frame::{Codec, deserialize, encode, read_body_async, unpack},
    seal::{self, Opener, Sealer},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sync::{OwnedSemaphorePermit, Semaphore, broadcast, mpsc},
    task::JoinHandle,
};

use crate::{
    config::Encryption,
    limits,
    login::{HANDSHAKE_TIMEOUT, Login, log_in},
    requests::Session,
    state::ServerState,
};

/// Bytes of answers of one session that are being prepared or waiting to be
/// sent. A client that does not read them has to wait for more.
const MAX_UNSENT: u32 = 32 << 20;
/// Largest request without file contents.
const MAX_REQUEST: usize = 256 << 10;
/// How often a session looks whether its token is still valid.
const TOKEN_CHECK_INTERVAL: Duration = Duration::from_secs(2);
/// A session ends if its token is still not valid after this time: who edits
/// the file may have emptied it only to write it anew.
const TOKEN_RECHECK: Duration = Duration::from_secs(1);
const SOFTWARE: &str = concat!("rosefsd ", env!("CARGO_PKG_VERSION"));

/// A frame for the client, with what it takes from [`MAX_UNSENT`] until it is sent.
type Outgoing = (ServerFrame, Option<OwnedSemaphorePermit>);

/// Serve one client until it is gone. `channel_binding`: see [`log_in`].
/// `slot` counts the connection until the client has logged in.
pub async fn serve_connection<S>(
    mut stream: S,
    peer: SocketAddr,
    state: Arc<ServerState>,
    channel_binding: Vec<u8>,
    slot: limits::Handshake,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(login) = log_in(&mut stream, peer, &state, &channel_binding).await else { return };
    let Login { hello, grant, server_proof, mut sealer, opener, slot: _session_slot } = login;
    let id = state.next_session.fetch_add(1, Ordering::Relaxed);
    let (share, access) = (grant.share.clone(), grant.access);
    tracing::info!(%peer, session = id, share = %share.name, token = %grant.name, client = %hello.client_name, software = %hello.software, ?access, "client connected");

    // Compression is per share; frames are length-padded on encrypted connections.
    let compression = if hello.compression { share.compression } else { Compression::Off };
    let pad = state.encryption() != Encryption::None;
    let wanted = hello.features.iter().any(|f| f == features::NOTIFY);
    let notifications = wanted.then(|| state.notifications(&share)).flatten();
    let common = features::CONTENTS.iter().filter(|f| hello.features.iter().any(|h| h == *f));
    let contents: Vec<String> = common.map(|f| f.to_string()).collect();
    let welcome = Welcome {
        server_name: state.name.clone(),
        software: SOFTWARE.into(),
        session_id: id,
        access,
        lease_timeout_secs: state.lease_timeout.as_secs(),
        next_fingerprints: state.next_fingerprints(),
        compression,
        features: notifications.iter().map(|_| features::NOTIFY.to_string()).chain(contents.iter().cloned()).collect(),
        limits: Limits { max_in_flight: state.max_in_flight as u32, ..Limits::default() },
        server_proof,
    };
    let sent = async {
        let frame = seal::maybe_seal(sealer.as_mut(), encode(&ServerHello::Welcome(welcome), Codec::PLAIN)?)?;
        write_steadily(&mut stream, &frame, HANDSHAKE_TIMEOUT).await
    };
    if let Err(e) = sent.await {
        return tracing::debug!(%peer, "sending welcome failed: {e}");
    }
    drop(slot);

    let holder = format!("{} ({})", hello.client_name, peer.ip());
    let (rd, wr) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel(state.max_in_flight * 2);
    let codec = move |frame: &ServerFrame| Codec { compress: compression.allows(frame.carries_content()), pad };
    let connection = Connection {
        peer,
        session: Arc::new(Session::new(id, share.clone(), access, holder, contents)),
        in_flight: Arc::new(Semaphore::new(state.max_in_flight)),
        unsent: Arc::new(Semaphore::new(MAX_UNSENT as usize)),
        answers: tx.clone(),
        state: state.clone(),
    };
    let writer = tokio::spawn(write_frames(id, wr, rx, sealer, codec, state.lease_timeout));
    let notifier = notifications.map(|n| forward_notifications(n, tx));
    let withdrawn = async {
        while state.still_grants(&grant.stored, &share.name, grant.token) || {
            tokio::time::sleep(TOKEN_RECHECK).await;
            state.still_grants(&grant.stored, &share.name, grant.token)
        } {
            tokio::time::sleep(TOKEN_CHECK_INTERVAL).await;
        }
        tracing::info!(%peer, session = id, token = %grant.name, "ending the session: the access of its token was changed or has expired");
    };
    tokio::select! {
        biased;
        _ = withdrawn => {}
        _ = connection.read_requests(rd, opener) => {}
    }

    // Nobody waits for the answers any more.
    connection.session.end();
    writer.abort();
    connection.unsent.close();
    // Let requests already running finish before tearing down session state,
    // so no lease or temp file acquired by them is leaked.
    let _ = connection.in_flight.acquire_many(state.max_in_flight as u32).await;
    if let Some(n) = notifier {
        n.abort();
    }
    connection.session.clean_up(&state);
    tracing::info!(%peer, session = id, "client disconnected");
}

struct Connection {
    peer: SocketAddr,
    state: Arc<ServerState>,
    session: Arc<Session>,
    /// Limits the requests being worked on.
    in_flight: Arc<Semaphore>,
    /// [`MAX_UNSENT`]
    unsent: Arc<Semaphore>,
    answers: mpsc::Sender<Outgoing>,
}

impl Connection {
    /// Start the work on every request until the client is gone, breaks the
    /// rules or is silent for too long.
    async fn read_requests(&self, mut rd: impl AsyncRead + Unpin, mut opener: Option<Opener>) {
        let (peer, session) = (self.peer, self.session.id);
        // Clients ping at a fraction of the lease timeout; silence for longer means a dead peer.
        let idle = self.state.lease_timeout * 2;
        loop {
            let read = async { seal::maybe_open(opener.as_mut(), read_body_async(&mut rd).await?) };
            let read = tokio::select! {
                biased;
                r = tokio::time::timeout(idle, read) => r,
                // The writer has given up.
                _ = self.answers.closed() => return,
            };
            let body = match read {
                Ok(Ok(b)) => b,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return,
                Ok(Err(e)) => return tracing::debug!(%peer, session, "read failed: {e}"),
                Err(_) => return tracing::info!(%peer, session, "idle timeout"),
            };
            let frame = match decode_request(&body) {
                Ok(f) => f,
                Err(Some(head)) => {
                    // A request from a newer client: refuse it, keep the session.
                    let resp = Response::Error { kind: ErrorKind::Unsupported, message: "request not supported by this server".into() };
                    if self.answers.send((ServerFrame::Response { id: head.id, resp }, None)).await.is_err() {
                        return;
                    }
                    continue;
                }
                Err(None) => return tracing::debug!(%peer, session, "undecodable frame"),
            };
            self.state.leases.renew_session(session);
            let Ok(permit) = self.in_flight.clone().acquire_owned().await else { return };
            tokio::spawn(answer(self.state.clone(), self.session.clone(), frame, self.unsent.clone(), self.answers.clone(), permit));
        }
    }
}

/// Work on one request; `_in_flight` counts it.
async fn answer(
    state: Arc<ServerState>,
    session: Arc<Session>,
    ClientFrame { id, req }: ClientFrame,
    unsent: Arc<Semaphore>,
    answers: mpsc::Sender<Outgoing>,
    _in_flight: OwnedSemaphorePermit,
) {
    let size = match answer_size(&req) {
        0 => None,
        n => match unsent.acquire_many_owned(n).await {
            Ok(p) => Some(p),
            // The session is over.
            Err(_) => return,
        },
    };
    let resp = tokio::task::spawn_blocking(move || session.handle(&state, req))
        .await
        .unwrap_or_else(|e| Response::Error { kind: ErrorKind::Io, message: format!("internal error: {e}") });
    let _ = answers.send((ServerFrame::Response { id, resp }, size)).await;
}

/// The writer: sends frames in the order they come in (sealed frames are numbered).
async fn write_frames<W: AsyncWrite + Unpin>(
    session: u64,
    mut wr: W,
    mut frames: mpsc::Receiver<Outgoing>,
    mut sealer: Option<Sealer>,
    codec: impl Fn(&ServerFrame) -> Codec,
    patience: Duration,
) {
    while let Some((frame, _unsent)) = frames.recv().await {
        let codec = codec(&frame);
        let sent = async {
            let buf = seal::maybe_seal(sealer.as_mut(), encode_frame(frame, codec)?)?;
            write_steadily(&mut wr, &buf, patience).await
        };
        if let Err(e) = sent.await {
            tracing::debug!(session, "write failed: {e}");
            break;
        }
    }
}

fn forward_notifications(mut from: broadcast::Receiver<Notification>, to: mpsc::Sender<Outgoing>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let n = match from.recv().await {
                Ok(n) => n,
                Err(broadcast::error::RecvError::Lagged(_)) => Notification::Overflow,
                Err(broadcast::error::RecvError::Closed) => break,
            };
            if to.send((ServerFrame::Notify(n), None)).await.is_err() {
                break;
            }
        }
    })
}

/// Write `buf`. The receiver may be slow, but not stop reading for `patience`.
async fn write_steadily<W: AsyncWrite + Unpin>(w: &mut W, mut buf: &[u8], patience: Duration) -> std::io::Result<()> {
    let stuck = |_| std::io::Error::new(std::io::ErrorKind::TimedOut, "the client does not read");
    while !buf.is_empty() {
        match tokio::time::timeout(patience, w.write(buf)).await.map_err(stuck)?? {
            0 => return Err(std::io::ErrorKind::WriteZero.into()),
            n => buf = &buf[n..],
        }
    }
    tokio::time::timeout(patience, w.flush()).await.map_err(stuck)?
}

/// Encode `frame`. One that is too large must not end the session.
fn encode_frame(frame: ServerFrame, codec: Codec) -> std::io::Result<Vec<u8>> {
    encode(&frame, codec).or_else(|e| {
        tracing::error!("cannot send an answer or notification: {e}");
        let instead = match frame {
            ServerFrame::Notify(_) => ServerFrame::Notify(Notification::Overflow),
            ServerFrame::Response { id, .. } => {
                ServerFrame::Response { id, resp: Response::Error { kind: ErrorKind::InvalidArgument, message: format!("answer: {e}") } }
            }
        };
        encode(&instead, codec)
    })
}

/// About how many bytes the answer to `req` takes; 0 if that is not much.
fn answer_size(req: &Request) -> u32 {
    match req {
        Request::Read { len, .. } => (*len).min(CHUNK_SIZE),
        // Attributes and an average name.
        Request::ReadDir { limit, .. } => (*limit).min(MAX_DIR_PAGE) * 256,
        Request::GetXattrs { .. } | Request::SetXattr { .. } => 1 << 20,
        _ => 0,
    }
}

/// A request, or (`Err(Some)`) the id of a request this server does not know,
/// or (`Err(None)`) garbage.
fn decode_request(body: &[u8]) -> Result<ClientFrame, Option<ClientFrameHead>> {
    let payload = unpack(body).map_err(|_| None)?;
    let frame: ClientFrame = deserialize(&payload).map_err(|_| deserialize::<ClientFrameHead>(&payload).ok())?;
    // It may have been a few bytes on the way, and requests wait in memory.
    if payload.len() > MAX_REQUEST && !matches!(frame.req, Request::UploadChunk { .. }) {
        return Err(Some(ClientFrameHead { id: frame.id }));
    }
    Ok(frame)
}
