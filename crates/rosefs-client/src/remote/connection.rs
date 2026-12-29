//! One connection: the login, then multiplexed requests.

use std::{
    collections::HashMap, io, time::Duration,
    net::{TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex, OnceLock, mpsc, atomic::{AtomicBool, AtomicU64, Ordering}},
};

use rosefs_proto::{
    Auth, Challenge, ClientFrame, Compression, EncryptionOffer, ErrorKind, Hello, Notification, Request,
    Response, ServerFrame, ServerFrameHead, ServerHello, Welcome, auth, features,
    frame::{self, Codec, decode, deserialize, encode, read_body_async, unpack, write_frame_async},
    preamble::{self, Versions},
    seal::{self, KeyShare, Opener, Sealer},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{config::Encryption, ssh, trust::KnownServers};
use super::{Target, error::ConnectError, tls::{learn_announced, server_name, tls_config, tls_err}};

pub(super) fn tcp_connect(address: &str, connect_timeout: Duration, io_timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{address} did not resolve"));
    for addr in address.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, connect_timeout) {
            Ok(s) => {
                s.set_nodelay(true)?;
                s.set_read_timeout(Some(io_timeout))?;
                s.set_write_timeout(Some(io_timeout))?;
                return Ok(s);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

const SOFTWARE: &str = concat!("rosefs ", env!("CARGO_PKG_VERSION"));

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("rosefs-net")
            .enable_all()
            .build()
            .expect("starting the network runtime")
    })
}

trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

type Pending = Arc<Mutex<HashMap<u64, mpsc::SyncSender<Response>>>>;

/// A live, multiplexed connection.
pub struct Connection {
    /// Negotiated protocol version.
    pub protocol: u16,
    pub welcome: Welcome,
    /// Cipher of a token-encrypted connection (`encryption = "token"`).
    pub cipher: Option<&'static str>,
    out: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    pending: Pending,
    next_id: AtomicU64,
    alive: Arc<AtomicBool>,
    compression: Compression,
    /// Length-pad compressed frames (encrypted connections).
    pad: bool,
    tasks: Vec<tokio::task::AbortHandle>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.kill();
    }
}

/// What a successful handshake established.
struct Established {
    stream: Box<dyn AsyncStream>,
    protocol: u16,
    welcome: Welcome,
    /// `encryption = "token"`: cipher, sealer and opener of the connection.
    sealed: Option<(&'static str, Sealer, Opener)>,
}

fn protocol_error(msg: impl Into<String>) -> ConnectError {
    ConnectError::Network(io::Error::new(io::ErrorKind::InvalidData, msg.into()))
}

pub(super) fn timeout(e: tokio::time::error::Elapsed) -> ConnectError {
    ConnectError::Network(io::Error::new(io::ErrorKind::TimedOut, e))
}

async fn connect_tcp(t: &Target) -> Result<tokio::net::TcpStream, ConnectError> {
    let addrs: Vec<_> = tokio::net::lookup_host(&t.address).await?.collect();
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("{} did not resolve", t.address));
    let mut tcp = None;
    for addr in addrs {
        match tokio::time::timeout(t.connect_timeout, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                tcp = Some(s);
                break;
            }
            Ok(Err(e)) => last = e,
            Err(e) => last = io::Error::new(io::ErrorKind::TimedOut, e),
        }
    }
    let tcp = tcp.ok_or(last)?;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

async fn handshake(t: &Target) -> Result<Established, ConnectError> {
    // TLS exporter value binding the token proof to this TLS session.
    let mut channel_binding = Vec::new();
    let stream: Box<dyn AsyncStream> = match t.encryption {
        Encryption::None | Encryption::Token => Box::new(connect_tcp(t).await?),
        Encryption::Ssh => {
            let (stream, messages) = ssh::connect(t).await?;
            return match login(t, Box::new(stream), &channel_binding).await {
                Err(ConnectError::Network(e)) => Err(messages.explain(t, e).await),
                result => result,
            };
        }
        Encryption::Tls => {
            let tcp = connect_tcp(t).await?;
            // Re-read the trust store on every attempt: `rosefs trust` edits
            // apply to running mounts at their next reconnect.
            // Unreadable, it may hold a revocation we would miss.
            let known = KnownServers::load(&t.known_servers)
                .map_err(|e| protocol_error(format!("cannot tell which certificates are trusted: {e:#}")))?;
            let mut trusted = t.fingerprints.clone();
            trusted.extend(known.trusted(&t.address));
            let mut revoked = t.revoked_fingerprints.clone();
            revoked.extend(known.revoked(&t.address));
            let cfg = tls_config(trusted, revoked, t.ca_file.as_deref(), false)?;
            let connector = tokio_rustls::TlsConnector::from(cfg);
            let tls = tokio::time::timeout(t.connect_timeout, connector.connect(server_name(&t.host)?, tcp))
                .await
                .map_err(timeout)??;
            channel_binding = tls
                .get_ref()
                .1
                .export_keying_material(vec![0u8; auth::CHANNEL_BINDING_LEN], auth::CHANNEL_BINDING_LABEL, None)
                .map_err(tls_err)?;
            Box::new(tls)
        }
    };
    login(t, stream, &channel_binding).await
}

/// Send the frames from `queued` until the connection fails or is dropped.
async fn send_frames(
    mut stream: impl AsyncWrite + Unpin,
    mut queued: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    mut sealer: Option<Sealer>,
    alive: Arc<AtomicBool>,
) {
    // Frames are sealed here, in wire order (the nonce is a counter).
    let result: io::Result<()> = async {
        while let Some(buf) = queued.recv().await {
            // Coalesce queued frames into one write (and one TLS record batch).
            let mut batch = seal::maybe_seal(sealer.as_mut(), buf)?;
            while batch.len() < 1 << 20 {
                match queued.try_recv() {
                    Ok(more) => batch.extend_from_slice(&seal::maybe_seal(sealer.as_mut(), more)?),
                    Err(_) => break,
                }
            }
            stream.write_all(&batch).await?;
            stream.flush().await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = result {
        tracing::debug!("connection write failed: {e}");
    }
    alive.store(false, Ordering::SeqCst);
}

/// Hand out answers and notifications until the connection fails.
async fn receive_frames(
    mut stream: impl AsyncRead + Unpin,
    mut opener: Option<Opener>,
    pending: Pending,
    notify: Option<mpsc::Sender<Notification>>,
    alive: Arc<AtomicBool>,
) {
    loop {
        let body = read_body_async(&mut stream).await.and_then(|b| seal::maybe_open(opener.as_mut(), b));
        let frame = match body.and_then(|b| decode_server_frame(&b)) {
            Ok(f) => f,
            Err(e) => {
                tracing::debug!("connection read failed: {e}");
                break;
            }
        };
        match frame {
            Some(ServerFrame::Response { id, resp }) => {
                if let Some(tx) = pending.lock().unwrap().remove(&id) {
                    let _ = tx.try_send(resp);
                }
            }
            Some(ServerFrame::Notify(n)) => {
                if let Some(tx) = &notify {
                    let _ = tx.send(n);
                }
            }
            None => {}
        }
    }
    alive.store(false, Ordering::SeqCst);
    // Dropping the reply senders wakes every waiting caller.
    pending.lock().unwrap().clear();
}

/// The RoseFS handshake on a connection whose transport is set up.
async fn login(t: &Target, mut stream: Box<dyn AsyncStream>, channel_binding: &[u8]) -> Result<Established, ConnectError> {
    // Version negotiation (frozen format, see `rosefs_proto::preamble`).
    let mut transcript = auth::Transcript::new();
    let ours = preamble::encode_client(Versions::OURS);
    stream.write_all(&ours).await?;
    stream.flush().await?;
    let mut buf = [0u8; preamble::SERVER_LEN];
    tokio::time::timeout(t.io_timeout, stream.read_exact(&mut buf))
        .await
        .map_err(timeout)?
        .map_err(|e| match e.kind() {
            io::ErrorKind::UnexpectedEof => io::Error::new(
                e.kind(),
                "server closed the connection during the handshake (not a RoseFS server, or TLS/plain mismatch?)",
            ),
            _ => e,
        })?;
    let (chosen, theirs) = preamble::decode_server(&buf)?;
    let Some(protocol) = chosen.filter(|&v| Versions::OURS.negotiate(Versions { min: v, max: v }).is_some()) else {
        return Err(ConnectError::Rejected(
            ErrorKind::Protocol,
            format!("no common protocol version: server speaks {theirs}, this client {}", Versions::OURS),
        ));
    };
    transcript.add(&ours);
    transcript.add(&buf);
    // Only version 1 exists so far; a future version would branch here.

    // Authentication proves the token without sending it (see `rosefs_proto::auth`);
    // with token encryption it also carries the key exchange (`rosefs_proto::seal`).
    let share = if t.encryption == Encryption::Token { Some(KeyShare::generate()?) } else { None };
    let hello = Hello {
        share: t.share.clone(),
        client_id: t.client_id.clone(),
        client_name: t.client_name.clone(),
        software: SOFTWARE.into(),
        compression: t.compression,
        features: [features::NOTIFY].into_iter().chain(features::CONTENTS).map(str::to_string).collect(),
        nonce: auth::nonce(),
        encryption: share.as_ref().map(|k| EncryptionOffer {
            group: seal::GROUP_X25519.into(),
            public: k.public().to_vec(),
            ciphers: seal::CIPHERS.iter().map(|c| c.to_string()).collect(),
        }),
    };
    let frame = encode(&hello, Codec::PLAIN)?;
    transcript.add(&frame[4..]);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    let body = tokio::time::timeout(t.io_timeout, read_body_async(&mut stream)).await.map_err(timeout)??;
    transcript.add(&body);
    let choice = match decode::<Challenge>(&body)? {
        Challenge::Token { encryption, .. } => encryption,
        Challenge::Rejected { kind, message } => return Err(ConnectError::Rejected(kind, message)),
    };
    let secret = match (share, choice) {
        (Some(share), Some(c)) => {
            let cipher = seal::cipher(&c.cipher)
                .filter(|_| c.group == seal::GROUP_X25519)
                .ok_or_else(|| protocol_error(format!("server chose an unsupported key exchange ({} / {})", c.group, c.cipher)))?;
            Some((cipher, share.agree(&c.public)?))
        }
        (Some(_), None) => return Err(protocol_error("server did not agree to token encryption")),
        (None, Some(_)) => return Err(protocol_error("server answered with token encryption that was not asked for")),
        (None, None) => None,
    };
    transcript.add(channel_binding);
    let transcript = transcript.finish();
    let proof = auth::client_proof(&t.token, &transcript);
    write_frame_async(&mut stream, &Auth::Token { proof }, Codec::PLAIN).await?;
    let body = tokio::time::timeout(t.io_timeout, read_body_async(&mut stream)).await.map_err(timeout)??;
    // On token-encrypted connections the Welcome is the first sealed frame; a
    // rejection stays plain (the server may not know any key for us).
    let (reply, sealed) = match secret {
        Some((cipher, secret)) => {
            let stored = auth::stored_key(&t.token);
            let (sealer, mut opener) = seal::session_keys(seal::Role::Client, cipher, &secret, &stored, &transcript)?;
            if body.first() == Some(&frame::FLAG_SEALED) {
                // Only a server that knows the token can seal for us.
                let inner = opener.open(body).map_err(|_| ConnectError::Impostor)?;
                (decode::<ServerHello>(&inner)?, Some((cipher, sealer, opener)))
            } else {
                match decode::<ServerHello>(&body)? {
                    ServerHello::Rejected { kind, message } => return Err(ConnectError::Rejected(kind, message)),
                    ServerHello::Welcome(_) => return Err(protocol_error("server sent an unencrypted welcome on an encrypted connection")),
                }
            }
        }
        None => (decode::<ServerHello>(&body)?, None),
    };
    match reply {
        ServerHello::Welcome(welcome) if auth::verify_server_proof(&t.token, &transcript, &welcome.server_proof) => {
            Ok(Established { stream, protocol, welcome, sealed })
        }
        ServerHello::Welcome(_) => Err(ConnectError::Impostor),
        ServerHello::Rejected { kind, message } => Err(ConnectError::Rejected(kind, message)),
    }
}

/// Decode a server frame, tolerating what a newer server may send: a
/// response this client cannot decode fails only its own request, an unknown
/// notification counts as [`Notification::Overflow`] (invalidate everything),
/// unknown frame kinds are skipped (`None`).
fn decode_server_frame(body: &[u8]) -> io::Result<Option<ServerFrame>> {
    let payload = unpack(body)?;
    let err = match deserialize::<ServerFrame>(&payload) {
        Ok(f) => return Ok(Some(f)),
        Err(e) => e,
    };
    Ok(match deserialize::<ServerFrameHead>(&payload) {
        Ok(ServerFrameHead::Response { id }) => Some(ServerFrame::Response {
            id,
            resp: Response::Error { kind: ErrorKind::Protocol, message: format!("cannot decode the server's response: {err}") },
        }),
        Ok(ServerFrameHead::Notify(_)) => Some(ServerFrame::Notify(Notification::Overflow)),
        Err(_) => {
            tracing::debug!("skipping an unknown server frame: {err}");
            None
        }
    })
}

impl Connection {
    /// Connect and authenticate. Server notifications go to `notify`.
    pub fn connect(t: &Target, notify: Option<mpsc::Sender<Notification>>) -> Result<Connection, ConnectError> {
        Self::connect_within(t, notify, Duration::MAX)
    }

    /// `connect`, given up after `limit`. Without one it may take several
    /// timeouts, on a slow connection with good reason.
    pub fn connect_within(
        t: &Target,
        notify: Option<mpsc::Sender<Notification>>,
        limit: Duration,
    ) -> Result<Connection, ConnectError> {
        let rt = runtime();
        let Established { stream, protocol, welcome, sealed } =
            rt.block_on(async { tokio::time::timeout(limit, handshake(t)).await }).unwrap_or_else(|_| {
                Err(io::Error::new(io::ErrorKind::TimedOut, format!("no connection within {} s", limit.as_secs())).into())
            })?;
        if t.encryption == Encryption::Tls && t.accept_rotation {
            learn_announced(t, &welcome.next_fingerprints);
        }
        let (cipher, sealer, opener) = match sealed {
            Some((c, s, o)) => (Some(c), Some(s), Some(o)),
            None => (None, None, None),
        };
        let (rd, wr) = tokio::io::split(stream);
        let (out, out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let pending: Pending = Arc::default();
        let alive = Arc::new(AtomicBool::new(true));
        let writer = rt.spawn(send_frames(wr, out_rx, sealer, alive.clone()));
        let reader = rt.spawn(receive_frames(rd, opener, pending.clone(), notify, alive.clone()));
        Ok(Connection {
            compression: welcome.compression,
            pad: t.encryption != Encryption::None,
            cipher,
            protocol,
            welcome,
            out,
            pending,
            next_id: AtomicU64::new(1),
            alive,
            tasks: vec![writer.abort_handle(), reader.abort_handle()],
        })
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    pub fn kill(&self) {
        self.alive.store(false, Ordering::SeqCst);
        for t in &self.tasks {
            t.abort();
        }
        self.pending.lock().unwrap().clear();
    }

    /// Queue a request; the reply arrives on the returned channel.
    pub(super) fn send(&self, req: Request) -> io::Result<mpsc::Receiver<Response>> {
        let broken = || io::Error::new(io::ErrorKind::BrokenPipe, "connection closed");
        if !self.is_alive() {
            return Err(broken());
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = ClientFrame { id, req };
        let codec = Codec { compress: self.compression.allows(frame.carries_content()), pad: self.pad };
        let buf = encode(&frame, codec)?;
        let (tx, rx) = mpsc::sync_channel(1);
        self.pending.lock().unwrap().insert(id, tx);
        // The reader may have died (and cleared `pending`) meanwhile.
        if !self.is_alive() || self.out.send(buf).is_err() {
            self.pending.lock().unwrap().remove(&id);
            return Err(broken());
        }
        Ok(rx)
    }

    pub(super) fn wait(&self, rx: mpsc::Receiver<Response>, timeout: Duration) -> io::Result<Response> {
        match rx.recv_timeout(timeout) {
            Ok(r) => Ok(r),
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "connection closed")),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                Err(io::Error::new(io::ErrorKind::TimedOut, format!("no reply within {}s", timeout.as_secs())))
            }
        }
    }
}
