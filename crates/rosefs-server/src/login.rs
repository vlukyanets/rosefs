//! From the first byte of a connection to a client that has logged in: version
//! negotiation, choice of the encryption and authentication.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use rosefs_proto::{
    Access, Auth, Challenge, EncryptionChoice, ErrorKind, Hello, ServerHello, auth,
    frame::{Codec, decode, encode, read_handshake_body_async, write_frame_async},
    preamble::{self, Versions},
    seal::{self, KeyShare, Opener, Sealer, SharedSecret},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::OwnedSemaphorePermit,
};

use crate::{
    config::Encryption,
    limits::take,
    share::Share,
    state::{Clients, Refusal, ServerState},
    tokens::ShareAccess,
};

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// What the handshake established before the token is checked.
struct Handshake {
    hello: Hello,
    /// Hash of everything exchanged plus the channel binding.
    transcript: [u8; 32],
    proof: Vec<u8>,
    /// `encryption = "token"`: the chosen cipher and the key exchange result.
    seal: Option<(&'static str, SharedSecret)>,
}

/// `s`, which somebody sent us, as it may be written to the log: without
/// anything that could start a new line or control a terminal, and not too long.
fn printable(s: &str) -> String {
    const MAX: usize = 256;
    let mut out = String::new();
    for c in s.chars() {
        match c.escape_debug() {
            // Quotes and backslashes are harmless.
            e if e.len() > 1 && !matches!(c, '"' | '\'' | '\\') => out.extend(e),
            _ => out.push(c),
        }
        if out.len() > MAX {
            out.push('…');
            break;
        }
    }
    out
}

/// Turn a client away during the handshake with a [`Challenge::Rejected`].
async fn refuse<S: AsyncWrite + Unpin>(stream: &mut S, peer: SocketAddr, message: String) -> std::io::Result<Option<Handshake>> {
    tracing::warn!(%peer, "rejected: {}", printable(&message));
    write_frame_async(stream, &Challenge::Rejected { kind: ErrorKind::Protocol, message }, Codec::PLAIN).await?;
    Ok(None)
}

/// Preamble (version negotiation), [`Hello`], [`Challenge`] and [`Auth`]
/// (see `rosefs_proto::auth`). `None`: the client was turned away.
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    peer: SocketAddr,
    mode: Encryption,
    channel_binding: &[u8],
) -> std::io::Result<Option<Handshake>> {
    let mut transcript = auth::Transcript::new();
    let mut buf = [0u8; preamble::CLIENT_LEN];
    stream.read_exact(&mut buf).await?;
    let theirs = preamble::decode_client(&buf)?;
    let chosen = Versions::OURS.negotiate(theirs);
    let answer = preamble::encode_server(chosen, Versions::OURS);
    stream.write_all(&answer).await?;
    stream.flush().await?;
    if chosen.is_none() {
        tracing::warn!(%peer, "rejected: client speaks protocol {theirs}, this server {}", Versions::OURS);
        return Ok(None);
    }
    transcript.add(&buf);
    transcript.add(&answer);
    // Only version 1 exists so far; a future version would branch here.

    let body = read_handshake_body_async(stream).await?;
    transcript.add(&body);
    let mut hello: Hello = decode(&body)?;
    // They end up in our log, and in error messages of other clients.
    hello.client_name = printable(&hello.client_name);
    hello.software = printable(&hello.software);
    if hello.nonce.len() != auth::NONCE_LEN {
        return refuse(stream, peer, "invalid nonce".into()).await;
    }
    // The transport must be what both sides are configured for: a mismatch
    // is refused, never silently downgraded.
    let (seal, choice) = match (mode, &hello.encryption) {
        (Encryption::Token, Some(offer)) => {
            if offer.group != seal::GROUP_X25519 {
                return refuse(stream, peer, format!("unsupported key exchange group {:?}", offer.group)).await;
            }
            let Some(cipher) = seal::choose_cipher(&offer.ciphers) else {
                return refuse(stream, peer, format!("no common cipher: client offers {:?}, server supports {:?}", offer.ciphers, seal::CIPHERS))
                    .await;
            };
            let share = KeyShare::generate()?;
            let choice = EncryptionChoice { group: seal::GROUP_X25519.into(), public: share.public().to_vec(), cipher: cipher.into() };
            match share.agree(&offer.public) {
                Ok(secret) => (Some((cipher, secret)), Some(choice)),
                Err(e) => return refuse(stream, peer, e.to_string()).await,
            }
        }
        (Encryption::Token, None) => {
            return refuse(stream, peer, "this server requires encryption = \"token\"".into()).await;
        }
        (other, Some(_)) => {
            let name = match other {
                Encryption::Tls => "tls",
                Encryption::Ssh => "ssh",
                _ => "none",
            };
            return refuse(stream, peer, format!("this server does not use encryption = \"token\" (it uses \"{name}\")")).await;
        }
        (_, None) => (None, None),
    };
    let challenge = encode(&Challenge::Token { nonce: auth::nonce(), encryption: choice }, Codec::PLAIN)?;
    transcript.add(&challenge[4..]);
    stream.write_all(&challenge).await?;
    stream.flush().await?;
    transcript.add(channel_binding);

    let Auth::Token { proof } = decode(&read_handshake_body_async(stream).await?)?;
    Ok(Some(Handshake { hello, transcript: transcript.finish(), proof, seal }))
}

/// What a client may do that has proven who it is.
pub struct Grant {
    pub share: Arc<Share>,
    pub access: Access,
    /// For the log: the name of the token.
    pub name: String,
    /// The key both sides know (see `rosefs_proto::auth`).
    pub stored: [u8; 32],
    /// What the token granted, for [`Clients::still_grants`].
    pub token: Option<ShareAccess>,
}

fn authenticate(state: &ServerState, hello: &Hello, transcript: &[u8; 32], proof: &[u8]) -> Result<Grant, Refusal> {
    match &state.clients {
        Clients::Ssh(ssh) => {
            let stored = auth::stored_key(auth::SSH_TOKEN);
            if !auth::verify_client_proof(&stored, transcript, proof) {
                return Err((ErrorKind::Unauthorized, "invalid token".to_string()));
            }
            let share = ssh.share(&hello.share)?;
            let access = if share.read_only { Access::ReadOnly } else { Access::ReadWrite };
            Ok(Grant { share, access, name: "SSH".into(), stored, token: None })
        }
        Clients::Token { tokens, shares, .. } => {
            let (token, stored) = tokens.authenticate_proof(&hello.share, |key| auth::verify_client_proof(key, transcript, proof))?;
            let share = shares
                .get(&hello.share)
                .cloned()
                .ok_or_else(|| (ErrorKind::NotFound, format!("no such share {:?}", hello.share)))?;
            let access = if share.read_only { Access::ReadOnly } else { token.access.to_access() };
            Ok(Grant { share, access, name: token.token_name, stored, token: Some(token.access) })
        }
    }
}

/// A client that has logged in, before it is told so.
pub struct Login {
    pub hello: Hello,
    pub grant: Grant,
    /// Proves to the client that we know its token.
    pub server_proof: Vec<u8>,
    /// With `encryption = "token"` every further frame is sealed.
    pub sealer: Option<Sealer>,
    pub opener: Option<Opener>,
    /// Counts the connection.
    pub slot: OwnedSemaphorePermit,
}

/// Find out who the client is and what it may do. `None`: it was turned away,
/// or has gone. `channel_binding`: the TLS exporter value
/// (`rosefs_proto::auth::CHANNEL_BINDING_LABEL`), empty on plain TCP.
pub async fn log_in<S>(stream: &mut S, peer: SocketAddr, state: &ServerState, channel_binding: &[u8]) -> Option<Login>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let hs = match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake(stream, peer, state.encryption(), channel_binding)).await {
        Ok(Ok(h)) => h?,
        Ok(Err(e)) => {
            tracing::debug!(%peer, "handshake failed: {e}");
            return None;
        }
        Err(_) => {
            tracing::debug!(%peer, "handshake timed out");
            return None;
        }
    };
    let Handshake { hello, transcript, proof, seal } = hs;
    let granted = authenticate(state, &hello, &transcript, &proof).and_then(|grant| {
        let slot = take(&state.limits.sessions, 1, "connections").map_err(|e| (e.kind, e.message))?;
        Ok((grant, slot))
    });
    let (grant, slot) = match granted {
        Ok(g) => g,
        Err((kind, message)) => {
            tracing::warn!(%peer, share = %printable(&hello.share), client = %hello.client_name, "rejected: {}", printable(&message));
            let answer = ServerHello::Rejected { kind, message };
            let _ = tokio::time::timeout(HANDSHAKE_TIMEOUT, write_frame_async(stream, &answer, Codec::PLAIN)).await;
            return None;
        }
    };
    let keys = seal.map(|(cipher, secret)| seal::session_keys(seal::Role::Server, cipher, &secret, &grant.stored, &transcript)).transpose();
    let (sealer, opener) = match keys {
        Ok(k) => k.unzip(),
        Err(e) => {
            tracing::warn!(%peer, "key derivation failed: {e}");
            return None;
        }
    };
    let server_proof = auth::server_proof(&grant.stored, &transcript).to_vec();
    Some(Login { hello, grant, server_proof, sealer, opener, slot })
}
