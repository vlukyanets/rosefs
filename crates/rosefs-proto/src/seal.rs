//! `encryption = "token"`: an encrypted, authenticated transport without
//! certificates, keyed by the token.
//!
//! The handshake of [`crate::auth`] carries an ephemeral key exchange:
//!
//! ```text
//! client → server   Hello { …, encryption: EncryptionOffer { group, public, ciphers } }
//! server → client   Challenge::Token { …, encryption: EncryptionChoice { group, public, cipher } }
//! client → server   Auth::Token { proof }                 (plain)
//! server → client   ServerHello::Welcome                 (sealed; Rejected stays plain)
//! … every later frame in both directions is sealed …
//! ```
//!
//! Both public keys are part of the `Hello` and `Challenge` frames and so of
//! the transcript `H` that the token proofs cover: a man in the middle who
//! swaps them makes the proofs fail. Keys:
//!
//! ```text
//! PRK  = HKDF-Extract(salt = H, X25519(client, server) ‖ S)
//! key  = HKDF-Expand(PRK, "rosefs v1 client to server key" | "… server to client key")
//! iv   = HKDF-Expand(PRK, "rosefs v1 client to server iv"  | "… server to client iv")
//! ```
//!
//! `S` is the stored key of the token, so only someone knowing the token
//! (client) or its hash (server) can derive them; the ephemeral X25519
//! secret gives forward secrecy: a `tokens.toml` or token stolen later does
//! not decrypt recorded sessions.
//!
//! A sealed frame is `u32 length | FLAG_SEALED | AEAD(inner frame body) | tag`,
//! where the inner body is a normal frame body (flags, payload; compressed
//! and padded as usual). The additional data is the outer length and flags
//! byte; the nonce is the direction's `iv` XOR a frame counter (as in TLS
//! 1.3), so frames cannot be replayed, reordered, dropped or moved to the
//! other direction. Once sealing is on, an unsealed frame ends the connection.

use std::io;

use ring::{aead, agreement, hkdf, rand::SystemRandom};

use crate::frame::FLAG_SEALED;

/// The key exchange group of [`KeyShare`].
pub const GROUP_X25519: &str = "x25519";
pub const AES_256_GCM: &str = "aes-256-gcm";
pub const CHACHA20_POLY1305: &str = "chacha20-poly1305";
/// AEAD ciphers of this build, preferred first.
pub const CIPHERS: [&str; 2] = [AES_256_GCM, CHACHA20_POLY1305];
/// Authentication tag length of every supported cipher.
pub const TAG_LEN: usize = 16;
/// Bytes sealing adds to a frame body: the outer flags byte and the tag.
pub const OVERHEAD: usize = 1 + TAG_LEN;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// This build's name for a cipher the peer named, if supported.
pub fn cipher(name: &str) -> Option<&'static str> {
    CIPHERS.into_iter().find(|c| *c == name)
}

/// The server's pick: the first cipher of the client's list (its
/// preference) that this build supports.
pub fn choose_cipher(offered: &[String]) -> Option<&'static str> {
    offered.iter().find_map(|c| cipher(c))
}

fn algorithm(cipher: &str) -> io::Result<&'static aead::Algorithm> {
    match cipher {
        AES_256_GCM => Ok(&aead::AES_256_GCM),
        CHACHA20_POLY1305 => Ok(&aead::CHACHA20_POLY1305),
        other => Err(invalid(format!("unsupported cipher {other:?}"))),
    }
}

/// One side's ephemeral X25519 key pair, used for one connection.
pub struct KeyShare {
    private: agreement::EphemeralPrivateKey,
    public: Vec<u8>,
}

impl KeyShare {
    pub fn generate() -> io::Result<Self> {
        let private = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &SystemRandom::new())
            .map_err(|_| io::Error::other("generating a key share failed"))?;
        let public = private
            .compute_public_key()
            .map_err(|_| io::Error::other("generating a key share failed"))?
            .as_ref()
            .to_vec();
        Ok(KeyShare { private, public })
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// The shared secret with the peer's public key. Fails for malformed
    /// keys and for low-order points (all-zero result).
    pub fn agree(self, peer: &[u8]) -> io::Result<SharedSecret> {
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, peer);
        agreement::agree_ephemeral(self.private, &peer, |s| {
            let mut out = [0u8; 32];
            out.copy_from_slice(s);
            SharedSecret(out)
        })
        .map_err(|_| invalid("invalid key share"))
    }
}

/// Result of the key exchange; only used to derive [`session_keys`].
pub struct SharedSecret([u8; 32]);

/// Which end of the connection derives the keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// The sealer (our sending direction) and opener (the peer's) of a
/// connection whose handshake produced `shared` and transcript hash `H`,
/// authenticated with the token whose stored key is `stored`.
pub fn session_keys(
    role: Role,
    cipher: &str,
    shared: &SharedSecret,
    stored: &[u8; 32],
    transcript: &[u8; 32],
) -> io::Result<(Sealer, Opener)> {
    let alg = algorithm(cipher)?;
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(&shared.0);
    ikm[32..].copy_from_slice(stored);
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, transcript).extract(&ikm);
    let c2s = Direction::derive(&prk, alg, b"rosefs v1 client to server")?;
    let s2c = Direction::derive(&prk, alg, b"rosefs v1 server to client")?;
    Ok(match role {
        Role::Client => (Sealer(c2s), Opener(s2c)),
        Role::Server => (Sealer(s2c), Opener(c2s)),
    })
}

struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

const IV_LEN: usize = aead::NONCE_LEN;

/// Key, IV and frame counter of one direction.
struct Direction {
    key: aead::LessSafeKey,
    iv: [u8; IV_LEN],
    seq: u64,
}

impl Direction {
    fn derive(prk: &hkdf::Prk, alg: &'static aead::Algorithm, label: &[u8]) -> io::Result<Self> {
        let failed = |_| io::Error::other("key derivation failed");
        let key = aead::UnboundKey::from(prk.expand(&[label, b" key"], alg).map_err(failed)?);
        let mut iv = [0u8; IV_LEN];
        prk.expand(&[label, b" iv"], Len(IV_LEN)).map_err(failed)?.fill(&mut iv).map_err(failed)?;
        Ok(Direction { key: aead::LessSafeKey::new(key), iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> io::Result<aead::Nonce> {
        let seq = self.seq;
        self.seq = seq.checked_add(1).ok_or_else(|| io::Error::other("frame counter exhausted"))?;
        let mut nonce = self.iv;
        for (n, s) in nonce[IV_LEN - 8..].iter_mut().zip(seq.to_be_bytes()) {
            *n ^= s;
        }
        Ok(aead::Nonce::assume_unique_for_key(nonce))
    }
}

/// The additional data of a sealed frame: its length prefix and flags byte.
fn header(body_len: usize) -> io::Result<[u8; 5]> {
    let len = u32::try_from(body_len).map_err(|_| invalid("frame too large"))?;
    let mut h = [0u8; 5];
    h[..4].copy_from_slice(&len.to_be_bytes());
    h[4] = FLAG_SEALED;
    Ok(h)
}

/// Seals the frames one side sends, in the order they go on the wire.
pub struct Sealer(Direction);

impl Sealer {
    /// Seal a frame as produced by [`crate::frame::encode`] (length prefix
    /// included); returns the sealed frame, length prefix included.
    pub fn seal(&mut self, frame: &[u8]) -> io::Result<Vec<u8>> {
        let inner = frame.get(4..).ok_or_else(|| invalid("truncated frame"))?;
        let head = header(inner.len() + OVERHEAD)?;
        let mut out = Vec::with_capacity(head.len() + inner.len() + TAG_LEN);
        out.extend_from_slice(&head);
        out.extend_from_slice(inner);
        let nonce = self.0.next_nonce()?;
        let tag = self
            .0
            .key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(head), &mut out[head.len()..])
            .map_err(|_| io::Error::other("encryption failed"))?;
        out.extend_from_slice(tag.as_ref());
        Ok(out)
    }
}

/// Opens the frames the peer sends, in the order they arrive.
pub struct Opener(Direction);

impl Opener {
    /// Open a sealed frame body (as returned by [`crate::frame::read_body`]);
    /// returns the inner frame body for [`crate::frame::unpack`]. Any error
    /// means the connection must be closed.
    pub fn open(&mut self, mut body: Vec<u8>) -> io::Result<Vec<u8>> {
        if body.first() != Some(&FLAG_SEALED) {
            return Err(invalid("unencrypted frame on an encrypted connection"));
        }
        if body.len() < OVERHEAD {
            return Err(invalid("truncated sealed frame"));
        }
        let head = header(body.len())?;
        let nonce = self.0.next_nonce()?;
        let len = self
            .0
            .key
            .open_in_place(nonce, aead::Aad::from(head), &mut body[1..])
            .map_err(|_| invalid("frame failed authentication (corrupted, forged or wrong key)"))?
            .len();
        body.truncate(1 + len);
        body.remove(0);
        Ok(body)
    }
}

/// Seal `frame` if the connection is sealed.
pub fn maybe_seal(sealer: Option<&mut Sealer>, frame: Vec<u8>) -> io::Result<Vec<u8>> {
    match sealer {
        Some(s) => s.seal(&frame),
        None => Ok(frame),
    }
}

/// Open `body` if the connection is sealed.
pub fn maybe_open(opener: Option<&mut Opener>, body: Vec<u8>) -> io::Result<Vec<u8>> {
    match opener {
        Some(o) => o.open(body),
        None => Ok(body),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth,
        frame::{Codec, decode, encode, read_body},
        msg::{ClientFrame, Request},
    };

    fn pair(cipher: &str) -> ((Sealer, Opener), (Sealer, Opener)) {
        let (c, s) = (KeyShare::generate().unwrap(), KeyShare::generate().unwrap());
        let (cp, sp) = (c.public().to_vec(), s.public().to_vec());
        let (cs, ss) = (c.agree(&sp).unwrap(), s.agree(&cp).unwrap());
        let (stored, h) = (auth::stored_key("token"), [7u8; 32]);
        (
            session_keys(Role::Client, cipher, &cs, &stored, &h).unwrap(),
            session_keys(Role::Server, cipher, &ss, &stored, &h).unwrap(),
        )
    }

    fn frame(id: u64) -> Vec<u8> {
        let req = Request::UploadChunk { upload: 1, offset: 0, data: b"secret file content ".repeat(100) };
        encode(&ClientFrame { id, req }, Codec { compress: true, pad: true }).unwrap()
    }

    fn body(sealed: &[u8]) -> Vec<u8> {
        read_body(&mut &sealed[..]).unwrap()
    }

    #[test]
    fn roundtrip_both_ciphers_and_directions() {
        for cipher in CIPHERS {
            let ((mut c_seal, mut c_open), (mut s_seal, mut s_open)) = pair(cipher);
            for id in 1..4 {
                let sealed = c_seal.seal(&frame(id)).unwrap();
                assert!(!sealed.windows(6).any(|w| w == b"secret"), "plaintext visible");
                let inner = s_open.open(body(&sealed)).unwrap();
                assert_eq!(decode::<ClientFrame>(&inner).unwrap().id, id);
                // The other direction has its own key and counter.
                let back = s_seal.seal(&frame(id + 10)).unwrap();
                assert_eq!(decode::<ClientFrame>(&c_open.open(body(&back)).unwrap()).unwrap().id, id + 10);
            }
        }
    }

    #[test]
    fn rejects_tampering() {
        let ((mut c, _), (_, mut o)) = pair(AES_256_GCM);
        let mut bad = body(&c.seal(&frame(1)).unwrap());
        bad[10] ^= 1;
        assert!(o.open(bad).is_err());
    }

    // A failed open leaves the opener unusable (its counter moved on), as the
    // connection is closed anyway: each case uses a fresh pair.
    #[test]
    fn rejects_reordering_replay_reflection_and_plain_frames() {
        let ((mut c, _), (_, mut o)) = pair(AES_256_GCM);
        let (_first, second) = (c.seal(&frame(1)).unwrap(), c.seal(&frame(2)).unwrap());
        assert!(o.open(body(&second)).is_err(), "reordered frame accepted");

        let ((mut c, _), (_, mut o)) = pair(CHACHA20_POLY1305);
        let f = c.seal(&frame(1)).unwrap();
        assert!(o.open(body(&f)).is_ok());
        assert!(o.open(body(&f)).is_err(), "replayed frame accepted");

        let ((_, _), (mut s, mut o)) = pair(AES_256_GCM);
        assert!(o.open(body(&s.seal(&frame(5)).unwrap())).is_err(), "own frame reflected back accepted");

        let ((_, _), (_, mut o)) = pair(AES_256_GCM);
        assert!(o.open(body(&frame(1))).is_err(), "unsealed frame accepted");
    }

    #[test]
    fn different_tokens_or_transcripts_do_not_interoperate() {
        let (c, s) = (KeyShare::generate().unwrap(), KeyShare::generate().unwrap());
        let (cp, sp) = (c.public().to_vec(), s.public().to_vec());
        let (cs, ss) = (c.agree(&sp).unwrap(), s.agree(&cp).unwrap());
        let (mut seal, _) = session_keys(Role::Client, AES_256_GCM, &cs, &auth::stored_key("a"), &[1; 32]).unwrap();
        let (_, mut open) = session_keys(Role::Server, AES_256_GCM, &ss, &auth::stored_key("b"), &[1; 32]).unwrap();
        assert!(open.open(body(&seal.seal(&frame(1)).unwrap())).is_err());
    }

    #[test]
    fn rejects_bad_key_shares() {
        let k = KeyShare::generate().unwrap();
        assert!(KeyShare::generate().unwrap().agree(&[0u8; 32]).is_err(), "low-order point accepted");
        assert!(k.agree(&[1u8; 5]).is_err());
    }

    #[test]
    fn cipher_choice_follows_client_preference() {
        let offer = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(choose_cipher(&offer(&["future-cipher", CHACHA20_POLY1305, AES_256_GCM])), Some(CHACHA20_POLY1305));
        assert_eq!(choose_cipher(&offer(&["future-cipher"])), None);
    }
}
