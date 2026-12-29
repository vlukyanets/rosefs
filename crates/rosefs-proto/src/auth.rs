//! Token authentication without sending the token (SCRAM-like
//! challenge-response), so a token never crosses the wire — not even on
//! `encryption = "none"` connections.
//!
//! ```text
//! client → server   Hello { …, nonce: client nonce }
//! server → client   Challenge::Token { nonce: server nonce }
//! client → server   Auth::Token { proof }
//! server → client   ServerHello::Welcome { …, server_proof } | Rejected
//! ```
//!
//! Keys: `T` = the token (trimmed UTF-8 bytes), `S` = SHA-256(T): the
//! *stored key*, exactly what `tokens.toml` keeps (`hash = "sha256:<hex S>"`).
//!
//! The [`Transcript`] hash `H` covers both preambles, the `Hello` and
//! `Challenge` frames byte for byte and, on TLS, a channel binding (TLS
//! exporter, [`CHANNEL_BINDING_LABEL`]). Then
//!
//! - `proof = T XOR PRF(S, "client proof", H)` — the server recovers `T'`
//!   from it with its `S` and accepts if `SHA-256(T') == S`;
//! - `server_proof = HMAC(S, "server proof" ‖ H)` — the client checks it, so a
//!   server that does not know the token cannot impersonate the real one.
//!
//! Properties:
//! - an eavesdropper learns nothing about `T` (it lacks `S`); a recorded
//!   exchange cannot be replayed (fresh nonces);
//! - a stolen `tokens.toml` (`S` only) does not let anyone log in;
//!   `S` *together with* a recorded exchange reveals `T` (as in SCRAM);
//! - on TLS the proof is bound to the TLS session: a man in the middle
//!   holding a certificate the client wrongly trusts cannot relay it;
//! - the transcript also covers the version negotiation and every `Hello`
//!   field, so neither can be tampered with unnoticed.
//!
//! On `encryption = "none"` an active man in the middle can still let the
//! authentication pass and then read or alter the session. `"token"` closes
//! that: the handshake also exchanges ephemeral keys and every later frame
//! is sealed with keys only the two ends can derive (see [`crate::seal`]).

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Length of both nonces.
pub const NONCE_LEN: usize = 32;
/// Upper bound of an `Auth::Token` proof (= token length).
pub const MAX_PROOF_LEN: usize = 1024;
/// TLS exporter label for the channel binding (RFC 5705 / RFC 8446 §7.5).
pub const CHANNEL_BINDING_LABEL: &[u8] = b"EXPORTER-rosefs-auth-v1";
/// Length of the exported channel binding.
pub const CHANNEL_BINDING_LEN: usize = 32;

/// Used by both sides if SSH has authenticated the client already. It is no
/// secret: only `rosefsd ssh-session`, which runs as the SSH user, accepts it.
pub const SSH_TOKEN: &str = "ssh";

/// A fresh random nonce.
pub fn nonce() -> Vec<u8> {
    use rand::RngCore;
    let mut n = vec![0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut n);
    n
}

/// The stored key `S` of a token: SHA-256 of its trimmed bytes.
pub fn stored_key(token: &str) -> [u8; 32] {
    Sha256::digest(token.trim().as_bytes()).into()
}

/// Running hash of everything both sides exchanged during the handshake.
/// Each part is length-prefixed, so parts cannot be shifted into each other.
#[derive(Clone)]
pub struct Transcript(Sha256);

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

impl Transcript {
    pub fn new() -> Self {
        let mut h = Sha256::new();
        h.update(b"rosefs auth v1");
        Transcript(h)
    }

    pub fn add(&mut self, part: &[u8]) {
        self.0.update((part.len() as u64).to_be_bytes());
        self.0.update(part);
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// `len` bytes of `PRF(S, "client proof", H)` (HMAC in counter mode).
fn keystream(stored: &[u8; 32], transcript: &[u8; 32], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 32);
    let mut counter = 0u32;
    while out.len() < len {
        out.extend_from_slice(&hmac(stored, &[b"client proof", transcript, &counter.to_be_bytes()]));
        counter += 1;
    }
    out.truncate(len);
    out
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// Constant-time comparison of equally long secrets.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The client's proof of knowing `token`.
pub fn client_proof(token: &str, transcript: &[u8; 32]) -> Vec<u8> {
    let t = token.trim().as_bytes();
    xor(t, &keystream(&stored_key(token), transcript, t.len()))
}

/// Whether `proof` was made with the token whose stored key is `stored`.
pub fn verify_client_proof(stored: &[u8; 32], transcript: &[u8; 32], proof: &[u8]) -> bool {
    if proof.is_empty() || proof.len() > MAX_PROOF_LEN {
        return false;
    }
    let token = xor(proof, &keystream(stored, transcript, proof.len()));
    let digest: [u8; 32] = Sha256::digest(&token).into();
    ct_eq(&digest, stored)
}

/// The server's proof of knowing the stored key.
pub fn server_proof(stored: &[u8; 32], transcript: &[u8; 32]) -> [u8; 32] {
    hmac(stored, &[b"server proof", transcript])
}

pub fn verify_server_proof(token: &str, transcript: &[u8; 32], proof: &[u8]) -> bool {
    ct_eq(&server_proof(&stored_key(token), transcript), proof)
}

/// Parse a stored key written as `sha256:<64 hex>` (the `tokens.toml` form).
pub fn parse_stored_key(s: &str) -> Option<[u8; 32]> {
    let hex = s.strip_prefix("sha256:")?;
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex, &mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transcript(parts: &[&[u8]]) -> [u8; 32] {
        let mut t = Transcript::new();
        for p in parts {
            t.add(p);
        }
        t.finish()
    }

    #[test]
    fn proof_roundtrip() {
        let token = "rfs_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let h = transcript(&[b"pre", b"hello", b"challenge"]);
        let proof = client_proof(token, &h);
        let stored = stored_key(token);
        assert!(verify_client_proof(&stored, &h, &proof));
        // Surrounding whitespace (token files end with a newline) does not matter.
        assert!(verify_client_proof(&stored, &h, &client_proof(&format!("{token}\n"), &h)));
        assert!(verify_server_proof(token, &h, &server_proof(&stored, &h)));
    }

    #[test]
    fn proof_hides_the_token() {
        let token = "rfs_secret_secret_secret";
        let proof = client_proof(token, &transcript(&[b"x"]));
        assert_eq!(proof.len(), token.len());
        assert!(!proof.windows(6).any(|w| w == b"secret"));
        // A fresh transcript (new nonces) gives an unrelated proof.
        assert_ne!(proof, client_proof(token, &transcript(&[b"y"])));
    }

    #[test]
    fn wrong_token_transcript_or_proof_fails() {
        let (token, other) = ("rfs_right_token", "rfs_wrong_token");
        let h = transcript(&[b"session 1"]);
        let stored = stored_key(token);
        assert!(!verify_client_proof(&stored, &h, &client_proof(other, &h)));
        // Replay into another session.
        assert!(!verify_client_proof(&stored, &transcript(&[b"session 2"]), &client_proof(token, &h)));
        let mut bad = client_proof(token, &h);
        bad[0] ^= 1;
        assert!(!verify_client_proof(&stored, &h, &bad));
        assert!(!verify_client_proof(&stored, &h, &[]));
        assert!(!verify_client_proof(&stored, &h, &vec![0; MAX_PROOF_LEN + 1]));
        assert!(!verify_server_proof(other, &h, &server_proof(&stored, &h)));
        assert!(!verify_server_proof(token, &h, &server_proof(&stored, &transcript(&[b"session 2"]))));
    }

    #[test]
    fn transcript_parts_are_delimited() {
        assert_ne!(transcript(&[b"ab", b"c"]), transcript(&[b"a", b"bc"]));
        assert_ne!(transcript(&[b"a"]), transcript(&[b"a", b""]));
    }

    #[test]
    fn stored_key_matches_tokens_toml() {
        let token = "rfs_abc";
        let hex = format!("sha256:{}", hex::encode(Sha256::digest(token.as_bytes())));
        assert_eq!(parse_stored_key(&hex), Some(stored_key(token)));
        assert_eq!(parse_stored_key("sha256:zz"), None);
        assert_eq!(parse_stored_key("md5:00"), None);
    }

    #[test]
    fn ct_eq_works() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
