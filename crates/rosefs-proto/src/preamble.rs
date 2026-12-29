//! Version negotiation. **Frozen**: this is the only part of the protocol no
//! future version may change, so that any two RoseFS builds can at least
//! agree on whether they can talk to each other.
//!
//! ```text
//! client → server   "ROSEFS"  u16 min  u16 max            (10 bytes)
//! server → client   "ROSEFS"  u16 chosen  u16 min  u16 max (12 bytes)
//! ```
//!
//! All integers big-endian. `min..=max` is the range of protocol versions the
//! sender speaks; the server picks the highest version both speak, or `0` if
//! there is none and closes the connection. On TLS connections the preamble
//! runs inside the encrypted channel.

use std::io;

/// Identifies a RoseFS peer (and lets either side fail fast on a wrong port
/// or a TLS/plain mismatch).
pub const MAGIC: [u8; 6] = *b"ROSEFS";
pub const CLIENT_LEN: usize = 10;
pub const SERVER_LEN: usize = 12;

/// An inclusive range of protocol versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Versions {
    pub min: u16,
    pub max: u16,
}

impl Versions {
    /// The versions this build speaks.
    pub const OURS: Versions = Versions { min: crate::MIN_PROTOCOL_VERSION, max: crate::PROTOCOL_VERSION };

    /// The highest version in both ranges.
    pub fn negotiate(self, other: Versions) -> Option<u16> {
        let v = self.max.min(other.max);
        (v >= self.min.max(other.min) && v > 0).then_some(v)
    }
}

impl std::fmt::Display for Versions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.min == self.max {
            true => write!(f, "{}", self.min),
            false => write!(f, "{}..{}", self.min, self.max),
        }
    }
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

pub fn encode_client(v: Versions) -> [u8; CLIENT_LEN] {
    let mut b = [0; CLIENT_LEN];
    b[..6].copy_from_slice(&MAGIC);
    b[6..8].copy_from_slice(&v.min.to_be_bytes());
    b[8..10].copy_from_slice(&v.max.to_be_bytes());
    b
}

pub fn decode_client(b: &[u8; CLIENT_LEN]) -> io::Result<Versions> {
    if b[..6] != MAGIC {
        // 0x16 0x03: a TLS ClientHello sent to a plain-TCP server.
        let hint = if b[0] == 0x16 && b[1] == 3 { " (the client uses TLS, this server does not)" } else { "" };
        return Err(invalid(&format!("not a RoseFS client{hint}")));
    }
    Ok(Versions { min: u16_at(b, 6), max: u16_at(b, 8) })
}

/// The server's answer: the chosen version (`None` = no common version).
pub fn encode_server(chosen: Option<u16>, ours: Versions) -> [u8; SERVER_LEN] {
    let mut b = [0; SERVER_LEN];
    b[..6].copy_from_slice(&MAGIC);
    b[6..8].copy_from_slice(&chosen.unwrap_or(0).to_be_bytes());
    b[8..10].copy_from_slice(&ours.min.to_be_bytes());
    b[10..12].copy_from_slice(&ours.max.to_be_bytes());
    b
}

/// The chosen version (`None`: no common one) and the server's range.
pub fn decode_server(b: &[u8; SERVER_LEN]) -> io::Result<(Option<u16>, Versions)> {
    if b[..6] != MAGIC {
        return Err(invalid("not a RoseFS server"));
    }
    let chosen = u16_at(b, 6);
    Ok(((chosen != 0).then_some(chosen), Versions { min: u16_at(b, 8), max: u16_at(b, 10) }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format_is_frozen() {
        assert_eq!(&encode_client(Versions { min: 1, max: 3 }), b"ROSEFS\x00\x01\x00\x03");
        assert_eq!(&encode_server(Some(2), Versions { min: 2, max: 5 }), b"ROSEFS\x00\x02\x00\x02\x00\x05");
        assert_eq!(&encode_server(None, Versions { min: 2, max: 5 }), b"ROSEFS\x00\x00\x00\x02\x00\x05");
    }

    #[test]
    fn roundtrip_and_negotiation() {
        let v = Versions { min: 1, max: 4 };
        assert_eq!(decode_client(&encode_client(v)).unwrap(), v);
        assert_eq!(decode_server(&encode_server(Some(3), v)).unwrap(), (Some(3), v));
        assert_eq!(decode_server(&encode_server(None, v)).unwrap(), (None, v));

        let r = |min, max| Versions { min, max };
        assert_eq!(r(1, 4).negotiate(r(2, 7)), Some(4));
        assert_eq!(r(2, 7).negotiate(r(1, 4)), Some(4));
        assert_eq!(r(1, 1).negotiate(r(1, 1)), Some(1));
        assert_eq!(r(1, 2).negotiate(r(3, 4)), None);
        assert_eq!(r(0, 0).negotiate(r(0, 0)), None);
        assert_eq!(r(3, 1).negotiate(r(1, 5)), None, "empty range");
    }

    #[test]
    fn rejects_foreign_peers() {
        assert!(decode_client(b"GET / HTTP").is_err());
        let tls = decode_client(&[0x16, 3, 1, 0, 0xc8, 1, 0, 0, 0xc4, 3]).unwrap_err();
        assert!(tls.to_string().contains("TLS"), "{tls}");
        assert!(decode_server(b"SSH-2.0-Open").is_err());
    }
}
