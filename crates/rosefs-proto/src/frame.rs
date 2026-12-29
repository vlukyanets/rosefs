//! Framing: `u32` big-endian length (of everything after it), one flags byte,
//! then the MessagePack payload (structs as maps with field names, enum
//! variants by name: self-describing, so fields can be added compatibly).
//!
//! Flags:
//! - [`FLAG_ZSTD`]: the payload is zstd-compressed. Compression is only
//!   applied when negotiated and when it actually saves space, so
//!   already-compressed data costs one attempt and nothing more.
//!   Decompression is capped at [`MAX_FRAME`] (no zip bombs).
//! - [`FLAG_PAD`]: the next byte is a padding length `n`; the last `n` bytes
//!   of the frame are padding. Compressed frames on encrypted connections are
//!   padded to a multiple of [`PAD_BLOCK`], so the length of the ciphertext
//!   no longer shows the byte-exact compressed size (CRIME-style guessing
//!   needs that resolution). This raises the cost of such attacks a lot but
//!   does not make them impossible: use [`crate::msg::Compression::Metadata`]
//!   or `Off` for shares where secrets and untrusted data share files.
//! - [`FLAG_SEALED`]: the rest of the frame is an encrypted frame body
//!   (`encryption = "token"`, see [`crate::seal`]); used alone, never
//!   together with the other flags, and only after the handshake.

use std::{
    borrow::Cow,
    io::{self, Read, Write},
};

use serde::{Serialize, de::DeserializeOwned};

use crate::MAX_FRAME;

pub const FLAG_ZSTD: u8 = 1;
pub const FLAG_PAD: u8 = 2;
pub const FLAG_SEALED: u8 = 4;
/// Padded frames are a multiple of this many bytes (after the length).
pub const PAD_BLOCK: usize = 256;
/// Payloads smaller than this are never compressed.
const COMPRESS_MIN: usize = 1024;
const ZSTD_LEVEL: i32 = 1;
/// How deep messages may be nested, several times what ours are. Each level
/// takes stack, also in fields that are skipped.
const MAX_DEPTH: usize = 32;

/// How to encode one frame.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Codec {
    /// Try zstd compression.
    pub compress: bool,
    /// Pad compressed frames to [`PAD_BLOCK`] (encrypted connections).
    pub pad: bool,
}

impl Codec {
    pub const PLAIN: Codec = Codec { compress: false, pad: false };
}

fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

/// Serialize a message including length prefix and flags.
pub fn encode<T: Serialize>(msg: &T, codec: Codec) -> io::Result<Vec<u8>> {
    let raw = serialize(msg)?;
    let zipped = match codec.compress && raw.len() >= COMPRESS_MIN {
        true => match zstd::bulk::compress(&raw, ZSTD_LEVEL) {
            Ok(z) if z.len() < raw.len() - raw.len() / 16 => Some(z),
            _ => None,
        },
        false => None,
    };
    let mut buf;
    match zipped {
        None => {
            buf = Vec::with_capacity(raw.len() + 5);
            buf.extend_from_slice(&[0; 4]);
            buf.push(0);
            buf.extend_from_slice(&raw);
        }
        Some(z) if codec.pad => {
            // flags + pad length + data + padding = multiple of PAD_BLOCK
            let pad = (PAD_BLOCK - (2 + z.len()) % PAD_BLOCK) % PAD_BLOCK;
            buf = Vec::with_capacity(z.len() + pad + 6);
            buf.extend_from_slice(&[0; 4]);
            buf.push(FLAG_ZSTD | FLAG_PAD);
            buf.push(pad as u8);
            buf.extend_from_slice(&z);
            buf.resize(buf.len() + pad, 0);
        }
        Some(z) => {
            buf = Vec::with_capacity(z.len() + 5);
            buf.extend_from_slice(&[0; 4]);
            buf.push(FLAG_ZSTD);
            buf.extend_from_slice(&z);
        }
    }
    let len = buf.len() - 4;
    if len > MAX_FRAME {
        return Err(invalid("frame too large"));
    }
    buf[..4].copy_from_slice(&(len as u32).to_be_bytes());
    Ok(buf)
}

/// The MessagePack encoding of a message (no framing).
pub fn serialize<T: Serialize>(msg: &T) -> io::Result<Vec<u8>> {
    rmp_serde::to_vec_named(msg).map_err(invalid)
}

/// Decode a message from its MessagePack payload (see [`unpack`]). Fields
/// the message type does not know are ignored.
pub fn deserialize<T: DeserializeOwned>(payload: &[u8]) -> io::Result<T> {
    let mut d = rmp_serde::Deserializer::from_read_ref(payload);
    d.set_max_depth(MAX_DEPTH);
    T::deserialize(&mut d).map_err(invalid)
}

/// Deserialize a frame body (flags byte + payload, without the length).
pub fn decode<T: DeserializeOwned>(body: &[u8]) -> io::Result<T> {
    deserialize(&unpack(body)?)
}

/// The payload of a frame body: padding removed, decompressed. Lets a
/// receiver try more than one message type (see `ClientFrameHead`).
pub fn unpack(body: &[u8]) -> io::Result<Cow<'_, [u8]>> {
    let (&flags, mut payload) = body.split_first().ok_or_else(|| invalid("empty frame"))?;
    if flags & FLAG_SEALED != 0 {
        return Err(invalid("encrypted frame where none was expected"));
    }
    if flags & !(FLAG_ZSTD | FLAG_PAD) != 0 {
        return Err(invalid(format!("unknown frame flags {flags:#x}")));
    }
    if flags & FLAG_PAD != 0 {
        let (&pad, rest) = payload.split_first().ok_or_else(|| invalid("truncated padding"))?;
        let keep = rest.len().checked_sub(pad as usize).ok_or_else(|| invalid("invalid padding"))?;
        payload = &rest[..keep];
    }
    if flags & FLAG_ZSTD != 0 {
        Ok(Cow::Owned(zstd::bulk::decompress(payload, MAX_FRAME).map_err(invalid)?))
    } else {
        Ok(Cow::Borrowed(payload))
    }
}

fn check_len(len: u32) -> io::Result<usize> {
    let len = len as usize;
    // A sealed frame carries a whole frame body plus the seal.
    if len == 0 || len > MAX_FRAME + crate::seal::OVERHEAD {
        return Err(invalid(format!("invalid frame length {len}")));
    }
    Ok(len)
}

pub fn write_frame<W: Write, T: Serialize>(w: &mut W, msg: &T, codec: Codec) -> io::Result<()> {
    w.write_all(&encode(msg, codec)?)?;
    w.flush()
}

/// Read one frame body (flags byte + payload); decode it with [`decode`]
/// or [`unpack`].
pub fn read_body<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = check_len(u32::from_be_bytes(len))?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    decode(&read_body(r)?)
}

#[cfg(feature = "tokio")]
pub async fn write_frame_async<W, T>(w: &mut W, msg: &T, codec: Codec) -> io::Result<()>
where
    W: tokio::io::AsyncWrite + Unpin,
    T: Serialize,
{
    use tokio::io::AsyncWriteExt;
    w.write_all(&encode(msg, codec)?).await?;
    w.flush().await
}

#[cfg(feature = "tokio")]
pub async fn read_body_async<R>(r: &mut R) -> io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let len = check_len(r.read_u32().await?)?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

/// [`read_body_async`] for a peer that has not logged in: it may not make us
/// use much memory, neither with a large frame nor with a small one that is
/// compressed (clients never compress the handshake).
#[cfg(feature = "tokio")]
pub async fn read_handshake_body_async<R>(r: &mut R) -> io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let len = check_len(r.read_u32().await?)?;
    if len > crate::MAX_HANDSHAKE_FRAME {
        return Err(invalid(format!("handshake frame of {len} bytes")));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    if buf[0] & FLAG_ZSTD != 0 {
        return Err(invalid("compressed handshake frame"));
    }
    Ok(buf)
}

#[cfg(feature = "tokio")]
pub async fn read_frame_async<R, T>(r: &mut R) -> io::Result<T>
where
    R: tokio::io::AsyncRead + Unpin,
    T: DeserializeOwned,
{
    decode(&read_body_async(r).await?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::*;

    fn roundtrip(req: &ClientFrame, codec: Codec) -> (ClientFrame, usize) {
        let mut buf = Vec::new();
        write_frame(&mut buf, req, codec).unwrap();
        let len = buf.len();
        (read_frame(&mut buf.as_slice()).unwrap(), len)
    }

    #[test]
    fn roundtrip_plain_and_compressed() {
        let data = b"hello world ".repeat(1000);
        let req = ClientFrame { id: 7, req: Request::UploadChunk { upload: 1, offset: 42, data: data.clone() } };
        let (plain, plain_len) = roundtrip(&req, Codec::PLAIN);
        let (zipped, zipped_len) = roundtrip(&req, Codec { compress: true, pad: false });
        let (padded, padded_len) = roundtrip(&req, Codec { compress: true, pad: true });
        assert!(zipped_len < plain_len / 10, "{zipped_len} vs {plain_len}");
        assert_eq!((padded_len - 4) % PAD_BLOCK, 0, "padded to the block size");
        assert!(padded_len >= zipped_len && padded_len < zipped_len + PAD_BLOCK + 2);
        for f in [plain, zipped, padded] {
            match f.req {
                Request::UploadChunk { data: d, offset: 42, .. } => assert_eq!(d, data),
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(f.id, 7);
        }
    }

    #[test]
    fn incompressible_data_is_sent_raw() {
        // Pseudo-random bytes do not compress: the frame must stay raw.
        let mut x = 0x1234_5678u32;
        let data: Vec<u8> = (0..64 * 1024)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        let frame = encode(
            &ClientFrame { id: 1, req: Request::UploadChunk { upload: 1, offset: 0, data } },
            Codec { compress: true, pad: true },
        )
        .unwrap();
        assert_eq!(frame[4], 0, "raw frames are not padded: their length leaks nothing extra");
    }

    #[test]
    fn padding_hides_small_size_differences() {
        // Two payloads whose compressed sizes differ by a few bytes.
        let a = format!("{}secret=K7x9", "filler line\n".repeat(200));
        let b = format!("{}secret=K7x9 secret=K7", "filler line\n".repeat(200));
        let enc = |s: &str, pad| {
            let req = Request::UploadChunk { upload: 1, offset: 0, data: s.as_bytes().to_vec() };
            encode(&ClientFrame { id: 1, req }, Codec { compress: true, pad }).unwrap().len()
        };
        assert_ne!(enc(&a, false), enc(&b, false));
        assert_eq!(enc(&a, true), enc(&b, true));
    }

    #[test]
    fn rejects_bad_padding_and_flags() {
        let msg = ClientFrame { id: 1, req: Request::Ping };
        let raw = serialize(&msg).unwrap();
        // Padding length larger than the frame.
        let mut body = vec![FLAG_PAD, 200];
        body.extend_from_slice(&raw);
        assert!(decode::<ClientFrame>(&body).is_err());
        // Valid uncompressed padding is accepted.
        let mut body = vec![FLAG_PAD, 3];
        body.extend_from_slice(&raw);
        body.extend_from_slice(&[0, 0, 0]);
        assert_eq!(decode::<ClientFrame>(&body).unwrap().id, 1);
        // Unknown flag bits.
        let mut body = vec![0x80];
        body.extend_from_slice(&raw);
        assert!(decode::<ClientFrame>(&body).is_err());
    }

    #[test]
    fn rejects_oversized_and_bombs() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&((MAX_FRAME + crate::seal::OVERHEAD) as u32 + 1).to_be_bytes());
        assert!(read_frame::<_, ClientFrame>(&mut buf.as_slice()).is_err());
        // A compressed payload that inflates beyond MAX_FRAME is refused.
        let bomb = zstd::bulk::compress(&vec![0u8; MAX_FRAME + 1024], 1).unwrap();
        let mut body = vec![FLAG_ZSTD];
        body.extend_from_slice(&bomb);
        assert!(decode::<ClientFrame>(&body).is_err());
    }

    /// Unknown fields are skipped, whatever is in them: it must not take a
    /// lot of stack, even in a debug build.
    #[test]
    fn deeply_nested_messages_are_refused() {
        #[derive(serde::Deserialize)]
        struct Known {}
        let nested = |depth: usize| {
            // {"x": [[[… nil …]]]}
            let mut m = vec![0x81, 0xa1, b'x'];
            m.resize(m.len() + depth, 0x91);
            m.push(0xc0);
            m
        };
        assert!(deserialize::<Known>(&nested(10)).is_ok());
        for depth in [100, 1000, 100_000] {
            assert!(deserialize::<Known>(&nested(depth)).is_err(), "{depth}");
        }
    }
}
