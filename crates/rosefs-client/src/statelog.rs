//! Append-only log of changes to a snapshot file (`state.log` next to
//! `state.bin`), so that a small change does not rewrite the whole snapshot.
//!
//! The header names the snapshot the log extends by its hash. A log left over
//! from before the last snapshot (crash between writing the snapshot and
//! removing the log) is thereby recognized and ignored: its changes are in the
//! snapshot already.
//!
//! Records are `u32` length, 8 bytes of checksum, payload. The first record
//! that is cut off or damaged ends the log: a record counts only once
//! the file was synced after [`StateLog::append`].

use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
    sync::Arc,
};

use sha2::{Digest, Sha256};

pub type SnapshotId = [u8; 32];

const FILE: &str = "state.log";
const MAGIC: &[u8; 8] = b"RFSLOG\x00\x01";
const HEADER: usize = MAGIC.len() + size_of::<SnapshotId>();
const RECORD_HEADER: usize = 12;

pub fn snapshot_id(snapshot: &[u8]) -> SnapshotId {
    Sha256::digest(snapshot).into()
}

fn checksum(payload: &[u8]) -> [u8; 8] {
    Sha256::digest(payload)[..8].try_into().unwrap()
}

fn record(payload: &[u8]) -> io::Result<Vec<u8>> {
    let len = u32::try_from(payload.len()).map_err(io::Error::other)?;
    let mut out = Vec::with_capacity(RECORD_HEADER + payload.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&checksum(payload));
    out.extend_from_slice(payload);
    Ok(out)
}

pub struct StateLog {
    /// Shared, so that it can be synced without holding up its owner.
    pub(crate) file: Arc<File>,
    len: u64,
}

impl StateLog {
    /// Start the log of snapshot `base` in `dir` with its first record,
    /// replacing an older log. The snapshot must be on disk already.
    pub fn create(dir: &Path, base: &SnapshotId, payload: &[u8]) -> io::Result<StateLog> {
        let tmp = dir.join("state.log.tmp");
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(base);
        bytes.extend(record(payload)?);
        let mut file = File::create(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&tmp, dir.join(FILE))?;
        File::open(dir)?.sync_all()?;
        Ok(StateLog { file: Arc::new(file), len: bytes.len() as u64 })
    }

    /// Add a record. It survives the end of this process, but a power loss
    /// only once `file` is synced. After an error, also of that sync, the end
    /// of the file is undefined: do not append to this log any more.
    pub fn append(&mut self, payload: &[u8]) -> io::Result<()> {
        let bytes = record(payload)?;
        (&*self.file).write_all(&bytes)?;
        self.len += bytes.len() as u64;
        Ok(())
    }

    pub fn size(&self) -> u64 {
        self.len
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Contents {
    pub records: Vec<Vec<u8>>,
    /// There is something after `records` that cannot be read.
    pub damaged: bool,
}

/// Read the log of snapshot `base`; empty if there is none.
pub fn read(dir: &Path, base: &SnapshotId) -> io::Result<Contents> {
    let bytes = match fs::read(dir.join(FILE)) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Contents::default()),
        Err(e) => return Err(e),
    };
    let mut out = Contents::default();
    if bytes.len() < HEADER || &bytes[..MAGIC.len()] != MAGIC {
        out.damaged = true;
        return Ok(out);
    }
    if bytes[MAGIC.len()..HEADER] != base[..] {
        return Ok(out);
    }
    let mut rest = &bytes[HEADER..];
    while !rest.is_empty() {
        let payload = rest.split_at_checked(RECORD_HEADER).and_then(|(head, body)| {
            let len = u32::from_be_bytes(head[..4].try_into().unwrap()) as usize;
            body.get(..len).filter(|p| checksum(p) == head[4..])
        });
        let Some(payload) = payload else {
            out.damaged = true;
            break;
        };
        out.records.push(payload.to_vec());
        rest = &rest[RECORD_HEADER + payload.len()..];
    }
    Ok(out)
}

/// Copy the log, if there is one, to `state.log.WHY-*` for manual recovery.
pub fn keep_copy(dir: &Path, why: &str) -> io::Result<()> {
    let to = dir.join(format!("{FILE}.{why}-{}", crate::cache::now_ms()));
    match fs::copy(dir.join(FILE), &to) {
        Ok(_) => {
            File::open(&to)?.sync_all()?;
            tracing::warn!("a copy of the state log is kept as {}", to.display());
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Delete the log after its changes were included in a new snapshot. If that
/// fails it is merely ignored from now on.
pub fn remove(dir: &Path) {
    let _ = fs::remove_file(dir.join(FILE));
}
