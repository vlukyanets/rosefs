//! Token store (`tokens.toml`). Only SHA-256 hashes of tokens are stored.
//!
//! ```toml
//! [[token]]
//! name = "laptop"
//! hash = "sha256:…"
//! expires_at = 1798761600   # optional, unix seconds
//! [token.shares]
//! docs = "rw"
//! "*" = "ro"                # wildcard: every other share
//! ```

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use rand::RngCore;
use rosefs_proto::{Access, ErrorKind};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const TOKEN_PREFIX: &str = "rfs_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShareAccess {
    #[serde(rename = "ro")]
    ReadOnly,
    #[serde(rename = "rw")]
    ReadWrite,
}

impl ShareAccess {
    pub fn to_access(self) -> Access {
        match self {
            ShareAccess::ReadOnly => Access::ReadOnly,
            ShareAccess::ReadWrite => Access::ReadWrite,
        }
    }
}

impl std::str::FromStr for ShareAccess {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s {
            "ro" => Ok(ShareAccess::ReadOnly),
            "rw" => Ok(ShareAccess::ReadWrite),
            _ => bail!("access must be \"ro\" or \"rw\", got {s:?}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenEntry {
    pub name: String,
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub shares: BTreeMap<String, ShareAccess>,
}

impl TokenEntry {
    pub fn access_for(&self, share: &str) -> Option<ShareAccess> {
        self.shares.get(share).or_else(|| self.shares.get("*")).copied()
    }

    pub fn expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenFile {
    #[serde(default)]
    pub token: Vec<TokenEntry>,
}

impl TokenFile {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).with_context(|| format!("parsing {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(TokenFile::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Keeps other commands from changing the file at the same time, until
    /// the result is dropped. To be taken before `load`.
    pub fn lock(path: &Path) -> anyhow::Result<std::fs::File> {
        let dir = directory(path);
        std::fs::create_dir_all(dir)?;
        let f = std::fs::File::open(dir)?;
        // SAFETY: flock on a valid fd.
        while unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&f), libc::LOCK_EX) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e).with_context(|| format!("locking {}", dir.display()));
            }
        }
        Ok(f)
    }

    /// Atomically write the file. It keeps its owner and mode: the daemon may
    /// run as another user than who manages the tokens. A new one gets 0600.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        use std::{
            io::Write,
            os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown},
        };
        let text = toml::to_string_pretty(self)?;
        let tmp = path.with_extension("toml.tmp");
        let dir = directory(path);
        std::fs::create_dir_all(dir)?;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(b"# RoseFS access tokens. Managed by `rosefsd token`; only hashes are stored.\n\n")?;
        f.write_all(text.as_bytes())?;
        if let Ok(old) = std::fs::metadata(path) {
            let new = f.metadata()?;
            if (old.uid(), old.gid()) != (new.uid(), new.gid()) {
                fchown(&f, Some(old.uid()), Some(old.gid()))
                    .with_context(|| format!("giving {} to the owner of the old file", tmp.display()))?;
            }
            f.set_permissions(std::fs::Permissions::from_mode(old.mode() & 0o777))?;
        }
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        // Or a power loss could bring back a revoked token.
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    }
}

fn directory(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

pub fn hash_token(token: &str) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(token.trim().as_bytes())))
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("{TOKEN_PREFIX}{}", hex::encode(bytes))
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Token store that transparently reloads the file when it changes on disk,
/// so `rosefsd token add/revoke` take effect without restarting the daemon.
pub struct TokenStore {
    path: PathBuf,
    cached: Mutex<Cached>,
}

struct Cached {
    stamp: Stamp,
    /// `None`: the file could not be read. It may have been changed to
    /// withdraw a token, so none is accepted until it can be.
    file: Option<TokenFile>,
}

/// Tells one state of the file from another.
type Stamp = Option<(SystemTime, u64, u64)>;

fn stamp(path: &Path) -> Stamp {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.ino(), m.len()))
}

#[derive(Debug, Clone)]
pub struct Authenticated {
    pub token_name: String,
    pub access: ShareAccess,
}

impl TokenStore {
    pub fn new(path: PathBuf) -> anyhow::Result<Self> {
        let stamp = stamp(&path);
        let file = Some(TokenFile::load(&path)?);
        Ok(TokenStore { path, cached: Mutex::new(Cached { stamp, file }) })
    }

    /// The current content of the file, `None` if it cannot be read.
    fn current(&self) -> MutexGuard<'_, Cached> {
        let mut cached = self.cached.lock().unwrap();
        let stamp = stamp(&self.path);
        // One that could not be read is tried again: its permissions may have changed.
        if stamp != cached.stamp || cached.file.is_none() {
            let known = stamp == cached.stamp;
            cached.stamp = stamp;
            cached.file = match TokenFile::load(&self.path) {
                Ok(file) => {
                    tracing::info!(path = %self.path.display(), "reloaded token file");
                    Some(file)
                }
                Err(e) => {
                    if !known {
                        tracing::error!("nobody can log in until this is corrected: {e:#}");
                    }
                    None
                }
            };
        }
        cached
    }

    /// Whether the token with this stored key still gives `access` to `share`.
    /// As long as the file cannot be read nothing is known to have changed.
    pub fn still_grants(&self, stored: &[u8; 32], share: &str, access: ShareAccess) -> bool {
        let cached = self.current();
        let Some(file) = &cached.file else { return true };
        let entry = file.token.iter().find(|t| rosefs_proto::auth::parse_stored_key(&t.hash).as_ref() == Some(stored));
        entry.is_some_and(|t| !t.expired(now_unix()) && t.access_for(share) == Some(access))
    }

    /// Find the token whose stored key satisfies `proves` (see
    /// `rosefs_proto::auth`: clients prove a token without sending it) and
    /// check its access to `share`. Also returns the stored key.
    pub fn authenticate_proof(
        &self,
        share: &str,
        proves: impl Fn(&[u8; 32]) -> bool,
    ) -> Result<(Authenticated, [u8; 32]), (ErrorKind, String)> {
        let cached = self.current();
        let Some(file) = &cached.file else {
            // Clients wait for this to pass.
            return Err((ErrorKind::Busy, "the server cannot read its list of tokens".into()));
        };
        let unauthorized = || (ErrorKind::Unauthorized, "invalid or expired token".to_string());
        let (entry, stored) = file
            .token
            .iter()
            .find_map(|t| rosefs_proto::auth::parse_stored_key(&t.hash).filter(|k| proves(k)).map(|k| (t, k)))
            .ok_or_else(unauthorized)?;
        if entry.expired(now_unix()) {
            return Err(unauthorized());
        }
        let access = entry
            .access_for(share)
            .ok_or_else(|| (ErrorKind::PermissionDenied, format!("token has no access to share {share:?}")))?;
        Ok((Authenticated { token_name: entry.name.clone(), access }, stored))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_flow() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        let token = generate_token();
        let mut file = TokenFile::default();
        file.token.push(TokenEntry {
            name: "laptop".into(),
            hash: hash_token(&token),
            created_at: Some(now_unix()),
            expires_at: None,
            shares: [("docs".to_string(), ShareAccess::ReadWrite), ("*".to_string(), ShareAccess::ReadOnly)].into(),
        });
        file.save(&path).unwrap();

        use rosefs_proto::auth::{Transcript, client_proof, stored_key, verify_client_proof};
        let store = TokenStore::new(path).unwrap();
        let h = Transcript::new().finish();
        let auth = |token: &str, share: &str| {
            let proof = client_proof(token, &h);
            store.authenticate_proof(share, |k| verify_client_proof(k, &h, &proof))
        };
        let (a, stored) = auth(&token, "docs").unwrap();
        assert_eq!((a.access, stored), (ShareAccess::ReadWrite, stored_key(&token)));
        assert_eq!(auth(&token, "media").unwrap().0.access, ShareAccess::ReadOnly);
        assert_eq!(auth("rfs_wrong", "docs").unwrap_err().0, ErrorKind::Unauthorized);
    }

    #[test]
    fn expiry() {
        let e = TokenEntry { name: "x".into(), hash: String::new(), created_at: None, expires_at: Some(10), shares: Default::default() };
        assert!(e.expired(10));
        assert!(!e.expired(9));
    }

    /// The daemon may run as another user than who manages the tokens.
    #[test]
    fn saving_keeps_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tokens.toml");
        let mode = || std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        TokenFile::default().save(&path).unwrap();
        assert_eq!(mode(), 0o600);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        TokenFile::default().save(&path).unwrap();
        assert_eq!(mode(), 0o640);
    }
}
