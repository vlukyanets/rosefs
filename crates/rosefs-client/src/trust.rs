//! Trusted server certificates (`/etc/rosefs/known_servers.toml`), similar to
//! SSH's `known_hosts`.
//!
//! A server address (`host:port`) may have several trusted fingerprints at
//! once (needed during certificate rotation) and any number of revoked ones.
//! Revocation always wins, including over fingerprints listed in
//! `client.toml`. The file is re-read on every connection attempt, so
//! `rosefs trust …` takes effect for running mounts without a remount.
//!
//! ```toml
//! [[server]]
//! address = "nas.lan:7420"
//! fingerprint = "sha256:…"
//! status = "trusted"        # or "revoked"
//! source = "manual"         # manual | announced
//! added_at = 1796000000
//! ```

use std::{
    io::Write,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Trusted,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownServer {
    pub address: String,
    pub fingerprint: String,
    pub status: Status,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub added_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownServers {
    #[serde(default)]
    pub server: Vec<KnownServer>,
}

fn directory(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn canonical(fp: &str) -> anyhow::Result<String> {
    rosefs_proto::normalize_fingerprint(fp).with_context(|| format!("{fp:?} is not a SHA-256 fingerprint"))
}

impl KnownServers {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).with_context(|| format!("parsing {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Change the file with `change`, which says whether there is anything to
    /// save. Clients and `rosefs trust` do this at any time: one after another,
    /// or a revocation could get lost.
    pub fn update<T>(path: &Path, change: impl FnOnce(&mut Self) -> anyhow::Result<(bool, T)>) -> anyhow::Result<T> {
        let dir = directory(path);
        std::fs::create_dir_all(dir)?;
        let lock = std::fs::File::open(dir)?;
        // SAFETY: flock on a valid fd.
        while unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&lock), libc::LOCK_EX) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e).with_context(|| format!("locking {}", dir.display()));
            }
        }
        let mut known = Self::load(path)?;
        let (changed, result) = change(&mut known)?;
        if changed {
            known.save(path)?;
        }
        Ok(result)
    }

    fn save(&self, path: &Path) -> anyhow::Result<()> {
        let mut tmp_name = path.as_os_str().to_owned();
        tmp_name.push(".tmp");
        let tmp = std::path::PathBuf::from(tmp_name);
        let mut f = std::fs::File::create(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
        f.write_all(b"# RoseFS trusted server certificates. Managed by `rosefs trust`.\n\n")?;
        f.write_all(toml::to_string_pretty(self)?.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(directory(path))?.sync_all()?;
        Ok(())
    }

    fn with_status(&self, address: &str, status: Status) -> Vec<String> {
        self.server.iter().filter(|s| s.address == address && s.status == status).map(|s| s.fingerprint.clone()).collect()
    }

    pub fn trusted(&self, address: &str) -> Vec<String> {
        let revoked = self.revoked(address);
        self.with_status(address, Status::Trusted).into_iter().filter(|f| !revoked.contains(f)).collect()
    }

    pub fn revoked(&self, address: &str) -> Vec<String> {
        self.with_status(address, Status::Revoked)
    }

    /// Trust `fp` for `address`. Returns `Ok(false)` if it already was trusted.
    /// A revoked fingerprint is refused: remove the revocation explicitly first.
    pub fn trust(&mut self, address: &str, fp: &str, source: &str) -> anyhow::Result<bool> {
        let fp = canonical(fp)?;
        if self.revoked(address).contains(&fp) {
            bail!("{fp} is revoked for {address}; run `rosefs trust remove {address} {fp}` first if this is intended");
        }
        if self.trusted(address).contains(&fp) {
            return Ok(false);
        }
        self.server.push(KnownServer {
            address: address.to_string(),
            fingerprint: fp,
            status: Status::Trusted,
            source: source.to_string(),
            added_at: now(),
        });
        Ok(true)
    }

    /// Revoke `fp` for `address` (works for fingerprints never trusted, too).
    pub fn revoke(&mut self, address: &str, fp: &str) -> anyhow::Result<()> {
        let fp = canonical(fp)?;
        self.server.retain(|s| !(s.address == address && s.fingerprint == fp));
        self.server.push(KnownServer {
            address: address.to_string(),
            fingerprint: fp,
            status: Status::Revoked,
            source: "manual".into(),
            added_at: now(),
        });
        Ok(())
    }

    /// Forget `fp` for `address` entirely (trusted or revoked). Returns how many entries were removed.
    pub fn remove(&mut self, address: &str, fp: &str) -> anyhow::Result<usize> {
        let fp = canonical(fp)?;
        let before = self.server.len();
        self.server.retain(|s| !(s.address == address && s.fingerprint == fp));
        Ok(before - self.server.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "nas:7420";

    fn fp(n: u8) -> String {
        format!("sha256:{}", hex::encode([n; 32]))
    }

    #[test]
    fn trust_rotate_revoke() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("known.toml");
        let mut k = KnownServers::load(&path).unwrap();
        assert!(k.trust(A, &fp(1), "manual").unwrap());
        assert!(!k.trust(A, &fp(1).to_uppercase().replace("SHA256:", "sha256:"), "manual").unwrap());
        assert!(k.trust(A, &fp(2), "announced").unwrap());
        assert_eq!(k.trusted(A), vec![fp(1), fp(2)]);
        assert!(k.trusted("other:7420").is_empty());

        k.revoke(A, &fp(1)).unwrap();
        assert_eq!(k.trusted(A), vec![fp(2)]);
        assert_eq!(k.revoked(A), vec![fp(1)]);
        assert!(k.trust(A, &fp(1), "announced").is_err(), "revocation must win");

        k.save(&path).unwrap();
        let mut k = KnownServers::load(&path).unwrap();
        assert_eq!(k.revoked(A), vec![fp(1)]);
        assert_eq!(k.remove(A, &fp(1)).unwrap(), 1);
        assert!(k.trust(A, &fp(1), "manual").unwrap());
        assert!(k.trust(A, "not-a-fingerprint", "manual").is_err());
    }
}
