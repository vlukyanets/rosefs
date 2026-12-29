//! Server configuration (`/etc/rosefs/server.toml`).

use std::{collections::BTreeMap, net::SocketAddr, path::{Path, PathBuf}};

use anyhow::{Context, bail};
use rosefs_proto::Compression;
use serde::Deserialize;

pub const DEFAULT_CONFIG: &str = "/etc/rosefs/server.toml";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub server: ServerSection,
    #[serde(default)]
    pub tls: TlsSection,
    #[serde(default)]
    pub share: BTreeMap<String, ShareConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encryption {
    /// TLS 1.2/1.3 via rustls.
    Tls,
    /// Encrypted with keys derived from each client's token and an
    /// ephemeral key exchange; no certificates (see `rosefs_proto::seal`).
    Token,
    /// Plain TCP. Data and names travel unencrypted and unprotected (tokens
    /// are never sent, only proven): trusted networks only.
    None,
    /// Through SSH: the mode of `rosefsd ssh-session`, switched on by `ssh`,
    /// not one for `encryption`.
    Ssh,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSection {
    #[serde(default = "default_listen")]
    pub listen: Vec<SocketAddr>,
    /// Serve clients with `encryption = "ssh"`: they log in with SSH and start
    /// `rosefsd ssh-session`, which has the rights of the SSH user.
    #[serde(default)]
    pub ssh: bool,
    /// Name announced to clients; defaults to the hostname.
    pub name: Option<String>,
    #[serde(default = "default_tokens_file")]
    pub tokens_file: PathBuf,
    #[serde(default = "default_encryption")]
    pub encryption: Encryption,
    /// A write lease not renewed for this long is dropped.
    #[serde(default = "default_lease_timeout")]
    pub lease_timeout_secs: u64,
    /// Watch shares with inotify and push change notifications to clients.
    #[serde(default = "default_true")]
    pub notifications: bool,
    /// What may be zstd-compressed (if the client asks for compression):
    /// "all" | "metadata" | "off"; `true`/`false` mean "all"/"off".
    /// Default for shares without their own `compression`.
    #[serde(default, deserialize_with = "de_compression")]
    pub compression: Compression,
    /// Clients that may be connected at once.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Requests a single connection may have in flight at once.
    #[serde(default = "default_max_in_flight")]
    pub max_in_flight: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSection {
    #[serde(default = "default_cert")]
    pub cert: PathBuf,
    #[serde(default = "default_key")]
    pub key: PathBuf,
    /// Staged next certificate (`rosefsd tls stage`); its fingerprint is
    /// announced to connected clients until `rosefsd tls activate`.
    #[serde(default = "default_next_cert")]
    pub next_cert: PathBuf,
    #[serde(default = "default_next_key")]
    pub next_key: PathBuf,
}

impl Default for ServerSection {
    fn default() -> Self {
        toml::from_str("").expect("every setting has a default")
    }
}

impl Default for TlsSection {
    fn default() -> Self {
        TlsSection { cert: default_cert(), key: default_key(), next_cert: default_next_cert(), next_key: default_next_key() }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareConfig {
    pub path: PathBuf,
    #[serde(default)]
    pub read_only: bool,
    /// Overrides `server.compression` for this share.
    #[serde(default, deserialize_with = "de_opt_compression")]
    pub compression: Option<Compression>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CompressionSetting {
    Bool(bool),
    Mode(Compression),
}

impl From<CompressionSetting> for Compression {
    fn from(s: CompressionSetting) -> Self {
        match s {
            CompressionSetting::Bool(true) => Compression::All,
            CompressionSetting::Bool(false) => Compression::Off,
            CompressionSetting::Mode(m) => m,
        }
    }
}

fn de_compression<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Compression, D::Error> {
    CompressionSetting::deserialize(d).map(Into::into)
}

fn de_opt_compression<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Compression>, D::Error> {
    de_compression(d).map(Some)
}

fn default_listen() -> Vec<SocketAddr> {
    vec![SocketAddr::from(([0, 0, 0, 0], rosefs_proto::DEFAULT_PORT))]
}
fn default_tokens_file() -> PathBuf {
    "/etc/rosefs/tokens.toml".into()
}
fn default_encryption() -> Encryption {
    Encryption::Tls
}
fn default_true() -> bool {
    true
}
fn default_max_connections() -> usize {
    1024
}
fn default_max_in_flight() -> usize {
    64
}
fn default_lease_timeout() -> u64 {
    60
}
fn default_cert() -> PathBuf {
    "/etc/rosefs/server.crt".into()
}
fn default_key() -> PathBuf {
    "/etc/rosefs/server.key".into()
}
fn default_next_cert() -> PathBuf {
    "/etc/rosefs/server.next.crt".into()
}
fn default_next_key() -> PathBuf {
    "/etc/rosefs/server.next.key".into()
}

impl ServerConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let cfg: ServerConfig = toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.server.listen.is_empty() && !self.server.ssh {
            bail!("server.listen must not be empty (unless all clients use SSH: `ssh = true`)");
        }
        if self.server.encryption == Encryption::Ssh {
            bail!("encryption = \"ssh\" is a setting of clients; here it is `ssh = true` (`encryption` is for the addresses in `listen`)");
        }
        if self.server.lease_timeout_secs < 5 {
            bail!("server.lease_timeout_secs must be at least 5");
        }
        if !(1..=4096).contains(&self.server.max_in_flight) {
            bail!("server.max_in_flight must be between 1 and 4096");
        }
        if self.server.max_connections == 0 {
            bail!("server.max_connections must be at least 1");
        }
        for (name, share) in &self.share {
            if !rosefs_proto::path::valid_name(name) {
                bail!("invalid share name {name:?}");
            }
            if !share.path.is_absolute() {
                bail!("share {name:?}: path must be absolute");
            }
        }
        Ok(())
    }

    /// Compression mode of a share.
    pub fn share_compression(&self, share: &ShareConfig) -> Compression {
        share.compression.unwrap_or(self.server.compression)
    }

}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "rosefs".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_example() {
        let cfg: ServerConfig = toml::from_str(include_str!("../../../dist/config/server.toml")).unwrap();
        cfg.validate().unwrap();
        assert!(cfg.share.contains_key("docs"));
    }

    #[test]
    fn minimal() {
        let cfg: ServerConfig = toml::from_str("[server]\n[share.a]\npath = \"/srv/a\"\n").unwrap();
        assert_eq!(cfg.server.encryption, Encryption::Tls);
        assert_eq!(cfg.server.listen[0].port(), rosefs_proto::DEFAULT_PORT);
        assert_eq!(cfg.server.compression, Compression::All);
    }

    #[test]
    fn ssh_is_enabled_explicitly() {
        let config = |server: &str| toml::from_str::<ServerConfig>(&format!("[server]\n{server}\n")).unwrap();
        assert!(!config("").server.ssh);
        // The daemon is not needed for SSH.
        let only_ssh = config("listen = []\nssh = true");
        only_ssh.validate().unwrap();
        assert!(only_ssh.server.ssh);
        config("listen = []").validate().unwrap_err();
        // What it is called on the client.
        let e = config("encryption = \"ssh\"").validate().unwrap_err().to_string();
        assert!(e.contains("ssh = true"), "{e}");
    }

    #[test]
    fn compression_modes() {
        let cfg: ServerConfig = toml::from_str(
            "[server]\ncompression = \"metadata\"\n\
             [share.a]\npath = \"/srv/a\"\n\
             [share.b]\npath = \"/srv/b\"\ncompression = \"off\"\n\
             [share.c]\npath = \"/srv/c\"\ncompression = true\n",
        )
        .unwrap();
        let mode = |s: &str| cfg.share_compression(&cfg.share[s]);
        assert_eq!((mode("a"), mode("b"), mode("c")), (Compression::Metadata, Compression::Off, Compression::All));
        let old: ServerConfig = toml::from_str("[server]\ncompression = false\n").unwrap();
        assert_eq!(old.server.compression, Compression::Off);
        assert!(toml::from_str::<ServerConfig>("[server]\ncompression = \"fast\"\n").is_err());
    }
}
