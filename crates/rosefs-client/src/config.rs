//! Client configuration (`/etc/rosefs/client.toml`), share URLs and mount options.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, bail};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};

pub use crate::cache::EvictionPolicy;
use crate::trust::KnownServers;

pub const DEFAULT_CONFIG: &str = "/etc/rosefs/client.toml";
pub const URL_SCHEME: &str = "rosefs://";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Encryption {
    /// TLS; the server certificate must be trusted (fingerprint or CA).
    Tls,
    /// Encrypted with keys derived from the token; no certificates.
    Token,
    /// Plain TCP: data readable and alterable on the way.
    None,
    /// Through the system's `ssh`, see [`crate::ssh`].
    Ssh,
}

/// How to log in with `encryption = "ssh"`. What is not set is up to the
/// configuration of `ssh`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SshOptions {
    pub user: Option<String>,
    /// Private key. It must be usable without a passphrase, or by an agent.
    pub key: Option<PathBuf>,
    pub port: Option<u16>,
}

/// What to do when local changes made offline (or by a non-cooperating
/// actor) clash with a newer server version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConflictPolicy {
    /// Keep the server file; upload the local one as `name (conflict …).ext`.
    KeepBoth,
    /// Keep the server file; move the local one into the cache's `conflicts/` dir.
    ServerWins,
    /// Overwrite the server file with the local one.
    ClientWins,
    /// Whichever has the newer mtime wins; the loser is handled like server-wins.
    NewestWins,
}

impl std::str::FromStr for ConflictPolicy {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        Ok(match s {
            "keep-both" => ConflictPolicy::KeepBoth,
            "server-wins" => ConflictPolicy::ServerWins,
            "client-wins" => ConflictPolicy::ClientWins,
            "newest-wins" => ConflictPolicy::NewestWins,
            _ => bail!("unknown conflict policy {s:?}"),
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    #[serde(default)]
    pub defaults: Defaults,
    /// Per-server settings, keyed by the host used in `rosefs://HOST/share`.
    #[serde(default)]
    pub server: BTreeMap<String, ServerEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Defaults {
    pub cache_dir: PathBuf,
    pub conflict_policy: ConflictPolicy,
    pub encryption: Encryption,
    /// How long the kernel may cache attributes and lookups.
    pub attr_ttl_secs: u64,
    /// How long cached metadata is trusted before asking the server again.
    pub metadata_ttl_secs: u64,
    /// Interval of reconnect attempts and keep-alive pings.
    pub reconnect_secs: u64,
    pub connect_timeout_secs: u64,
    pub io_timeout_secs: u64,
    /// Shown to other actors in "file is being written by …" errors. Defaults to the hostname.
    pub client_name: Option<String>,
    /// Maximum size of each mount's cache: bytes or "500M", "10G", "1.5T"
    /// (binary units). 0 = unlimited. Files with unsynced changes or open
    /// handles are never evicted, so the cache may exceed it temporarily.
    #[serde(deserialize_with = "de_size")]
    pub cache_max_size: u64,
    /// lru | lfu | fifo | largest-first
    pub eviction_policy: EvictionPolicy,
    /// When over the limit, evict down to this fraction of it (hysteresis).
    pub cache_low_watermark: f64,
    /// Trusted / revoked server certificates, managed with `rosefs trust`.
    pub known_servers: PathBuf,
    /// Pre-trust certificates the server announces for rotation (they arrive
    /// over an already-verified connection).
    pub accept_rotation: bool,
    /// Ask the server for zstd-compressed frames. What is actually compressed
    /// is decided per share on the server (all | metadata | off).
    pub compression: bool,
    /// Threads serving FUSE requests. More are started while all of them wait.
    pub threads: usize,
    /// Read-ahead for sequential reads of partially cached files ("4M").
    #[serde(deserialize_with = "de_size")]
    pub readahead: u64,
    /// Opening a file for writing fetches what is missing of it if that is not
    /// more than this. Larger files are changed in place: only the blocks that
    /// are touched are fetched. 0 = always fetch everything.
    #[serde(deserialize_with = "de_size")]
    pub write_fetch_limit: u64,
}

impl Default for Defaults {
    fn default() -> Self {
        Defaults {
            cache_dir: "/var/cache/rosefs".into(),
            conflict_policy: ConflictPolicy::KeepBoth,
            encryption: Encryption::Tls,
            attr_ttl_secs: 1,
            metadata_ttl_secs: 3,
            reconnect_secs: 5,
            connect_timeout_secs: 5,
            io_timeout_secs: 30,
            client_name: None,
            cache_max_size: 10 << 30,
            eviction_policy: EvictionPolicy::Lru,
            cache_low_watermark: 0.9,
            known_servers: "/etc/rosefs/known_servers.toml".into(),
            accept_rotation: true,
            compression: true,
            threads: 8,
            readahead: 4 << 20,
            write_fetch_limit: 16 << 20,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerEntry {
    /// `host[:port]` to connect to; defaults to the table key.
    pub address: Option<String>,
    pub token_file: Option<PathBuf>,
    /// Inline token (prefer `token_file` with mode 0600).
    pub token: Option<String>,
    pub encryption: Option<Encryption>,
    /// SSH user and private key for `encryption = "ssh"` (default: as `ssh`
    /// is configured).
    pub ssh_user: Option<String>,
    pub ssh_key: Option<PathBuf>,
    /// zstd compression for this server, independent of `encryption`.
    pub compression: Option<bool>,
    /// Pinned server certificate fingerprint. Prefer `rosefs trust add`,
    /// which stores it in `known_servers` and supports rotation/revocation.
    pub fingerprint: Option<String>,
    /// Additional pinned fingerprints (e.g. old and new during rotation).
    #[serde(default)]
    pub fingerprints: Vec<String>,
    /// Never accept these, even if trusted elsewhere.
    #[serde(default)]
    pub revoked_fingerprints: Vec<String>,
    /// Alternatively verify the server against this CA bundle (PEM).
    pub ca_file: Option<PathBuf>,
    pub conflict_policy: Option<ConflictPolicy>,
    #[serde(default, deserialize_with = "de_opt_size")]
    pub cache_max_size: Option<u64>,
    pub eviction_policy: Option<EvictionPolicy>,
}

/// Parse "123", "512K", "100M", "1.5G", "2T" (binary units; `B`/`iB` suffixes accepted).
pub fn parse_size(s: &str) -> anyhow::Result<u64> {
    let t = s.trim();
    let split = t.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let num: f64 = num.parse().with_context(|| format!("invalid size {s:?}"))?;
    let unit = unit.trim().to_ascii_uppercase();
    let unit = unit.trim_end_matches('B').trim_end_matches('I');
    let mult: u64 = match unit {
        "" => 1,
        "K" => 1 << 10,
        "M" => 1 << 20,
        "G" => 1 << 30,
        "T" => 1 << 40,
        _ => bail!("invalid size unit in {s:?}"),
    };
    if num < 0.0 || !num.is_finite() {
        bail!("invalid size {s:?}");
    }
    Ok((num * mult as f64) as u64)
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SizeRepr {
    Num(u64),
    Text(String),
}

fn de_size<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    match SizeRepr::deserialize(d)? {
        SizeRepr::Num(n) => Ok(n),
        SizeRepr::Text(t) => parse_size(&t).map_err(serde::de::Error::custom),
    }
}

fn de_opt_size<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    de_size(d).map(Some)
}

/// `host:port` key for a share URL or address, as used by `known_servers`.
/// `HOST` is mapped through `[server.HOST] address`, whose port a given one
/// replaces: this must be the address that [`MountSpec::resolve`] finds.
pub fn server_address(target: &str, cfg: &ClientConfig) -> anyhow::Result<String> {
    let (host, port) = match target.strip_prefix(URL_SCHEME) {
        Some(_) => {
            let u = ShareUrl::parse(target)?;
            (u.host, u.port)
        }
        None => split_host_port(target)?,
    };
    let (host, port) = match cfg.server.get(&host).and_then(|e| e.address.as_deref()) {
        Some(addr) => {
            let (h, p) = split_host_port(addr)?;
            (h, port.or(p))
        }
        None => (host, port),
    };
    Ok(format_address(&host, port.unwrap_or(rosefs_proto::DEFAULT_PORT)))
}

pub fn format_address(host: &str, port: u16) -> String {
    let host = host.to_ascii_lowercase();
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

impl ClientConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).with_context(|| format!("parsing {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(ClientConfig::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }
}

/// Parsed `rosefs://host[:port]/share`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareUrl {
    pub host: String,
    pub port: Option<u16>,
    pub share: String,
}

impl ShareUrl {
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let rest = s.strip_prefix(URL_SCHEME).with_context(|| format!("{s:?} must start with {URL_SCHEME}"))?;
        let (authority, share) = rest.split_once('/').with_context(|| format!("{s:?} lacks a /share part"))?;
        let share = share.trim_end_matches('/');
        if !rosefs_proto::path::valid_name(share) {
            bail!("invalid share name in {s:?}");
        }
        let (host, port) = split_host_port(authority)?;
        if host.is_empty() {
            bail!("missing host in {s:?}");
        }
        Ok(ShareUrl { host, port, share: share.to_string() })
    }
}

/// Split `host`, `host:port`, `[v6]` or `[v6]:port`.
pub fn split_host_port(s: &str) -> anyhow::Result<(String, Option<u16>)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']').context("unterminated [ in address")?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse().context("invalid port")?),
            None if after.is_empty() => None,
            None => bail!("garbage after ] in address"),
        };
        return Ok((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => Ok((h.to_string(), Some(p.parse().context("invalid port")?))),
        _ => Ok((s.to_string(), None)),
    }
}

/// Everything needed to run one mount, merged from URL, config and options.
#[derive(Debug, Clone)]
pub struct MountSpec {
    pub what: String,
    pub mountpoint: PathBuf,
    pub host: String,
    pub port: u16,
    pub share: String,
    pub token: String,
    pub encryption: Encryption,
    pub ssh: SshOptions,
    /// Fingerprints pinned in client.toml / mount options (the `known_servers`
    /// store is consulted on every connect in addition to these).
    pub fingerprints: Vec<String>,
    pub revoked_fingerprints: Vec<String>,
    pub ca_file: Option<PathBuf>,
    pub known_servers: PathBuf,
    pub accept_rotation: bool,
    /// Cache directory of this mount (already specific to host/port/share).
    pub cache_dir: PathBuf,
    /// Where earlier versions kept it, possibly together with other shares.
    pub former_cache_dir: Option<PathBuf>,
    pub cache_max_size: u64,
    pub eviction_policy: EvictionPolicy,
    pub cache_low_watermark: f64,
    pub conflict_policy: ConflictPolicy,
    pub attr_ttl: Duration,
    pub metadata_ttl: Duration,
    pub reconnect: Duration,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    pub compression: bool,
    pub threads: usize,
    pub readahead: u64,
    pub write_fetch_limit: u64,
    pub client_name: String,
    pub uid: u32,
    pub gid: u32,
    pub read_only: bool,
    pub allow_other: bool,
    pub noexec: bool,
    pub nosuid: bool,
    pub nodev: bool,
}

/// The names and values in a comma-separated `-o` option string.
fn parse_options(options: &str) -> Vec<(String, Option<String>)> {
    let options = options.split(',').map(str::trim).filter(|o| !o.is_empty());
    options
        .map(|o| match o.split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (o.to_string(), None),
        })
        .collect()
}

/// Options that mount(8)/systemd pass along and that we accept silently.
fn ignored_option(key: &str) -> bool {
    matches!(
        key,
        "defaults" | "auto" | "noauto" | "nofail" | "_netdev" | "user" | "nouser" | "users" | "owner" | "group"
            | "comment" | "atime" | "noatime" | "relatime" | "norelatime" | "strictatime" | "lazytime"
            | "diratime" | "nodiratime" | "sync" | "async" | "dirsync" | "loud" | "silent"
    ) || key.starts_with("x-")
}

impl MountSpec {
    /// Build a spec from `what` (`rosefs://…`), the mountpoint and a
    /// comma-separated `-o` option string.
    pub fn resolve(what: &str, mountpoint: &Path, options: &str) -> anyhow::Result<Self> {
        let url = ShareUrl::parse(what)?;
        let opts = parse_options(options);
        let config_path = opts
            .iter()
            .rfind(|(k, _)| k == "config")
            .and_then(|(_, v)| v.clone())
            .map(PathBuf::from)
            .unwrap_or_else(|| DEFAULT_CONFIG.into());
        let cfg = ClientConfig::load(&config_path)?;
        let entry = cfg.server.get(&url.host);
        let (host, port) = match entry.and_then(|e| e.address.as_deref()) {
            Some(addr) => split_host_port(addr)?,
            None => (url.host.clone(), None),
        };

        let mut spec = MountSpec {
            what: what.to_string(),
            mountpoint: mountpoint.to_path_buf(),
            host,
            share: url.share,
            ..Self::configured(&cfg.defaults, entry)
        };
        let mut token_file = entry.and_then(|e| e.token_file.clone());
        spec.apply_options(opts, &mut token_file)?;

        spec.ssh.port = url.port.or(port);
        spec.port = spec.ssh.port.unwrap_or(match spec.encryption {
            // Unless `ssh` is configured otherwise.
            Encryption::Ssh => 22,
            _ => rosefs_proto::DEFAULT_PORT,
        });
        if let Some(key) = spec.ssh.key.as_mut().filter(|_| spec.encryption == Encryption::Ssh) {
            // `ssh` runs in another directory, and does not say what is missing.
            *key = std::path::absolute(&*key)?;
            std::fs::File::open(&*key).with_context(|| format!("reading ssh_key {}", key.display()))?;
        }
        spec.token = match (entry.and_then(|e| e.token.clone()), token_file) {
            // SSH says who we are.
            _ if spec.encryption == Encryption::Ssh => rosefs_proto::auth::SSH_TOKEN.to_string(),
            (_, Some(f)) => std::fs::read_to_string(&f)
                .with_context(|| format!("reading token file {}", f.display()))?
                .trim()
                .to_string(),
            (Some(t), None) => t,
            (None, None) => bail!(
                "no token for {}: set token_file in [server.{}] of {} or pass -o token_file=…",
                url.host,
                url.host,
                config_path.display()
            ),
        };
        if spec.token.is_empty() {
            bail!("token for {} is empty", url.host);
        }
        spec.check_fingerprints()?;
        spec.choose_cache_dir();
        Ok(spec)
    }

    /// What the configuration says, without what `resolve` finds out itself.
    fn configured(d: &Defaults, entry: Option<&ServerEntry>) -> Self {
        // SAFETY: getuid/getgid are always safe.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        MountSpec {
            what: String::new(), // these: see `resolve`
            mountpoint: PathBuf::new(),
            port: 0,
            host: String::new(),
            share: String::new(),
            token: String::new(),
            encryption: entry.and_then(|e| e.encryption).unwrap_or(d.encryption),
            ssh: SshOptions {
                user: entry.and_then(|e| e.ssh_user.clone()),
                key: entry.and_then(|e| e.ssh_key.clone()),
                port: None,
            },
            fingerprints: entry
                .map(|e| e.fingerprint.iter().chain(&e.fingerprints).cloned().collect())
                .unwrap_or_default(),
            revoked_fingerprints: entry.map(|e| e.revoked_fingerprints.clone()).unwrap_or_default(),
            ca_file: entry.and_then(|e| e.ca_file.clone()),
            known_servers: d.known_servers.clone(),
            accept_rotation: d.accept_rotation,
            cache_dir: d.cache_dir.clone(),
            former_cache_dir: None,
            cache_max_size: entry.and_then(|e| e.cache_max_size).unwrap_or(d.cache_max_size),
            eviction_policy: entry.and_then(|e| e.eviction_policy).unwrap_or(d.eviction_policy),
            cache_low_watermark: d.cache_low_watermark.clamp(0.1, 1.0),
            conflict_policy: entry.and_then(|e| e.conflict_policy).unwrap_or(d.conflict_policy),
            attr_ttl: Duration::from_secs(d.attr_ttl_secs),
            metadata_ttl: Duration::from_secs(d.metadata_ttl_secs),
            reconnect: Duration::from_secs(d.reconnect_secs.max(1)),
            connect_timeout: Duration::from_secs(d.connect_timeout_secs.max(1)),
            io_timeout: Duration::from_secs(d.io_timeout_secs.max(1)),
            compression: entry.and_then(|e| e.compression).unwrap_or(d.compression),
            threads: d.threads.clamp(1, 256),
            readahead: d.readahead,
            write_fetch_limit: d.write_fetch_limit,
            client_name: d.client_name.clone().unwrap_or_else(hostname),
            uid: euid,
            gid: egid,
            read_only: false,
            allow_other: euid == 0,
            noexec: false,
            nosuid: true,
            nodev: true,
        }
    }

    /// Mount options win over the configuration.
    fn apply_options(&mut self, opts: Vec<(String, Option<String>)>, token_file: &mut Option<PathBuf>) -> anyhow::Result<()> {
        for (k, v) in opts {
            let val = || v.clone().with_context(|| format!("option {k} needs a value"));
            match k.as_str() {
                "config" => {}
                "token_file" => *token_file = Some(val()?.into()),
                "fingerprint" => self.fingerprints.push(val()?),
                "cache_max_size" => self.cache_max_size = parse_size(&val()?)?,
                "eviction" | "eviction_policy" => self.eviction_policy = val()?.parse()?,
                "ca_file" => self.ca_file = Some(val()?.into()),
                // mount(8) keeps `encryption=` for itself (once used for loop
                // devices), so it has a second name.
                "encryption" | "transport" => {
                    self.encryption = match val()?.as_str() {
                        "tls" => Encryption::Tls,
                        "token" => Encryption::Token,
                        "none" => Encryption::None,
                        "ssh" => Encryption::Ssh,
                        other => bail!("{k} must be tls, token, ssh or none, got {other:?}"),
                    }
                }
                "ssh_user" => self.ssh.user = Some(val()?),
                "ssh_key" => self.ssh.key = Some(val()?.into()),
                "cache_dir" => self.cache_dir = val()?.into(),
                "threads" => self.threads = val()?.parse::<usize>().context("threads must be numeric")?.clamp(1, 256),
                "readahead" => self.readahead = parse_size(&val()?)?,
                "write_fetch_limit" => self.write_fetch_limit = parse_size(&val()?)?,
                "compression" => self.compression = true,
                "nocompression" => self.compression = false,
                "conflict" | "conflict_policy" => self.conflict_policy = val()?.parse()?,
                "client_name" => self.client_name = val()?,
                "uid" => self.uid = val()?.parse().context("uid must be numeric")?,
                "gid" => self.gid = val()?.parse().context("gid must be numeric")?,
                "ro" => self.read_only = true,
                "rw" => self.read_only = false,
                "allow_other" => self.allow_other = true,
                "noallow_other" => self.allow_other = false,
                "exec" => self.noexec = false,
                "noexec" => self.noexec = true,
                "suid" => self.nosuid = false,
                "nosuid" => self.nosuid = true,
                "dev" => self.nodev = false,
                "nodev" => self.nodev = true,
                "token" => bail!("pass the token via token_file=, not on the command line"),
                k if ignored_option(k) => {}
                other => tracing::warn!("ignoring unknown mount option {other:?}"),
            }
        }
        Ok(())
    }

    /// Whether the fingerprints are valid, and any certificate can be trusted.
    fn check_fingerprints(&self) -> anyhow::Result<()> {
        for fp in self.fingerprints.iter().chain(&self.revoked_fingerprints) {
            crate::trust::canonical(fp)?;
        }
        if self.encryption == Encryption::Tls
            && self.fingerprints.is_empty()
            && self.ca_file.is_none()
            && KnownServers::load(&self.known_servers)?.trusted(&self.address()).is_empty()
        {
            bail!(
                "no trusted certificate for {addr}: run `rosefs trust add {addr}` (or set ca_file)",
                addr = self.address()
            );
        }
        Ok(())
    }

    /// Give the share a directory of its own below `cache_dir`.
    fn choose_cache_dir(&mut self) {
        let name = match (&self.ssh.user, self.encryption) {
            // Shares may be in the home directory of the user.
            (Some(user), Encryption::Ssh) => cache_dir_name(&format!("{user}@{}", self.host), self.port, &self.share),
            _ => cache_dir_name(&self.host, self.port, &self.share),
        };
        if self.encryption != Encryption::Ssh {
            let former = former_cache_dir_name(&self.host, self.port, &self.share);
            self.former_cache_dir = (former != name).then(|| self.cache_dir.join(former));
        }
        self.cache_dir = self.cache_dir.join(name);
    }

    /// `host:port`; also the key in `known_servers`.
    pub fn address(&self) -> String {
        format_address(&self.host, self.port)
    }
}

/// Name of the directory below `cache_dir` for the cache of a share. Where the
/// readable name could mean another share as well, a hash is appended: two
/// shares in one cache would get each other's files.
fn cache_dir_name(host: &str, port: u16, share: &str) -> String {
    let plain = format!("{host}-{port}-{share}");
    let readable = former_cache_dir_name(host, port, share);
    // "nas-1-2-x" is share "2-x" of nas:1 or share "x" of nas-1:2.
    let digits = share.bytes().take_while(u8::is_ascii_digit).count();
    let ambiguous = digits > 0 && share[digits..].starts_with('-');
    if readable == plain && !ambiguous && plain.len() <= 200 {
        return plain;
    }
    let hash = hex::encode(Sha256::digest(format!("{host}\0{port}\0{share}")));
    format!("{}-{}", &readable[..readable.len().min(200)], &hash[..16])
}

/// The name as it was before the hash was added; pure ASCII.
fn former_cache_dir_name(host: &str, port: u16, share: &str) -> String {
    format!("{host}-{port}-{share}")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_' { c } else { '_' })
        .collect()
}

pub fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_else(|_| "rosefs-client".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = ShareUrl::parse("rosefs://nas/docs").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.share.as_str()), ("nas", None, "docs"));
        let u = ShareUrl::parse("rosefs://10.0.0.2:9000/media/").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("10.0.0.2", Some(9000)));
        let u = ShareUrl::parse("rosefs://[::1]:7420/x").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("::1", Some(7420)));
        assert!(ShareUrl::parse("rosefs://nas/a/b").is_err());
        assert!(ShareUrl::parse("smb://nas/a").is_err());
    }

    #[test]
    fn example_config_parses() {
        let cfg: ClientConfig = toml::from_str(include_str!("../../../dist/config/client.toml")).unwrap();
        assert!(cfg.server.contains_key("nas"));
    }

    #[test]
    fn resolve_spec() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        std::fs::write(&tok, "rfs_abc\n").unwrap();
        let cfg = dir.path().join("client.toml");
        std::fs::write(
            &cfg,
            format!(
                "[defaults]\ncache_dir = \"/tmp/c\"\ncache_max_size = \"1.5G\"\neviction_policy = \"lfu\"\n\
                 known_servers = \"{}/known.toml\"\n\
                 [server.nas]\naddress = \"10.1.1.1:7000\"\ntoken_file = \"{}\"\nfingerprint = \"sha256:{}\"\n\
                 encryption = \"tls\"\ncompression = false\n",
                dir.path().display(),
                tok.display(),
                "ab".repeat(32)
            ),
        )
        .unwrap();
        let spec = MountSpec::resolve(
            "rosefs://nas/docs",
            Path::new("/mnt/docs"),
            &format!("config={},_netdev,x-systemd.automount,ro,uid=1000,conflict=server-wins", cfg.display()),
        )
        .unwrap();
        assert_eq!(spec.token, "rfs_abc");
        assert_eq!(spec.address(), "10.1.1.1:7000");
        assert!(spec.read_only);
        assert_eq!(spec.uid, 1000);
        assert_eq!(spec.conflict_policy, ConflictPolicy::ServerWins);
        assert_eq!(spec.cache_dir, Path::new("/tmp/c/10.1.1.1-7000-docs"));
        assert_eq!(spec.cache_max_size, 3 << 29);
        assert_eq!(spec.eviction_policy, EvictionPolicy::Lfu);
        assert_eq!(spec.fingerprints.len(), 1);
        // Compression is set per server, independently of encryption.
        assert_eq!((spec.encryption, spec.compression), (Encryption::Tls, false));
        // Mount options override the config.
        let spec = MountSpec::resolve(
            "rosefs://nas/docs",
            Path::new("/mnt/docs"),
            &format!("config={},cache_max_size=0,eviction=largest-first,compression,encryption=none", cfg.display()),
        )
        .unwrap();
        assert_eq!((spec.cache_max_size, spec.eviction_policy), (0, EvictionPolicy::LargestFirst));
        assert_eq!((spec.encryption, spec.compression), (Encryption::None, true));
        // The last one counts, as for every other option.
        let options = format!("config=/nonexistent,config={}", cfg.display());
        MountSpec::resolve("rosefs://nas/docs", Path::new("/mnt/docs"), &options).unwrap();
    }

    #[test]
    fn resolve_ssh() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        let write = |name: &str, text: &str| std::fs::write(dir.path().join(name), text).unwrap();
        write("key", "");
        write("other", "");
        let resolve = |url: &str, options: &str| {
            MountSpec::resolve(url, Path::new("/mnt/docs"), &format!("config={d}/client.toml{options}"))
        };
        let key = |name: &str| Some(dir.path().join(name));
        write(
            "client.toml",
            &format!("[server.nas]\naddress = \"nas.lan:2222\"\nencryption = \"ssh\"\nssh_user = \"me\"\nssh_key = \"{d}/key\"\n"),
        );
        // No token. The port is that of SSH.
        let spec = resolve("rosefs://nas/docs", "").unwrap();
        assert_eq!((spec.encryption, spec.address().as_str()), (Encryption::Ssh, "nas.lan:2222"));
        assert_eq!(spec.ssh, SshOptions { user: Some("me".into()), key: key("key"), port: Some(2222) });
        // Without any configuration, too.
        let bare = resolve("rosefs://other/docs", ",transport=ssh").unwrap();
        assert_eq!((bare.port, &bare.ssh), (22, &SshOptions::default()));
        // Mount options override the config.
        let theirs = resolve("rosefs://nas/docs", &format!(",ssh_user=you,ssh_key={d}/other")).unwrap();
        assert_eq!(theirs.ssh, SshOptions { user: Some("you".into()), key: key("other"), port: Some(2222) });
        // Users have different files under the same name.
        assert_ne!(theirs.cache_dir, spec.cache_dir);
        // `ssh` would only say that the login was refused.
        let e = format!("{:#}", resolve("rosefs://nas/docs", ",ssh_key=/nonexistent/key").unwrap_err());
        assert!(e.contains("/nonexistent/key"), "{e}");
        // The other modes still need a token.
        assert!(resolve("rosefs://nas/docs", ",encryption=token").is_err());
    }

    #[test]
    fn cache_dirs_are_unique() {
        // Existing caches keep their place.
        assert_eq!(cache_dir_name("nas.lan", 7420, "docs"), "nas.lan-7420-docs");
        assert_eq!(cache_dir_name("web-01", 7420, "my_docs-2"), "web-01-7420-my_docs-2");
        let long = "я".repeat(120);
        let targets = [
            ("nas", 1, "Фото"),
            ("nas", 1, "Кино"),
            ("nas", 1, "____"),
            ("nas", 1, "a b"),
            ("nas", 1, "a_b"),
            ("nas", 1, "2-x"),
            ("nas-1", 2, "x"),
            ("::1", 1, "x"),
            ("__1", 1, "x"),
            ("nas", 1, long.as_str()),
        ];
        let names: std::collections::BTreeSet<_> = targets.iter().map(|(h, p, s)| cache_dir_name(h, *p, s)).collect();
        assert_eq!(names.len(), targets.len(), "{names:?}");
        for n in &names {
            assert!(n.len() <= 255 && rosefs_proto::path::valid_name(n) && n.is_ascii(), "{n}");
        }
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("0").unwrap(), 0);
        assert_eq!(parse_size("512").unwrap(), 512);
        assert_eq!(parse_size("4K").unwrap(), 4096);
        assert_eq!(parse_size("100MiB").unwrap(), 100 << 20);
        assert_eq!(parse_size("10 GB").unwrap(), 10 << 30);
        assert_eq!(parse_size("1.5g").unwrap(), 3 << 29);
        assert!(parse_size("10X").is_err());
        assert!(parse_size("abc").is_err());
    }

    #[test]
    fn trust_addresses() {
        let cfg: ClientConfig = toml::from_str("[server.nas]\naddress = \"NAS.lan:9000\"\n").unwrap();
        assert_eq!(server_address("rosefs://nas/docs", &cfg).unwrap(), "nas.lan:9000");
        assert_eq!(server_address("nas", &cfg).unwrap(), "nas.lan:9000");
        // As `MountSpec::resolve`: a port in the URL replaces only the port.
        assert_eq!(server_address("rosefs://nas:1234/docs", &cfg).unwrap(), "nas.lan:1234");
        assert_eq!(server_address("nas:1234", &cfg).unwrap(), "nas.lan:1234");
        assert_eq!(server_address("other", &cfg).unwrap(), "other:7420");
        assert_eq!(server_address("[::1]:1", &cfg).unwrap(), "[::1]:1");
    }
}
