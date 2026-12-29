//! TLS for the encrypted transport mode: loading, hot reload and rotation.
//!
//! The server presents one certificate (`[tls] cert`). For rotation a second
//! pair can be *staged* (`next_cert`); its fingerprint is announced to clients
//! in `Welcome::next_fingerprints`, so they trust it before it goes live.
//! `activate` swaps the files; [`TlsState`] notices the change on the next
//! accepted connection and reloads without a restart.

use std::{
    fs,
    io::BufReader,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use anyhow::{Context, anyhow, bail};
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer,
    pem::{self, PemObject},
};

use crate::config::TlsSection;

fn load_certs(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let mut rd = BufReader::new(fs::File::open(path).with_context(|| format!("opening {}", path.display()))?);
    let certs = CertificateDer::pem_reader_iter(&mut rd).collect::<Result<Vec<_>, _>>()?;
    if certs.is_empty() {
        bail!("no certificate found in {}", path.display());
    }
    Ok(certs)
}

pub fn server_config(cert: &Path, key: &Path) -> anyhow::Result<Arc<rustls::ServerConfig>> {
    let certs = load_certs(cert)?;
    let mut rd = BufReader::new(fs::File::open(key).with_context(|| format!("opening {}", key.display()))?);
    let key = PrivateKeyDer::from_pem_reader(&mut rd).map_err(|e| match e {
        pem::Error::NoItemsFound => anyhow!("no private key in {}", key.display()),
        e => anyhow!("reading {}: {e}", key.display()),
    })?;
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

/// Fingerprint of the first certificate in a PEM file.
pub fn fingerprint(cert: &Path) -> anyhow::Result<String> {
    Ok(rosefs_proto::fingerprint(&load_certs(cert)?[0]))
}

fn write_pair(cert: &Path, key: &Path, names: Vec<String>) -> anyhow::Result<String> {
    let ck = rcgen::generate_simple_self_signed(names)?;
    for p in [cert, key] {
        if let Some(dir) = p.parent() {
            fs::create_dir_all(dir)?;
        }
    }
    // Key first, with restrictive permissions; then the certificate.
    let tmp_key = suffixed(key, ".tmp");
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp_key)?;
    std::io::Write::write_all(&mut f, ck.key_pair.serialize_pem().as_bytes())?;
    f.sync_all()?;
    let tmp_cert = suffixed(cert, ".tmp");
    fs::write(&tmp_cert, ck.cert.pem())?;
    fs::rename(&tmp_key, key)?;
    fs::rename(&tmp_cert, cert)?;
    Ok(rosefs_proto::fingerprint(ck.cert.der()))
}

/// Generate the initial self-signed certificate. Clients pin it by fingerprint.
pub fn generate(names: Vec<String>, tls: &TlsSection, force: bool) -> anyhow::Result<String> {
    if !force && (tls.cert.exists() || tls.key.exists()) {
        bail!(
            "{} already exists; use `rosefsd tls stage` + `activate` to rotate without locking clients out (or --force)",
            tls.cert.display()
        );
    }
    write_pair(&tls.cert, &tls.key, names)
}

/// Generate the next certificate; it is announced but not yet used.
pub fn stage(names: Vec<String>, tls: &TlsSection, force: bool) -> anyhow::Result<String> {
    if !force && tls.next_cert.exists() {
        bail!("a staged certificate already exists ({}); use --force to replace it", tls.next_cert.display());
    }
    write_pair(&tls.next_cert, &tls.next_key, names)
}

fn suffixed(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}

fn prev(p: &Path) -> PathBuf {
    suffixed(p, ".prev")
}

/// Make the staged certificate current; the old pair is kept as `*.prev`.
pub fn activate(tls: &TlsSection) -> anyhow::Result<String> {
    if !tls.next_cert.exists() || !tls.next_key.exists() {
        bail!("nothing staged: run `rosefsd tls stage` first");
    }
    // Validate before touching the live files.
    server_config(&tls.next_cert, &tls.next_key).context("staged certificate is unusable")?;
    let fp = fingerprint(&tls.next_cert)?;
    if tls.cert.exists() {
        fs::copy(&tls.cert, prev(&tls.cert))?;
    }
    if tls.key.exists() {
        fs::copy(&tls.key, prev(&tls.key))?;
        let _ = fs::set_permissions(prev(&tls.key), std::os::unix::fs::PermissionsExt::from_mode(0o600));
    }
    fs::rename(&tls.next_key, &tls.key)?;
    fs::rename(&tls.next_cert, &tls.cert)?;
    Ok(fp)
}

type Stamp = [Option<SystemTime>; 3];

struct Loaded {
    stamp: Stamp,
    acceptor: tokio_rustls::TlsAcceptor,
    announce: Vec<String>,
}

/// Current acceptor plus announced fingerprints, reloaded when files change.
pub struct TlsState {
    cfg: TlsSection,
    loaded: Mutex<Loaded>,
}

fn mtime(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

impl TlsState {
    pub fn new(cfg: TlsSection) -> anyhow::Result<Self> {
        let loaded = Self::load(&cfg, Self::stamp(&cfg))?;
        tracing::info!(fingerprint = %fingerprint(&cfg.cert)?, next = ?loaded.announce, "TLS enabled");
        Ok(TlsState { cfg, loaded: Mutex::new(loaded) })
    }

    fn stamp(cfg: &TlsSection) -> Stamp {
        [mtime(&cfg.cert), mtime(&cfg.key), mtime(&cfg.next_cert)]
    }

    /// `stamp` must be from before.
    fn load(cfg: &TlsSection, stamp: Stamp) -> anyhow::Result<Loaded> {
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config(&cfg.cert, &cfg.key)?);
        let announce = match cfg.next_cert.exists() {
            true => match fingerprint(&cfg.next_cert) {
                Ok(fp) => vec![fp],
                Err(e) => {
                    tracing::warn!("ignoring staged certificate: {e:#}");
                    vec![]
                }
            },
            false => vec![],
        };
        Ok(Loaded { stamp, acceptor, announce })
    }

    /// Acceptor and announcement for a new connection.
    pub fn current(&self) -> (tokio_rustls::TlsAcceptor, Vec<String>) {
        let mut l = self.loaded.lock().unwrap();
        let stamp = Self::stamp(&self.cfg);
        if stamp != l.stamp {
            match Self::load(&self.cfg, stamp) {
                Ok(new) => {
                    tracing::info!(next = ?new.announce, "TLS certificate files changed, reloaded");
                    *l = new;
                }
                Err(e) => {
                    tracing::error!("TLS reload failed, keeping the previous certificate: {e:#}");
                    // Not the present one: `activate` may have finished meanwhile.
                    l.stamp = stamp;
                }
            }
        }
        (l.acceptor.clone(), l.announce.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_flow() {
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        let cfg = TlsSection { cert: p("c.crt"), key: p("c.key"), next_cert: p("n.crt"), next_key: p("n.key") };
        let fp1 = generate(vec!["localhost".into()], &cfg, false).unwrap();
        assert!(generate(vec!["localhost".into()], &cfg, false).is_err());
        let state = TlsState::new(cfg.clone()).unwrap();
        assert!(state.current().1.is_empty());

        let fp2 = stage(vec!["localhost".into()], &cfg, false).unwrap();
        assert_ne!(fp1, fp2);
        assert_eq!(state.current().1, vec![fp2.clone()]);

        assert_eq!(activate(&cfg).unwrap(), fp2);
        assert_eq!(fingerprint(&cfg.cert).unwrap(), fp2);
        assert_eq!(fingerprint(&prev(&cfg.cert)).unwrap(), fp1);
        assert!(state.current().1.is_empty());
        assert!(activate(&cfg).is_err());
    }

    /// A connection may arrive between the two renames of `activate`, when key
    /// and certificate do not match.
    #[test]
    fn reload_during_activation_is_repeated() {
        use std::{io::Write, os::unix::ffi::OsStrExt};
        let dir = tempfile::tempdir().unwrap();
        let p = |n: &str| dir.path().join(n);
        let cfg = TlsSection { cert: p("c.crt"), key: p("c.key"), next_cert: p("n.crt"), next_key: p("n.key") };
        generate(vec!["localhost".into()], &cfg, false).unwrap();
        stage(vec!["localhost".into()], &cfg, false).unwrap();
        let state = TlsState::new(cfg.clone()).unwrap();
        assert_eq!(state.current().1.len(), 1);

        // Reading a FIFO stops the server in the middle of loading.
        let name = std::ffi::CString::new(p("fifo").as_os_str().as_bytes()).unwrap();
        // SAFETY: valid C string.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        fs::rename(p("fifo"), &cfg.key).unwrap();
        std::thread::scope(|s| {
            let loading = s.spawn(|| state.current());
            let mut fifo = fs::File::options().write(true).open(&cfg.key).unwrap();
            fs::rename(&cfg.next_key, &cfg.key).unwrap();
            fs::rename(&cfg.next_cert, &cfg.cert).unwrap();
            fifo.write_all(b"not the right key").unwrap();
            drop(fifo);
            loading.join().unwrap();
        });
        assert!(state.current().1.is_empty(), "still uses the old certificate");
    }
}
