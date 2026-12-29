//! Which certificates are trusted.

use std::{fs::File, sync::Arc, time::Duration, io::{self, BufReader}};

use rustls::{
    DigitallySignedStruct, SignatureScheme, crypto::CryptoProvider,
    client::{WebPkiServerVerifier, danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier}},
    pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
};

use crate::trust::KnownServers;
use super::{Target, connection::tcp_connect};

/// Server certificate policy:
/// 1. a revoked fingerprint is always rejected;
/// 2. a trusted (pinned) fingerprint is accepted, regardless of hostname,
///    issuer or expiry — the pin *is* the identity, as with SSH host keys;
/// 3. otherwise, if a CA bundle is configured, normal WebPKI validation
///    (chain + hostname + validity) decides;
/// 4. otherwise the connection is refused.
///
/// `accept_any` is only used by `rosefs fingerprint` / `rosefs trust add` to
/// read the certificate of a server before deciding to trust it.
#[derive(Debug)]
pub struct TrustVerifier {
    trusted: Vec<String>,
    revoked: Vec<String>,
    webpki: Option<Arc<WebPkiServerVerifier>>,
    accept_any: bool,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for TrustVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = rosefs_proto::fingerprint(end_entity);
        if self.revoked.iter().any(|r| rosefs_proto::fingerprint_matches(r, &fp)) {
            return Err(rustls::Error::General(format!("server certificate {fp} has been revoked")));
        }
        if self.accept_any || self.trusted.iter().any(|t| rosefs_proto::fingerprint_matches(t, &fp)) {
            return Ok(ServerCertVerified::assertion());
        }
        match &self.webpki {
            Some(v) => v.verify_server_cert(end_entity, intermediates, server_name, ocsp, now),
            None => Err(rustls::Error::General(format!(
                "server certificate {fp} is not trusted (see `rosefs trust list`)"
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(super) fn tls_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

pub(super) fn tls_config(
    trusted: Vec<String>,
    revoked: Vec<String>,
    ca_file: Option<&std::path::Path>,
    accept_any: bool,
) -> io::Result<Arc<rustls::ClientConfig>> {
    let provider = provider();
    let webpki = match ca_file {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            let mut rd = BufReader::new(File::open(ca)?);
            for cert in CertificateDer::pem_reader_iter(&mut rd) {
                roots.add(cert.map_err(io::Error::other)?).map_err(tls_err)?;
            }
            Some(WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().map_err(tls_err)?)
        }
        None => None,
    };
    let verifier = TrustVerifier { trusted, revoked, webpki, accept_any, provider: provider.clone() };
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(tls_err)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub(super) fn server_name(host: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(host.to_string()).map_err(tls_err)
}

/// Connect without verification and return the server certificate fingerprint.
pub fn probe_fingerprint(address: &str, host: &str, timeout: Duration) -> io::Result<String> {
    let mut tcp = tcp_connect(address, timeout, timeout)?;
    let cfg = tls_config(vec![], vec![], None, true)?;
    let mut conn = rustls::ClientConnection::new(cfg, server_name(host)?).map_err(tls_err)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp)?;
    }
    let cert = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| tls_err("server sent no certificate"))?;
    Ok(rosefs_proto::fingerprint(cert))
}

/// Trust certificates the server announced for its next rotation. Safe
/// because the announcement arrived over a connection whose certificate we
/// already verified. Revoked fingerprints are never re-trusted.
pub(super) fn learn_announced(t: &Target, announced: &[String]) {
    if announced.is_empty() {
        return;
    }
    // Usually it is known already, then the file is only read.
    let news = |known: &mut KnownServers| {
        announced.iter().filter(|fp| known.trust(&t.address, fp, "announced").unwrap_or(false)).cloned().collect::<Vec<_>>()
    };
    let result = KnownServers::load(&t.known_servers).and_then(|mut known| match news(&mut known).is_empty() {
        true => Ok(vec![]),
        false => KnownServers::update(&t.known_servers, |known| {
            let new = news(known);
            Ok((!new.is_empty(), new))
        }),
    });
    match result {
        Ok(new) => {
            for fp in new {
                tracing::info!(server = %t.address, fingerprint = %fp, "trusting the server's announced next certificate");
            }
        }
        Err(e) => tracing::warn!("cannot record announced certificate: {e:#}"),
    }
}
