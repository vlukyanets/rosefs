//! `rosefsd serve`: the daemon, which exports the configured shares to clients
//! that connect through TCP.

use std::{
    collections::HashMap,
    net::SocketAddr,
    os::fd::AsRawFd,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};
use rosefs_proto::{Notification, auth};
use tokio::{
    net::{TcpListener, TcpSocket, TcpStream},
    sync::broadcast,
};

use crate::{
    config::{Encryption, ServerConfig},
    limits,
    login::HANDSHAKE_TIMEOUT,
    session::serve_connection,
    share::Share,
    state::{Clients, ServerState},
    tls::TlsState,
    tokens::TokenStore,
    watcher,
};

/// Serve clients until a signal comes.
#[tokio::main]
pub async fn serve(cfg: ServerConfig) -> anyhow::Result<()> {
    if cfg.server.listen.is_empty() {
        bail!("there is nothing to listen on: clients that use SSH start their server themselves");
    }
    let shares = open_shares(&cfg)?;
    let tls = load_tls(&cfg)?;
    let watchers = if cfg.server.notifications { watch(&shares) } else { HashMap::new() };
    // In the background: walking a large share takes a while.
    for share in shares.values().filter(|s| !s.read_only).cloned() {
        std::thread::spawn(move || match share.remove_stale_uploads() {
            0 => {}
            n => tracing::info!(share = %share.name, files = n, "removed unfinished uploads of an earlier run"),
        });
    }
    let tokens = TokenStore::new(cfg.server.tokens_file.clone())?;
    let clients = Clients::Token { tokens, encryption: cfg.server.encryption, tls: tls.clone(), shares, watchers };
    let state = ServerState::start(&cfg.server, clients)?;

    for listener in bind_all(&cfg.server.listen)? {
        tracing::info!(addr = %listener.local_addr()?, "listening");
        tokio::spawn(accept(listener, state.clone(), tls.clone()));
    }

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = term.recv() => {},
    }
    tracing::info!("shutting down");
    Ok(())
}

/// The configured shares that can be used.
fn open_shares(cfg: &ServerConfig) -> anyhow::Result<HashMap<String, Arc<Share>>> {
    let mut shares = HashMap::new();
    for (name, sc) in &cfg.share {
        match Share::new(name, &sc.path, sc.read_only) {
            Ok(mut s) => {
                s.compression = cfg.share_compression(sc);
                tracing::info!(
                    share = %name,
                    path = %s.root.display(),
                    read_only = sc.read_only,
                    compression = %s.compression,
                    "exporting share"
                );
                shares.insert(name.clone(), Arc::new(s));
            }
            Err(e) => tracing::error!(share = %name, "share unavailable: {e}"),
        }
    }
    if shares.is_empty() {
        bail!("no usable shares configured");
    }
    Ok(shares)
}

fn load_tls(cfg: &ServerConfig) -> anyhow::Result<Option<Arc<TlsState>>> {
    match cfg.server.encryption {
        Encryption::Tls => {
            return Ok(Some(Arc::new(TlsState::new(cfg.tls.clone()).context(
                "loading TLS certificate (create one with `rosefsd tls generate`, or set encryption = \"token\")",
            )?)));
        }
        Encryption::Token => {
            tracing::info!("encryption = \"token\": connections are encrypted with keys derived from each client's token");
        }
        Encryption::None => {
            tracing::warn!("encryption = \"none\": file data and names are sent in clear text and can be altered on the way (tokens are never sent, only proven)");
        }
        Encryption::Ssh => unreachable!("refused by ServerConfig::validate"),
    }
    Ok(None)
}

fn watch(shares: &HashMap<String, Arc<Share>>) -> HashMap<String, broadcast::Sender<Notification>> {
    let mut watchers = HashMap::new();
    for (name, share) in shares {
        match watcher::spawn(share.clone()) {
            Ok(tx) => {
                watchers.insert(name.clone(), tx);
            }
            Err(e) => tracing::warn!(share = %name, "change notifications unavailable: {e}"),
        }
    }
    watchers
}

async fn accept(listener: TcpListener, state: Arc<ServerState>, tls: Option<Arc<TlsState>>) {
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::error!("accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        let Some(slot) = state.limits.handshakes.start(peer.ip()) else {
            tracing::debug!(%peer, "closed: too many connections that have not logged in");
            continue;
        };
        let _ = tcp.set_nodelay(true);
        let state = state.clone();
        match tls.clone() {
            Some(tls) => tokio::spawn(serve_tls(tcp, peer, state, tls, slot)),
            None => tokio::spawn(serve_connection(tcp, peer, state, Vec::new(), slot)),
        };
    }
}

async fn serve_tls(tcp: TcpStream, peer: SocketAddr, state: Arc<ServerState>, tls: Arc<TlsState>, slot: limits::Handshake) {
    let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.current().0.accept(tcp)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return tracing::debug!(%peer, "TLS handshake failed: {e}"),
        Err(_) => return tracing::debug!(%peer, "TLS handshake timed out"),
    };
    // Binds the token proof to this TLS session (see rosefs_proto::auth).
    let binding =
        stream.get_ref().1.export_keying_material(vec![0u8; auth::CHANNEL_BINDING_LEN], auth::CHANNEL_BINDING_LABEL, None);
    match binding {
        Ok(b) => serve_connection(stream, peer, state, b, slot).await,
        Err(e) => tracing::warn!(%peer, "TLS channel binding failed: {e}"),
    }
}

/// Listen on all configured addresses. A machine without IPv6 only misses the
/// IPv6 wildcard address.
fn bind_all(addrs: &[SocketAddr]) -> anyhow::Result<Vec<TcpListener>> {
    let mut listeners = Vec::new();
    for addr in addrs {
        // `[::]` normally takes the IPv4 port as well, which then is not free
        // for an IPv4 address in the list.
        let only_v6 = addr.is_ipv6() && addrs.iter().any(|a| a.is_ipv4() && a.port() == addr.port());
        match bind(addr, only_v6) {
            Ok(l) => listeners.push(l),
            Err(e) if addr.is_ipv6() && addr.ip().is_unspecified() && addrs.len() > 1 && no_ipv6(&e) => {
                tracing::warn!(%addr, "not listening, this machine has no IPv6: {e}");
            }
            Err(e) => return Err(e).with_context(|| format!("binding {addr}")),
        }
    }
    if listeners.is_empty() {
        bail!("none of the configured addresses can be used");
    }
    Ok(listeners)
}

fn no_ipv6(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EADDRNOTAVAIL))
}

fn bind(addr: &SocketAddr, only_v6: bool) -> std::io::Result<TcpListener> {
    let socket = if addr.is_ipv6() { TcpSocket::new_v6()? } else { TcpSocket::new_v4()? };
    if only_v6 {
        let on: libc::c_int = 1;
        // SAFETY: valid fd, pointer and size of an int.
        let r = unsafe {
            let size = size_of_val(&on) as libc::socklen_t;
            libc::setsockopt(socket.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, (&raw const on).cast(), size)
        };
        if r != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    socket.set_reuseaddr(true)?;
    socket.bind(*addr)?;
    socket.listen(1024)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpStream;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("0.0.0.0:0").unwrap().local_addr().unwrap().port()
    }

    /// As in the example configuration.
    #[tokio::test]
    async fn listens_on_both_wildcards() {
        let port = free_port();
        let addrs: Vec<SocketAddr> = ["0.0.0.0", "[::]"].iter().map(|a| format!("{a}:{port}").parse().unwrap()).collect();
        for order in [[addrs[0], addrs[1]], [addrs[1], addrs[0]]] {
            let listeners = bind_all(&order).unwrap();
            assert_eq!(listeners.len(), 2);
            TcpStream::connect(("127.0.0.1", port)).unwrap();
            TcpStream::connect(("::1", port)).unwrap();
        }
    }

    /// On its own `[::]` serves IPv4 as well, as usual on Linux.
    #[tokio::test]
    async fn ipv6_wildcard_alone_accepts_ipv4() {
        let port = free_port();
        let _listeners = bind_all(&[format!("[::]:{port}").parse().unwrap()]).unwrap();
        TcpStream::connect(("127.0.0.1", port)).unwrap();
    }

    #[tokio::test]
    async fn occupied_address_is_an_error() {
        let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(bind_all(&[taken.local_addr().unwrap()]).is_err());
    }
}
