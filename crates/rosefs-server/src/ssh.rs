//! `rosefsd ssh-session`: serves one client over standard input and output.
//! Clients with `encryption = "ssh"` start it through SSH, so it runs as the
//! SSH user, with the rights of that user, next to the daemon or without one.

use std::{
    fs::File,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::fd::AsFd,
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::Context;
use rosefs_proto::{ErrorKind, Notification};
use tokio::sync::broadcast;

use crate::{
    config::{ServerConfig, ServerSection},
    session,
    share::Share,
    state::{Clients, Refusal, ServerState},
    watcher,
};

/// What clients may use through SSH.
pub struct SshAccess {
    /// Or why nothing.
    config: Result<ServerConfig, String>,
    home: Option<PathBuf>,
}

impl SshAccess {
    fn load(path: &Path) -> SshAccess {
        let disabled = || {
            format!(
                "RoseFS through SSH is not enabled on this server (its administrator can set `ssh = true` in [server] of {})",
                path.display()
            )
        };
        let config = match ServerConfig::load(path) {
            Ok(c) if c.server.ssh => Ok(c),
            Ok(_) => Err(disabled()),
            Err(_) if matches!(path.try_exists(), Ok(false)) => Err(disabled()),
            Err(e) => Err(format!("the SSH user cannot use the configuration of this server: {e:#}")),
        };
        SshAccess { config, home: std::env::home_dir() }
    }

    /// The share `name`, or the directory of that name in the home directory.
    pub fn share(&self, name: &str) -> Result<Arc<Share>, Refusal> {
        let config = self.config.as_ref().map_err(|e| (ErrorKind::PermissionDenied, e.clone()))?;
        let configured = config.share.get(name);
        let mut share = match (configured, &self.home) {
            (Some(sc), _) => Share::new(name, &sc.path, sc.read_only)
                .map_err(|e| (ErrorKind::NotFound, format!("share {name:?} is not available to the SSH user: {e}"))),
            // Hidden directories hold keys and settings: only if configured.
            (None, Some(home)) if rosefs_proto::path::valid_name(name) && !name.starts_with('.') => Share::new(name, &home.join(name), false)
                .map_err(|e| {
                    let place = home.display();
                    (ErrorKind::NotFound, format!("no share {name:?}, and no such directory in {place}: {e}"))
                }),
            _ => Err((ErrorKind::NotFound, format!("no such share {name:?}"))),
        }?;
        share.compression = configured.map_or(config.server.compression, |sc| config.share_compression(sc));
        let share = Arc::new(share);
        if !share.read_only {
            // There may be no daemon that does it.
            let share = share.clone();
            std::thread::spawn(move || share.remove_stale_uploads());
        }
        Ok(share)
    }

    pub fn watch(&self, share: &Arc<Share>) -> Option<broadcast::Sender<Notification>> {
        let wanted = self.config.as_ref().is_ok_and(|c| c.server.notifications);
        // Without it the client asks more often.
        wanted.then(|| watcher::spawn_in_background(share.clone()).ok()).flatten()
    }
}

/// Address of the client according to the SSH server.
fn peer() -> SocketAddr {
    let connection = std::env::var("SSH_CONNECTION").unwrap_or_default();
    let mut words = connection.split(' ');
    let address = (|| Some(SocketAddr::new(words.next()?.parse().ok()?, words.next()?.parse().ok()?)))();
    address.unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
}

/// Serve the client and end the process.
#[tokio::main]
pub async fn serve(config: &Path) -> anyhow::Result<()> {
    let own = |fd: std::os::fd::BorrowedFd| fd.try_clone_to_owned().map(|fd| tokio::fs::File::from_std(File::from(fd)));
    let (input, mut output) = (own(std::io::stdin().as_fd())?, own(std::io::stdout().as_fd())?);
    // It reports progress only when it has written this much, and clients
    // without progress are dropped.
    output.set_max_buf_size(64 << 10);
    let stream = tokio::io::join(input, output);
    let access = SshAccess::load(config);
    // Without a usable configuration the client is only told so.
    let mut settings = access.config.as_ref().map_or_else(|_| ServerSection::default(), |c| c.server.clone());
    settings.max_connections = 1;
    let state = ServerState::start(&settings, Clients::Ssh(access))?;
    let peer = peer();
    let slot = state.limits.handshakes.start(peer.ip()).context("no connection allowed")?;
    session::serve_connection(stream, peer, state, Vec::new(), slot).await;
    // A thread may still be waiting for input.
    std::process::exit(0);
}
