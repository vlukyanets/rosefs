//! What all connections of a `rosefsd` process share.

use std::{
    collections::HashMap,
    sync::{Arc, atomic::AtomicU64},
    time::Duration,
};

use anyhow::Context;
use rosefs_proto::{ErrorKind, Notification};
use tokio::sync::broadcast;

use crate::{
    config::{self, Encryption, ServerSection},
    leases::LeaseManager,
    limits::{self, Limits},
    share::Share,
    ssh::SshAccess,
    tls::TlsState,
    tokens::{ShareAccess, TokenStore},
};

/// Why a client is not let in.
pub type Refusal = (ErrorKind, String);

/// Who may log in, and to what.
pub enum Clients {
    /// Whoever has a token, through a listener.
    Token {
        tokens: TokenStore,
        encryption: Encryption,
        /// For `encryption = "tls"`.
        tls: Option<Arc<TlsState>>,
        shares: HashMap<String, Arc<Share>>,
        /// Change notifications per share (absent if watching is disabled/failed).
        watchers: HashMap<String, broadcast::Sender<Notification>>,
    },
    /// The one client that SSH has authenticated.
    Ssh(SshAccess),
}

pub struct ServerState {
    pub name: String,
    pub clients: Clients,
    pub leases: LeaseManager,
    pub lease_timeout: Duration,
    pub next_session: AtomicU64,
    pub max_in_flight: usize,
    pub limits: Limits,
}

impl ServerState {
    /// Must be called within a runtime: it starts what ends expired leases.
    pub fn start(settings: &ServerSection, clients: Clients) -> anyhow::Result<Arc<ServerState>> {
        let lease_timeout = Duration::from_secs(settings.lease_timeout_secs);
        let max_files = limits::raise_open_files().context("reading the limit of open files")?;
        let limits = Limits::new(max_files, settings.max_connections);
        let state = Arc::new(ServerState {
            name: settings.name.clone().unwrap_or_else(config::hostname),
            clients,
            leases: LeaseManager::new(lease_timeout, limits.leases.clone()),
            lease_timeout,
            next_session: AtomicU64::new(1),
            max_in_flight: settings.max_in_flight,
            limits,
        });
        let reaper = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tick.tick().await;
                reaper.leases.reap_expired();
            }
        });
        Ok(state)
    }

    pub fn encryption(&self) -> Encryption {
        match &self.clients {
            Clients::Token { encryption, .. } => *encryption,
            Clients::Ssh(_) => Encryption::Ssh,
        }
    }

    /// Certificates that clients should trust from now on.
    pub fn next_fingerprints(&self) -> Vec<String> {
        match &self.clients {
            Clients::Token { tls: Some(tls), .. } => tls.current().1,
            _ => Vec::new(),
        }
    }

    pub fn notifications(&self, share: &Arc<Share>) -> Option<broadcast::Receiver<Notification>> {
        match &self.clients {
            Clients::Token { watchers, .. } => watchers.get(&share.name).map(|tx| tx.subscribe()),
            Clients::Ssh(ssh) => ssh.watch(share).map(|tx| tx.subscribe()),
        }
    }

    /// Whether the token with the hash `stored` still grants `access`.
    pub fn still_grants(&self, stored: &[u8; 32], share: &str, access: Option<ShareAccess>) -> bool {
        match (&self.clients, access) {
            (Clients::Token { tokens, .. }, Some(access)) => tokens.still_grants(stored, share, access),
            _ => true,
        }
    }
}
