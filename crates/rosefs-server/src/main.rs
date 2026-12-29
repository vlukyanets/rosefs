//! `rosefsd` — the RoseFS server daemon and its admin CLI.

mod config;
mod leases;
mod limits;
mod listen;
mod locks;
mod login;
mod requests;
mod session;
mod share;
mod ssh;
mod state;
mod tls;
mod tokens;
mod watcher;
mod xattr;

use std::{
    collections::BTreeMap,
    io::IsTerminal,
    path::PathBuf,
};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use config::ServerConfig;
use tokens::{ShareAccess, TokenEntry, TokenFile};

#[derive(Parser)]
#[command(name = "rosefsd", version, about = "RoseFS server")]
struct Cli {
    /// Path to the server configuration.
    #[arg(short, long, default_value = config::DEFAULT_CONFIG, global = true)]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server (default).
    Serve,
    /// Serve one client over standard input and output. Clients with
    /// encryption = "ssh" start this through SSH; needs `ssh = true`.
    SshSession,
    /// Validate the configuration and exit.
    Check,
    /// Manage access tokens.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Manage the TLS certificate.
    #[command(subcommand)]
    Tls(TlsCmd),
}

#[derive(Subcommand)]
enum TokenCmd {
    /// Create a token. It is printed once; only its hash is stored.
    Add {
        /// Unique name of the token (e.g. the client host).
        #[arg(long)]
        name: String,
        /// Share access as SHARE=ro|rw; `*` matches every share. Repeatable.
        #[arg(long = "share", required = true, value_parser = parse_share_access)]
        shares: Vec<(String, ShareAccess)>,
        /// Expire the token after this many days.
        #[arg(long)]
        expires_days: Option<u64>,
    },
    /// List tokens (names, shares, expiry).
    List,
    /// Revoke a token by name.
    Revoke { name: String },
}

#[derive(Subcommand)]
enum TlsCmd {
    /// Generate the initial self-signed certificate at the paths from [tls].
    Generate {
        /// Subject alternative names (hostnames / IPs). Defaults to the hostname.
        #[arg(long = "san")]
        names: Vec<String>,
        #[arg(long)]
        force: bool,
    },
    /// Rotation step 1: create the next certificate and announce it to clients.
    Stage {
        #[arg(long = "san")]
        names: Vec<String>,
        #[arg(long)]
        force: bool,
    },
    /// Rotation step 2: switch to the staged certificate (old one kept as *.prev).
    Activate,
    /// Print the fingerprints of the current and the staged certificate.
    Fingerprint,
}

fn parse_share_access(s: &str) -> anyhow::Result<(String, ShareAccess)> {
    let (share, access) = s.split_once('=').context("expected SHARE=ro|rw")?;
    if share != "*" && !rosefs_proto::path::valid_name(share) {
        bail!("invalid share name {share:?}");
    }
    Ok((share.to_string(), access.parse()?))
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let command = cli.command.unwrap_or(Command::Serve);
    // What a session through SSH prints ends up at the client.
    let level = if matches!(command, Command::SshSession) { "error" } else { "info" };
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| level.into()),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        // It would panic if stderr is gone, e.g. as the terminal was closed.
        .log_internal_errors(false)
        .init();
    if matches!(command, Command::SshSession) {
        // The client is told what is wrong with the configuration.
        return ssh::serve(&cli.config);
    }
    let cfg = ServerConfig::load(&cli.config)?;
    match command {
        Command::Serve => listen::serve(cfg),
        Command::SshSession => unreachable!("see above"),
        Command::Check => {
            println!("configuration OK: {} share(s)", cfg.share.len());
            Ok(())
        }
        Command::Token(cmd) => token_cmd(&cfg, cmd),
        Command::Tls(cmd) => tls_cmd(&cfg, cmd),
    }
}

fn token_cmd(cfg: &ServerConfig, cmd: TokenCmd) -> anyhow::Result<()> {
    let path = &cfg.server.tokens_file;
    let _lock = match cmd {
        TokenCmd::List => None,
        _ => Some(TokenFile::lock(path)?),
    };
    let mut file = TokenFile::load(path)?;
    match cmd {
        TokenCmd::Add { name, shares, expires_days } => {
            if file.token.iter().any(|t| t.name == name) {
                bail!("a token named {name:?} already exists");
            }
            for (share, _) in &shares {
                if share != "*" && !cfg.share.contains_key(share) {
                    eprintln!("warning: share {share:?} is not configured (yet)");
                }
            }
            let token = tokens::generate_token();
            let now = tokens::now_unix();
            file.token.push(TokenEntry {
                name: name.clone(),
                hash: tokens::hash_token(&token),
                created_at: Some(now),
                expires_at: expires_days.map(|d| now + d * 86_400),
                shares: shares.into_iter().collect::<BTreeMap<_, _>>(),
            });
            file.save(path)?;
            eprintln!("token {name:?} created; store it on the client, it cannot be shown again:");
            println!("{token}");
        }
        TokenCmd::List => {
            let now = tokens::now_unix();
            for t in &file.token {
                let shares: Vec<_> = t
                    .shares
                    .iter()
                    .map(|(s, a)| format!("{s}={}", if *a == ShareAccess::ReadWrite { "rw" } else { "ro" }))
                    .collect();
                let expiry = match t.expires_at {
                    None => "never".to_string(),
                    Some(_) if t.expired(now) => "EXPIRED".to_string(),
                    Some(e) => format!("in {}d", (e - now) / 86_400),
                };
                println!("{:<24} expires: {:<10} shares: {}", t.name, expiry, shares.join(","));
            }
        }
        TokenCmd::Revoke { name } => {
            let before = file.token.len();
            file.token.retain(|t| t.name != name);
            if file.token.len() == before {
                bail!("no token named {name:?}");
            }
            file.save(path)?;
            eprintln!("token {name:?} revoked; its sessions end within a few seconds");
        }
    }
    Ok(())
}

fn tls_cmd(cfg: &ServerConfig, cmd: TlsCmd) -> anyhow::Result<()> {
    match cmd {
        TlsCmd::Generate { mut names, force } => {
            if names.is_empty() {
                names.push(config::hostname());
            }
            let fp = tls::generate(names, &cfg.tls, force)?;
            eprintln!("wrote {} and {}", cfg.tls.cert.display(), cfg.tls.key.display());
            println!("{fp}");
        }
        TlsCmd::Stage { mut names, force } => {
            if names.is_empty() {
                names.push(config::hostname());
            }
            let fp = tls::stage(names, &cfg.tls, force)?;
            eprintln!(
                "staged {}; connected clients will pre-trust it. Activate with `rosefsd tls activate`.",
                cfg.tls.next_cert.display()
            );
            println!("{fp}");
        }
        TlsCmd::Activate => {
            let fp = tls::activate(&cfg.tls)?;
            eprintln!("activated; the running daemon switches on the next connection. Previous pair kept as *.prev");
            println!("{fp}");
        }
        TlsCmd::Fingerprint => {
            println!("current {}", tls::fingerprint(&cfg.tls.cert)?);
            if cfg.tls.next_cert.exists() {
                println!("staged  {}", tls::fingerprint(&cfg.tls.next_cert)?);
            }
        }
    }
    Ok(())
}
