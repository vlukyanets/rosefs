//! `rosefs` — RoseFS client CLI.
//!
//! When invoked as `mount.rosefs` (a symlink to this binary, used by mount(8)
//! and systemd `.mount` units with `Type=rosefs`) it acts as the mount helper.

use std::{path::PathBuf, process::Command, time::Duration};

use anyhow::bail;
use clap::{Parser, Subcommand};
use rosefs_client::{
    config::{self, ClientConfig, MountSpec},
    control,
    mount,
    remote::{self, Connection, Target},
    trust::{self, KnownServers, Status},
    watchdog,
};

#[derive(Parser)]
#[command(name = "rosefs", version, about = "RoseFS client")]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Mount a share: rosefs mount rosefs://nas/docs /mnt/docs [-o OPTIONS]
    Mount {
        what: String,
        mountpoint: PathBuf,
        /// Comma-separated mount options (config=, token_file=, uid=, ro, …).
        #[arg(short = 'o', default_value = "")]
        options: String,
        /// Stay in the foreground instead of detaching.
        #[arg(short, long)]
        foreground: bool,
    },
    /// Print the TLS fingerprint of a server, to pin it in client.toml.
    Fingerprint {
        /// HOST or HOST:PORT
        address: String,
    },
    /// Manage trusted server certificates (known_servers.toml).
    #[command(subcommand)]
    Trust(TrustCmd),
    /// Connect to a share and report the result (tests token, TLS and access).
    Check {
        what: String,
        #[arg(short = 'o', default_value = "")]
        options: String,
    },
    /// Show the state of mounts: online/offline, upload queue, conflicts, cache.
    Status {
        /// Mount point (default: all RoseFS mounts of this user).
        mountpoint: Option<PathBuf>,
        /// Print the raw JSON status.
        #[arg(long)]
        json: bool,
    },
    /// Upload queued changes now, revalidate cached metadata, and wait.
    Sync {
        mountpoint: Option<PathBuf>,
        /// Give up waiting after this many seconds.
        #[arg(long, default_value_t = 60)]
        timeout: u64,
    },
    /// Manage the local cache of a mount.
    #[command(subcommand)]
    Cache(CacheCmd),
}

#[derive(Subcommand)]
enum CacheCmd {
    /// Drop all cached file contents that are not open and have no unsynced
    /// changes (metadata and queued changes are kept).
    Clear { mountpoint: Option<PathBuf> },
}

/// Control sockets addressed by an optional mount point argument.
fn sockets(mountpoint: Option<PathBuf>) -> anyhow::Result<Vec<PathBuf>> {
    match mountpoint {
        Some(m) => {
            let m = mount::canonical_mountpoint(&m)?;
            let s = control::socket_path(&m);
            if !s.exists() {
                bail!(
                    "no RoseFS mount at {} owned by this user (root mounts need sudo; socket {})",
                    m.display(),
                    s.display()
                );
            }
            Ok(vec![s])
        }
        None => {
            let all = control::all_sockets();
            if all.is_empty() {
                bail!("no RoseFS mounts found in {} (root mounts need sudo)", control::runtime_dir().display());
            }
            Ok(all)
        }
    }
}

fn control_cmd(cmd: Cmd) -> anyhow::Result<()> {
    let mut failed = false;
    let mut each = |mountpoint, request: serde_json::Value, timeout, show: &dyn Fn(&serde_json::Value) -> anyhow::Result<bool>| {
        for s in sockets(mountpoint)? {
            match control::request(&s, &request, timeout) {
                Ok(v) => failed |= !show(&v)?,
                Err(e) => {
                    eprintln!("{}: {e:#} (stale socket of a crashed mount?)", s.display());
                    failed = true;
                }
            }
        }
        anyhow::Ok(())
    };
    match cmd {
        Cmd::Status { mountpoint, json } => {
            each(mountpoint, serde_json::json!({ "cmd": "status" }), Duration::from_secs(10), &|v| {
                match json {
                    true => println!("{}", serde_json::to_string_pretty(v)?),
                    false => print!("{}", control::render_status(v)),
                }
                Ok(true)
            })?;
        }
        Cmd::Sync { mountpoint, timeout } => {
            let request = serde_json::json!({ "cmd": "sync", "timeout": timeout });
            each(mountpoint, request, Duration::from_secs(timeout + 10), &|v| {
                let left = v.get("remaining").and_then(|x| x.as_u64()).unwrap_or(0);
                let online = v.get("online").and_then(|x| x.as_bool()).unwrap_or(false);
                match (left, online) {
                    (0, _) => println!("synchronized"),
                    (n, false) => println!("offline: {n} change(s) stay queued until the server is reachable"),
                    (n, true) => println!("{n} change(s) still queued (locked by another writer or still uploading)"),
                }
                Ok(left == 0)
            })?;
        }
        Cmd::Cache(CacheCmd::Clear { mountpoint }) => {
            each(mountpoint, serde_json::json!({ "cmd": "cache-clear" }), Duration::from_secs(30), &|v| {
                let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
                println!(
                    "dropped {} file(s), freed {}; {} remain cached (open or with unsynced changes)",
                    n("evicted"),
                    control::human_size(n("freed")),
                    control::human_size(n("remaining"))
                );
                Ok(true)
            })?;
        }
        _ => unreachable!(),
    }
    if failed {
        bail!("some mounts could not be processed");
    }
    Ok(())
}

#[derive(Subcommand)]
enum TrustCmd {
    /// Trust a server certificate. Without --fingerprint the server is
    /// contacted and its fingerprint shown for confirmation.
    Add {
        /// rosefs://HOST/SHARE, HOST or HOST:PORT
        target: String,
        #[arg(long)]
        fingerprint: Option<String>,
        /// Do not ask for confirmation.
        #[arg(short, long)]
        yes: bool,
        #[arg(long, default_value = config::DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// List trusted and revoked certificates.
    List {
        #[arg(long, default_value = config::DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// Revoke a certificate: it is refused from now on, even if pinned in client.toml.
    Revoke {
        target: String,
        fingerprint: String,
        #[arg(long, default_value = config::DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// Forget a certificate entry (trusted or revoked).
    Remove {
        target: String,
        fingerprint: String,
        #[arg(long, default_value = config::DEFAULT_CONFIG)]
        config: PathBuf,
    },
}

fn trust_cmd(cmd: TrustCmd) -> anyhow::Result<()> {
    let config_path = match &cmd {
        TrustCmd::Add { config, .. }
        | TrustCmd::List { config }
        | TrustCmd::Revoke { config, .. }
        | TrustCmd::Remove { config, .. } => config.clone(),
    };
    let cfg = ClientConfig::load(&config_path)?;
    let store = cfg.defaults.known_servers.clone();
    match cmd {
        TrustCmd::Add { target, fingerprint, yes, .. } => {
            let address = config::server_address(&target, &cfg)?;
            let fp = match fingerprint {
                Some(fp) => trust::canonical(&fp)?,
                None => {
                    let host = config::split_host_port(&address)?.0;
                    let fp = remote::probe_fingerprint(&address, &host, Duration::from_secs(5))?;
                    println!("{address} presents certificate {fp}");
                    if !yes {
                        eprint!("Compare it with `rosefsd tls fingerprint` on the server. Trust it? [y/N] ");
                        let mut answer = String::new();
                        std::io::stdin().read_line(&mut answer)?;
                        if !matches!(answer.trim(), "y" | "Y" | "yes") {
                            bail!("not trusted");
                        }
                    }
                    fp
                }
            };
            if KnownServers::update(&store, |known| known.trust(&address, &fp, "manual").map(|new| (new, new)))? {
                println!("trusted {fp} for {address}");
            } else {
                println!("{fp} was already trusted for {address}");
            }
        }
        TrustCmd::List { .. } => {
            let known = KnownServers::load(&store)?;
            if known.server.is_empty() {
                println!("no entries in {}", store.display());
            }
            for s in &known.server {
                let status = match s.status {
                    Status::Trusted => "trusted",
                    Status::Revoked => "REVOKED",
                };
                println!("{:<28} {:<8} {:<10} {}", s.address, status, s.source, s.fingerprint);
            }
        }
        TrustCmd::Revoke { target, fingerprint, .. } => {
            let address = config::server_address(&target, &cfg)?;
            KnownServers::update(&store, |known| Ok((true, known.revoke(&address, &fingerprint)?)))?;
            println!("revoked for {address}; running mounts refuse it from their next reconnect");
        }
        TrustCmd::Remove { target, fingerprint, .. } => {
            let address = config::server_address(&target, &cfg)?;
            match KnownServers::update(&store, |known| known.remove(&address, &fingerprint).map(|n| (n > 0, n)))? {
                0 => bail!("no such entry for {address}"),
                n => println!("removed {n} entr{} for {address}", if n == 1 { "y" } else { "ies" }),
            }
        }
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    let argv0 = std::env::args_os().next().unwrap_or_default();
    if watchdog::is_watchdog(&argv0) {
        return watchdog::run();
    }
    if std::path::Path::new(&argv0).file_name().is_some_and(|n| n == "mount.rosefs") {
        return mount::helper_main();
    }
    mount::init_logging();
    match run(Cli::parse().command) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rosefs: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run(cmd: Cmd) -> anyhow::Result<()> {
    match cmd {
        Cmd::Mount { what, mountpoint, options, foreground } => {
            let mountpoint = mount::canonical_mountpoint(&mountpoint)?;
            let spec = MountSpec::resolve(&what, &mountpoint, &options)?;
            if foreground || std::env::var_os(mount::FOREGROUND_ENV).is_some() {
                return mount::run_foreground(spec);
            }
            let mut cmd = Command::new(std::env::current_exe()?);
            cmd.arg("mount").arg(&what).arg(&mountpoint).arg("-o").arg(&options);
            mount::spawn_and_wait(cmd, &spec)
        }
        Cmd::Fingerprint { address } => {
            let (host, port) = config::split_host_port(&address)?;
            let addr = if host.contains(':') { format!("[{host}]") } else { host.clone() };
            let fp = remote::probe_fingerprint(
                &format!("{addr}:{}", port.unwrap_or(rosefs_proto::DEFAULT_PORT)),
                &host,
                Duration::from_secs(5),
            )?;
            println!("{fp}");
            eprintln!("verify it on the server with `rosefsd tls fingerprint` before trusting it");
            Ok(())
        }
        Cmd::Trust(cmd) => trust_cmd(cmd),
        cmd @ (Cmd::Status { .. } | Cmd::Sync { .. } | Cmd::Cache(_)) => control_cmd(cmd),
        Cmd::Check { what, options } => {
            let spec = MountSpec::resolve(&what, std::path::Path::new("/"), &options)?;
            match Connection::connect(&Target::from_spec(&spec, "check".into()), None) {
                Ok(c) => {
                    println!(
                        "OK: server {:?} ({}), protocol {}, encryption {}, share {:?}, access {:?}, compression {}, notifications {}",
                        c.welcome.server_name,
                        c.welcome.software,
                        c.protocol,
                        match c.cipher {
                            Some(cipher) => format!("token (x25519 + {cipher})"),
                            None => format!("{:?}", spec.encryption).to_lowercase(),
                        },
                        spec.share,
                        c.welcome.access,
                        c.welcome.compression,
                        c.welcome.notifications()
                    );
                    Ok(())
                }
                Err(e) => bail!("{e}"),
            }
        }
    }
}
