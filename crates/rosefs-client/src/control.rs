//! Control socket of a running mount, used by `rosefs status`, `rosefs sync`
//! and `rosefs cache clear`.
//!
//! Each mount daemon listens on a Unix socket in a private runtime
//! directory (`/run/rosefs` for root, `$XDG_RUNTIME_DIR/rosefs` otherwise),
//! named after a hash of its mount point. One JSON request per line, one
//! JSON reply per line. Only the mount's owner and root may connect
//! (checked with `SO_PEERCRED`, on top of the 0700 directory).

use std::{
    io::{self, BufRead, BufReader, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime},
};

use anyhow::{Context, bail};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    cache::{Cache, JournalOp},
    config::{ConflictPolicy, MountSpec},
    remote::SessionInfo,
    sync::Shared,
};

/// Static facts about the mount, for status output.
#[derive(Clone)]
pub struct MountInfo {
    pub mountpoint: PathBuf,
    pub source: String,
    pub address: String,
    pub share: String,
    pub encryption: String,
    pub compression: bool,
    pub cache_dir: PathBuf,
    pub cache_max_size: u64,
    pub eviction_policy: String,
    pub conflict_policy: String,
}

impl MountInfo {
    pub fn from_spec(spec: &MountSpec) -> Self {
        MountInfo {
            mountpoint: spec.mountpoint.clone(),
            source: spec.what.clone(),
            address: spec.address(),
            share: spec.share.clone(),
            encryption: format!("{:?}", spec.encryption).to_lowercase(),
            compression: spec.compression,
            cache_dir: spec.cache_dir.clone(),
            cache_max_size: spec.cache_max_size,
            eviction_policy: serde_json::to_value(spec.eviction_policy)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default(),
            conflict_policy: match spec.conflict_policy {
                ConflictPolicy::KeepBoth => "keep-both",
                ConflictPolicy::ServerWins => "server-wins",
                ConflictPolicy::ClientWins => "client-wins",
                ConflictPolicy::NewestWins => "newest-wins",
            }
            .into(),
        }
    }
}

fn euid() -> u32 {
    // SAFETY: always safe.
    unsafe { libc::geteuid() }
}

pub fn runtime_dir() -> PathBuf {
    if euid() == 0 {
        return "/run/rosefs".into();
    }
    match std::env::var_os("XDG_RUNTIME_DIR") {
        Some(d) if !d.is_empty() => PathBuf::from(d).join("rosefs"),
        _ => PathBuf::from(format!("/tmp/rosefs-{}", euid())),
    }
}

pub fn socket_path(mountpoint: &Path) -> PathBuf {
    let h = hex::encode(Sha256::digest(mountpoint.as_os_str().as_encoded_bytes()));
    runtime_dir().join(format!("{}.sock", &h[..16]))
}

/// Create the runtime directory, refusing one that someone else controls.
fn private_dir(dir: &Path) -> anyhow::Result<()> {
    match std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("creating {}", dir.display())),
    }
    let md = std::fs::symlink_metadata(dir)?;
    if !md.is_dir() || md.uid() != euid() {
        bail!("{} is not a directory owned by us", dir.display());
    }
    if md.permissions().mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn peer_uid(s: &UnixStream) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: valid fd and correctly sized output buffer.
    let r = unsafe {
        libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len)
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(cred.uid)
}

pub struct ControlServer {
    path: PathBuf,
    inode: u64,
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        // The next mount at this place may have its own socket there by now.
        if std::fs::symlink_metadata(&self.path).is_ok_and(|md| md.ino() == self.inode) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Start serving the control socket of this mount.
pub fn serve(shared: Arc<Shared>, info: MountInfo) -> anyhow::Result<ControlServer> {
    let path = socket_path(&info.mountpoint);
    private_dir(path.parent().expect("socket has a parent"))?;
    // Left over from the previous mount at this mount point, which crashed or is
    // still finishing: the mount point is ours now.
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let inode = std::fs::symlink_metadata(&path)?.ino();
    std::thread::Builder::new().name("rosefs-control".into()).spawn(move || {
        for conn in listener.incoming() {
            if shared.shutdown.load(Ordering::SeqCst) {
                break;
            }
            let Ok(conn) = conn else { continue };
            match peer_uid(&conn) {
                Ok(uid) if uid == 0 || uid == euid() => {}
                _ => continue,
            }
            let (shared, info) = (shared.clone(), info.clone());
            std::thread::spawn(move || {
                if let Err(e) = handle(&shared, &info, conn) {
                    tracing::debug!("control connection: {e}");
                }
            });
        }
    })?;
    Ok(ControlServer { path, inode })
}

fn handle(shared: &Shared, info: &MountInfo, conn: UnixStream) -> io::Result<()> {
    conn.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut line = String::new();
    BufReader::new(&conn).read_line(&mut line)?;
    let req: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
    let reply = match req.get("cmd").and_then(Value::as_str) {
        Some("status") => status(shared, info),
        Some("sync") => {
            let secs = req.get("timeout").and_then(Value::as_u64).unwrap_or(60);
            // Revalidate everything, then wait for the upload queue.
            shared.cache().invalidate_all();
            if let Some(inv) = shared.invalidator.get() {
                inv.all();
            }
            let remaining = shared.wait_drained(Duration::from_secs(secs));
            json!({ "ok": true, "online": shared.remote.is_online(), "remaining": remaining })
        }
        Some("cache-clear") => {
            let st = shared.evict(Cache::clear_clean);
            let _ = shared.cache().save();
            json!({ "ok": true, "evicted": st.evicted, "freed": st.freed, "remaining": st.remaining })
        }
        _ => json!({ "ok": false, "error": "unknown command" }),
    };
    let mut w = &conn;
    w.write_all(serde_json::to_string(&reply).unwrap_or_default().as_bytes())?;
    w.write_all(b"\n")
}

fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn describe(op: &JournalOp) -> String {
    match op {
        JournalOp::Mkdir { path, .. } => format!("mkdir  {path}"),
        JournalOp::Put { path } => format!("upload {path}"),
        JournalOp::Unlink { path, .. } => format!("delete {path}"),
        JournalOp::Rmdir { path } => format!("rmdir  {path}"),
        JournalOp::Rename { from, to } => format!("rename {from} -> {to}"),
        JournalOp::SetAttr { path, .. } => format!("attrs  {path}"),
        JournalOp::Symlink { path, target } => format!("link   {path} -> {target}"),
        JournalOp::MakeNode { path, .. } => format!("mknod  {path}"),
        JournalOp::SetXattr { path, name, .. } => format!("xattr  {path} {name}"),
    }
}

fn status(shared: &Shared, info: &MountInfo) -> Value {
    let session = shared.remote.session_info();
    let (queue, put_paths, used, entries, conflicts, cache_access, synced) = {
        let mut cache = shared.cache();
        let queue: Vec<String> = cache.journal().iter().map(describe).collect();
        let puts: Vec<String> = cache
            .journal()
            .iter()
            .filter_map(|op| match op {
                JournalOp::Put { path } => Some(cache.data_path(path)),
                _ => None,
            })
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        (queue, puts, cache.cached_bytes(), cache.entry_count(), cache.conflict_files(), cache.access(), cache.pending_sync().is_none())
    };
    let upload_bytes: u64 = put_paths.iter().filter_map(|p| std::fs::metadata(p).ok()).map(|m| m.len()).sum();
    let st = shared.status.lock().unwrap().clone();
    let transfer = shared.remote.stats.lock().unwrap().clone();
    let open_files: u32 = shared.open_files.lock().unwrap().values().sum();
    let writers = shared.writers.lock().unwrap().len();
    json!({
        "ok": true,
        "mountpoint": info.mountpoint,
        "source": info.source,
        "server": info.address,
        "share": info.share,
        "online": session.is_some(),
        "session": session.map(|SessionInfo { protocol, welcome: w, cipher, since }| json!({
            "server_name": w.server_name,
            "connected_secs": since.elapsed().as_secs(),
            "cipher": cipher,
            "access": format!("{:?}", w.access),
            "compression": w.compression.to_string(),
            "notifications": w.notifications(),
            "server_software": w.software,
            "protocol": protocol,
            "features": w.features,
        })),
        "access": cache_access.map(|a| format!("{a:?}")),
        "encryption": info.encryption,
        "compression_requested": info.compression,
        "conflict_policy": info.conflict_policy,
        "queue": {
            "ops": queue.len(),
            "uploads": put_paths.len(),
            "upload_bytes": upload_bytes,
            "items": queue.iter().take(50).collect::<Vec<_>>(),
        },
        "conflicts": {
            "dir": info.cache_dir.join("conflicts"),
            "files": conflicts.iter().map(|(n, s)| json!({ "name": n, "size": s })).collect::<Vec<_>>(),
            "since_mount": st.conflicts,
        },
        "cache": {
            "dir": info.cache_dir,
            "used": used,
            "limit": info.cache_max_size,
            "policy": info.eviction_policy,
            "entries": entries,
            "open_files": open_files,
            "writers": writers,
            // Whether all saved changes would survive a power loss.
            "synced": synced,
        },
        "transfer": { "down": transfer.bytes_down, "up": transfer.bytes_up, "uploads": st.uploads },
        "last_upload": st.last_upload.map(unix_secs),
        "last_error": st.last_error.map(|(p, m, t)| json!({ "path": p, "message": m, "time": unix_secs(t) })),
    })
}

// ---- client side ---------------------------------------------------------

/// Send one request to the mount at `socket` and return its reply.
pub fn request(socket: &Path, req: &Value, timeout: Duration) -> anyhow::Result<Value> {
    let conn = UnixStream::connect(socket).with_context(|| format!("connecting to {}", socket.display()))?;
    conn.set_read_timeout(Some(timeout))?;
    let mut w = &conn;
    w.write_all(serde_json::to_string(req)?.as_bytes())?;
    w.write_all(b"\n")?;
    let mut line = String::new();
    BufReader::new(&conn).read_line(&mut line)?;
    let v: Value = serde_json::from_str(&line).context("invalid reply")?;
    if v.get("ok").and_then(Value::as_bool) != Some(true) {
        bail!("{}", v.get("error").and_then(Value::as_str).unwrap_or("request failed"));
    }
    Ok(v)
}

/// Control sockets of all mounts of this user (or of root).
pub fn all_sockets() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(runtime_dir())
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "sock"))
        .collect();
    v.sort();
    v
}

pub fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 { format!("{n} B") } else { format!("{v:.1} {}", UNITS[u]) }
}

fn human_duration(secs: u64) -> String {
    let (days, hours, minutes) = (secs / 86400, secs / 3600 % 24, secs / 60 % 60);
    let days_unit = if days == 1 { "day" } else { "days" };
    let parts: Vec<_> = [(days, days_unit), (hours, "h"), (minutes, "m"), (secs % 60, "s")]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, unit)| format!("{n}{unit}"))
        .collect();
    if parts.is_empty() { "0s".into() } else { parts.join(" ") }
}

/// Human-readable rendering of a `status` reply.
pub fn render_status(v: &Value) -> String {
    let s = |p: &str| v.pointer(p).and_then(Value::as_str).unwrap_or("").to_string();
    let n = |p: &str| v.pointer(p).and_then(Value::as_u64).unwrap_or(0);
    let b = |p: &str| v.pointer(p).and_then(Value::as_bool).unwrap_or(false);
    let mut out = format!("{}  ({})\n", s("/mountpoint"), s("/source"));
    if b("/online") {
        out += &format!(
            "  state:        online: {} ({}), connected {}{}\n",
            s("/session/server_name"),
            s("/server"),
            human_duration(n("/session/connected_secs")),
            if b("/session/notifications") { ", change notifications" } else { "" }
        );
        if !s("/session/server_software").is_empty() {
            out += &format!("  server:       {}, protocol v{}\n", s("/session/server_software"), n("/session/protocol"));
        }
    } else {
        out += &format!("  state:        OFFLINE: {} unreachable, working from the cache\n", s("/server"));
    }
    // Encryption and compression are independent settings.
    out += &format!(
        "  encryption:   {}\n",
        match s("/encryption").as_str() {
            "tls" => "TLS".to_string(),
            "token" => match s("/session/cipher").as_str() {
                "" => "token (keys from the token, no certificates)".to_string(),
                cipher => format!("token (x25519 + {cipher})"),
            },
            "none" => "none (plain TCP)".to_string(),
            "ssh" => "SSH".to_string(),
            other => other.to_string(),
        }
    );
    let padded = if s("/encryption") != "none" { ", length-padded" } else { "" };
    let compression = match (b("/compression_requested"), b("/online"), s("/session/compression").as_str()) {
        (false, _, _) => "off (disabled in the client config)".to_string(),
        (true, false, _) => "zstd requested (offline)".to_string(),
        (true, true, "all") => format!("zstd, all data{padded}"),
        (true, true, "metadata") => format!("zstd, metadata only: file contents uncompressed{padded}"),
        (true, true, _) => "off (disabled for this share on the server)".to_string(),
    };
    out += &format!("  compression:  {compression}\n");
    let access = match s("/access").as_str() {
        "ReadWrite" => "read-write",
        "ReadOnly" => "read-only",
        _ => "unknown",
    };
    out += &format!("  access:       {access}\n");
    let ops = n("/queue/ops");
    if ops == 0 {
        out += "  upload queue: empty, everything is synchronized\n";
    } else {
        out += &format!(
            "  upload queue: {ops} pending operation(s), {} file(s), {}\n",
            n("/queue/uploads"),
            human_size(n("/queue/upload_bytes"))
        );
        for item in v.pointer("/queue/items").and_then(Value::as_array).into_iter().flatten().take(10) {
            out += &format!("                  {}\n", item.as_str().unwrap_or(""));
        }
        if ops > 10 {
            out += &format!("                  … and {} more\n", ops - 10);
        }
    }
    let files = v.pointer("/conflicts/files").and_then(Value::as_array).cloned().unwrap_or_default();
    out += &format!(
        "  conflicts:    {} since mount (policy {}); {} local version(s) kept in {}\n",
        n("/conflicts/since_mount"),
        s("/conflict_policy"),
        files.len(),
        s("/conflicts/dir")
    );
    let limit = n("/cache/limit");
    out += &format!(
        "  cache:        {} of {} ({}), {} entries, {} open file(s)\n",
        human_size(n("/cache/used")),
        if limit == 0 { "unlimited".into() } else { human_size(limit) },
        s("/cache/policy"),
        n("/cache/entries"),
        n("/cache/open_files")
    );
    out += &format!(
        "  transferred:  {} down, {} up, {} upload(s)\n",
        human_size(n("/transfer/down")),
        human_size(n("/transfer/up")),
        n("/transfer/uploads")
    );
    if let Some(e) = v.get("last_error").filter(|e| !e.is_null()) {
        out += &format!(
            "  last error:   {}: {}\n",
            e.get("path").and_then(Value::as_str).unwrap_or(""),
            e.get("message").and_then(Value::as_str).unwrap_or("")
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_socket_names() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(human_size(10 << 30), "10.0 GiB");
        let a = socket_path(Path::new("/mnt/a"));
        assert_ne!(a, socket_path(Path::new("/mnt/b")));
        assert_eq!(a, socket_path(Path::new("/mnt/a")));
        assert!(a.to_string_lossy().ends_with(".sock"));
    }

    #[test]
    fn renders_offline_status() {
        let v = json!({
            "ok": true, "mountpoint": "/mnt/docs", "source": "rosefs://nas/docs", "server": "nas:7420",
            "online": false, "access": "ReadWrite", "encryption": "tls", "compression_requested": false,
            "conflict_policy": "keep-both",
            "queue": { "ops": 2, "uploads": 1, "upload_bytes": 2048, "items": ["upload a.txt", "mkdir d"] },
            "conflicts": { "dir": "/c", "files": [], "since_mount": 0 },
            "cache": { "used": 1024, "limit": 0, "policy": "lru", "entries": 5, "open_files": 0 },
            "transfer": { "down": 0, "up": 0, "uploads": 0 }, "last_error": null,
        });
        let text = render_status(&v);
        assert!(text.contains("OFFLINE"), "{text}");
        assert!(text.contains("2 pending operation(s), 1 file(s), 2.0 KiB"), "{text}");
        assert!(text.contains("upload a.txt"));
        assert!(text.contains("unlimited"));
        assert!(text.contains("encryption:   TLS"), "{text}");
        assert!(text.contains("compression:  off (disabled in the client config)"), "{text}");
        let mut v = v;
        v["online"] = json!(true);
        v["compression_requested"] = json!(true);
        v["session"] = json!({ "server_name": "nas", "connected_secs": 5, "compression": "metadata", "notifications": true });
        let text = render_status(&v);
        assert!(text.contains("zstd, metadata only: file contents uncompressed, length-padded"), "{text}");
        v["session"]["compression"] = json!("off");
        assert!(render_status(&v).contains("off (disabled for this share on the server)"));
    }

    #[test]
    fn durations() {
        for (secs, text) in [(0, "0s"), (59, "59s"), (3600, "1h"), (86_400 + 61, "1day 1m 1s"), (200_000, "2days 7h 33m 20s")] {
            assert_eq!(human_duration(secs), text);
        }
    }
}
