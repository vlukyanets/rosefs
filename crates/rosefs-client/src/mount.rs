//! Mounting: the long-running FUSE process and the `mount.rosefs` helper.
//!
//! systemd runs `mount -t rosefs WHAT WHERE -o OPTS`, which execs
//! `mount.rosefs WHAT WHERE -o OPTS`. The helper validates the options,
//! re-executes itself (`ROSEFS_FOREGROUND=1`; new session once mounted) and
//! exits 0 once the mount is visible in `/proc/self/mountinfo`, so systemd
//! sees the mount unit become active. The detached process stays in the
//! mount unit's cgroup and serves FUSE requests until unmounted.

use std::{
    io::IsTerminal,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use fuser::MountOption;
use signal_hook::{
    consts::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};

use crate::{
    cache::Cache,
    control,
    config::MountSpec,
    fs::RoseFs,
    lock::{self, CacheLock},
    remote::{ConnectError, Remote, Target},
    sync::{self, Shared},
    watchdog::Watchdog,
};

pub const FOREGROUND_ENV: &str = "ROSEFS_FOREGROUND";

/// Mount and serve until unmounted or signalled. To be called on the main
/// thread (see [`Watchdog::start`]).
pub fn run_foreground(spec: MountSpec) -> anyhow::Result<()> {
    raise_open_files();
    if let Some(former) = &spec.former_cache_dir {
        check_former_cache(former, &spec.cache_dir, &spec.mountpoint)?;
    }
    // Declared first, so that it is released last.
    let mut lock = CacheLock::acquire(&spec.cache_dir, &spec.mountpoint)
        .with_context(|| format!("cache {}", spec.cache_dir.display()))?;
    let cache = Cache::open(&spec.cache_dir).with_context(|| format!("opening cache {}", spec.cache_dir.display()))?;
    mark_cache(&spec.cache_dir, &format!("{}/{}", spec.address(), spec.share)).context("marking the cache")?;
    let target = Target::from_spec(&spec, cache.client_id().to_string());
    let remote = Remote::new(target);
    let (notify_tx, notify_rx) = std::sync::mpsc::channel();
    remote.set_notify_sink(notify_tx);
    let shared = Arc::new(Shared::new(&spec, remote, cache));
    // The mount does not wait for a server that hangs: we try again later.
    let failed = sync::try_connect(&shared, first_attempt(&spec)).err();
    if let Some(e) = &failed {
        may_mount_offline(&spec, e)?;
    }
    let bg = sync::spawn_background(shared.clone(), notify_rx, failed);

    let fs = RoseFs::new(shared.clone(), &spec);
    let invalidation = fs.invalidation_target();
    let mut session = fuser::Session::new(fs, &spec.mountpoint, &fuse_options(&spec))
        .with_context(|| format!("mounting on {}", spec.mountpoint.display()))?;
    if std::env::var_os(FOREGROUND_ENV).is_some() {
        // Detach, but not before the share is mounted: with an automount unit
        // only systemd's process group gets past the autofs mount point, anybody
        // else waits for the mount, so we would wait for ourselves.
        // SAFETY: no preconditions; fails harmlessly for a group leader.
        unsafe { libc::setsid() };
    }
    // Before anything can get stuck (see `watchdog`).
    let id = connection_id(&spec.mountpoint);
    let _watchdog = id
        .as_ref()
        .context("mount not found")
        .and_then(|id| Ok(Watchdog::start(id)?))
        .map_err(|e| tracing::warn!("no watchdog: if this process is killed the mount may hang until `umount -f`: {e:#}"))
        .ok();
    invalidation.install(session.notifier());
    let _control = control::serve(shared.clone(), control::MountInfo::from_spec(&spec))
        .map_err(|e| tracing::warn!("control socket unavailable (rosefs status will not work): {e:#}"))
        .ok();
    let (unmounted, hurry) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let signals = handle_signals(session.unmount_callable(), unmounted.clone(), hurry.clone())?;
    tracing::info!(what = %spec.what, mountpoint = %spec.mountpoint.display(), "mounted");
    let result = session.run();
    unmounted.store(true, Ordering::SeqCst);
    if result.is_ok() && connection_id(&spec.mountpoint) != id {
        // Unmounted by someone else (umount, systemd). Dropping the session would
        // unmount once more (fuser 0.15 misjudges that) and could hit a new mount.
        if let Err(e) = shared.save() {
            tracing::error!("saving cache state: {e}");
        }
        std::mem::forget(session);
    } else {
        drop(session);
    }
    lock.finishing();
    // Give queued uploads a chance before exiting; the rest stays in the
    // journal and is uploaded at the next mount.
    let left = shared.wait_drained_unless(spec.io_timeout, || hurry.load(Ordering::SeqCst) || lock.wanted());
    if left > 0 {
        tracing::warn!(ops = left, "changes still queued; they will be uploaded at the next mount");
    }
    shared.shutdown.store(true, Ordering::SeqCst);
    if left > 0 {
        // Do not wait for the answer to an upload that is under way.
        shared.remote.disconnect();
    }
    shared.queue_cv.notify_all();
    bg.join();
    signals.close();
    if let Err(e) = sync::sync_fetched(&shared, Some(Instant::now() + spec.io_timeout)) {
        tracing::warn!("saving cache state: {e}");
    }
    shared.cache().checkpoint()?;
    tracing::info!("unmounted");
    result.context("FUSE session")
}

/// After the first attempt to connect failed with `e`: mount all the same, and
/// try again later, unless the server will not have us.
fn may_mount_offline(spec: &MountSpec, e: &ConnectError) -> anyhow::Result<()> {
    match e {
        // For now: we try again.
        ConnectError::Rejected(rosefs_proto::ErrorKind::Busy, _) => {
            tracing::warn!("{}: {e}; mounting in offline mode", spec.address())
        }
        ConnectError::Rejected(kind, msg) => bail!("server rejected the connection ({kind}): {msg}"),
        ConnectError::Impostor => bail!("{e}"),
        ConnectError::SshHostKey(_) | ConnectError::SshLogin(_) => tracing::error!("{e}; mounting in offline mode"),
        ConnectError::Network(e) => tracing::warn!("{} unreachable ({e}); mounting in offline mode", spec.address()),
    }
    Ok(())
}

fn fuse_options(spec: &MountSpec) -> Vec<MountOption> {
    let mut options = vec![
        MountOption::FSName(spec.what.clone()),
        // Not `Subtype`: fuser drops that when it mounts itself, as root.
        MountOption::CUSTOM("subtype=rosefs".into()),
        MountOption::DefaultPermissions,
        if spec.read_only { MountOption::RO } else { MountOption::RW },
    ];
    if spec.allow_other {
        options.push(MountOption::AllowOther);
    }
    if spec.noexec {
        options.push(MountOption::NoExec);
    }
    if spec.nosuid {
        options.push(MountOption::NoSuid);
    }
    if spec.nodev {
        options.push(MountOption::NoDev);
    }
    options
}

/// The first signal unmounts; further ones, once that is done (`unmounted`),
/// ask not to wait for the uploads (`hurry`).
fn handle_signals(
    mut unmounter: fuser::SessionUnmounter,
    unmounted: Arc<AtomicBool>,
    hurry: Arc<AtomicBool>,
) -> std::io::Result<signal_hook::iterator::Handle> {
    let mut signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
    let handle = signals.handle();
    std::thread::spawn(move || {
        for sig in signals.forever() {
            if unmounted.load(Ordering::SeqCst) {
                tracing::info!(sig, "signal received, not waiting for the uploads");
                hurry.store(true, Ordering::SeqCst);
                continue;
            }
            tracing::info!(sig, "signal received, unmounting");
            if let Err(e) = unmounter.unmount() {
                tracing::error!("unmount failed: {e}");
            }
        }
    });
    Ok(handle)
}

/// File in a cache directory that says which share it belongs to.
const OWNER_FILE: &str = "share";

/// Mark the cache as used by `share` (`host:port/share`).
fn mark_cache(dir: &Path, share: &str) -> std::io::Result<()> {
    std::fs::write(dir.join(OWNER_FILE), share)
}

/// Earlier versions could keep several shares in one cache, `former`. Nobody
/// can tell which of them its unsent changes belong to, so do not guess: refuse
/// to mount until the user has decided. Without such changes `dir` is just
/// filled again.
fn check_former_cache(former: &Path, dir: &Path, mountpoint: &Path) -> anyhow::Result<()> {
    if !former.is_dir() || former.join(OWNER_FILE).exists() {
        return Ok(());
    }
    let context = || format!("former cache {}", former.display());
    let _lock = CacheLock::acquire(former, mountpoint).with_context(context)?;
    let unsent = Cache::open(former).with_context(context)?.journal().len();
    if unsent > 0 {
        bail!(
            "{former} was used by an earlier version, possibly for several shares, and holds {unsent} change(s) not sent \
             to the server. If they belong to this share, run `mv -T '{former}' '{dir}'` and mount again; \
             otherwise do this for the share they belong to, or move the directory away",
            former = former.display(),
            dir = dir.display(),
        );
    }
    tracing::info!("{} is no longer used and can be deleted (see its `conflicts` directory first)", former.display());
    Ok(())
}

/// Unescape a `/proc/self/mountinfo` field (`\040` etc.).
fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push(u8::from_str_radix(&s[i + 1..i + 4], 8).unwrap_or(b'?'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether a rosefs FUSE filesystem is mounted at `mountpoint`.
pub fn is_mounted(mountpoint: &Path) -> bool {
    connection_id(mountpoint).is_some()
}

/// Name of the topmost rosefs mount at `mountpoint` in
/// `/sys/fs/fuse/connections`: its minor device number.
fn connection_id(mountpoint: &Path) -> Option<String> {
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let want = mountpoint.to_string_lossy();
    info.lines().rev().find_map(|line| {
        let fields: Vec<&str> = line.split(' ').collect();
        let fstype = line.split(" - ").nth(1).and_then(|rest| rest.split(' ').next()).unwrap_or("");
        let found = fields.len() > 4 && unescape(fields[4]) == want && fstype == "fuse.rosefs";
        found.then(|| fields[2].split(':').nth(1).map(str::to_string)).flatten()
    })
}

/// Every file open in the mount is open here, too: allow as many as we may.
fn raise_open_files() {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: valid pointers.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            limit.rlim_cur = limit.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

/// How long mounting waits for the server before it goes on offline.
fn first_attempt(spec: &MountSpec) -> Duration {
    spec.connect_timeout * 2
}

/// Start `cmd` in the background and wait until the mount appears.
pub fn spawn_and_wait(mut cmd: Command, spec: &MountSpec) -> anyhow::Result<()> {
    let mountpoint = &spec.mountpoint;
    let timeout = lock::WAIT + first_attempt(spec) + Duration::from_secs(5);
    if is_mounted(mountpoint) {
        bail!("{} is already mounted", mountpoint.display());
    }
    cmd.env(FOREGROUND_ENV, "1").stdin(Stdio::null()).stdout(Stdio::null());
    let mut child = cmd.spawn().context("starting the rosefs daemon")?;
    let deadline = Instant::now() + timeout;
    loop {
        if is_mounted(mountpoint) {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            bail!("rosefs exited ({status}) before the mount was established; see the log above");
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            bail!("timed out waiting for the mount");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn canonical_mountpoint(p: &Path) -> anyhow::Result<PathBuf> {
    let c = p.canonicalize().with_context(|| format!("mount point {}", p.display()))?;
    if !c.is_dir() {
        bail!("mount point {} is not a directory", c.display());
    }
    Ok(c)
}

pub fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal())
        // It would panic if stderr is gone, e.g. as the terminal was closed.
        .log_internal_errors(false)
        .try_init();
}

/// Entry point of `mount.rosefs WHAT WHERE [-sfnv] [-o OPTIONS]`.
pub fn helper_main() -> std::process::ExitCode {
    init_logging();
    match helper(std::env::args().skip(1).collect()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mount.rosefs: {e:#}");
            // mount(8) convention: 32 = mount failure.
            std::process::ExitCode::from(32)
        }
    }
}

/// Arguments of the mount helper.
struct HelperArgs {
    positional: Vec<String>,
    /// Comma-separated, of all `-o`.
    options: String,
    fake: bool,
}

fn parse_args(args: &[String]) -> anyhow::Result<HelperArgs> {
    let mut positional = Vec::new();
    let mut options = Vec::new();
    let mut fake = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "-o" {
            options.push(it.next().context("-o needs an argument")?.as_str());
        } else if let Some(o) = a.strip_prefix("-o") {
            options.push(o);
        } else if a == "-t" || a == "-N" {
            it.next();
        } else if let Some(flags) = a.strip_prefix('-') {
            // -s (sloppy), -n (no mtab), -v (verbose): nothing to do.
            fake |= flags.contains('f');
        } else {
            positional.push(a.clone());
        }
    }
    options.retain(|o| !o.is_empty());
    Ok(HelperArgs { positional, options: options.join(","), fake })
}

fn helper(args: Vec<String>) -> anyhow::Result<()> {
    let HelperArgs { positional, options, fake } = parse_args(&args)?;
    let [what, mountpoint] = positional.as_slice() else {
        bail!("usage: mount.rosefs rosefs://HOST[:PORT]/SHARE MOUNTPOINT [-o OPTIONS]");
    };
    let mountpoint = canonical_mountpoint(Path::new(mountpoint))?;
    let spec = MountSpec::resolve(what, &mountpoint, &options)?;
    if fake {
        return Ok(());
    }
    if std::env::var_os(FOREGROUND_ENV).is_some() {
        return run_foreground(spec);
    }
    // current_exe() resolves the mount.rosefs symlink; keep argv[0] so the
    // child dispatches to the helper again.
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg0("mount.rosefs").args(&args);
    spawn_and_wait(cmd, &spec)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn mountinfo_unescape() {
        assert_eq!(unescape("/mnt/my\\040share"), "/mnt/my share");
        assert_eq!(unescape("/plain"), "/plain");
    }

    #[test]
    fn unsent_changes_in_a_shared_cache_stop_the_mount() {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (dir.path().join("old"), dir.path().join("new"));
        let check = || check_former_cache(&old, &new, Path::new("/mnt/a"));
        check().unwrap();
        assert!(!old.exists());

        // Nothing in it that is not on the server, too.
        drop(Cache::open(&old).unwrap());
        check().unwrap();

        let mut c = Cache::open(&old).unwrap();
        c.push_op(crate::cache::JournalOp::Rmdir { path: "d".into() });
        c.save().unwrap();
        drop(c);
        let e = check().unwrap_err().to_string();
        assert!(e.contains(old.to_str().unwrap()) && e.contains(new.to_str().unwrap()), "{e}");

        // Another share uses it by right.
        mark_cache(&old, "nas:7420/a_b").unwrap();
        check().unwrap();
        // Moved as the message says.
        fs::remove_file(old.join(OWNER_FILE)).unwrap();
        fs::rename(&old, &new).unwrap();
        check().unwrap();
        assert_eq!(Cache::open(&new).unwrap().journal().len(), 1);
    }

    #[test]
    fn helper_takes_all_options() {
        let parse = |args: &[&str]| {
            let a = parse_args(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).unwrap();
            (a.positional.join(" "), a.options, a.fake)
        };
        let expected = |options: &str, fake| ("W M".to_string(), options.to_string(), fake);
        assert_eq!(parse(&["W", "M"]), expected("", false));
        assert_eq!(parse(&["W", "M", "-sn", "-o", "ro,uid=1", "-ouid=2", "-t", "rosefs", "-o", "noexec"]), expected("ro,uid=1,uid=2,noexec", false));
        assert_eq!(parse(&["-o", "", "-o", "ro", "W", "M", "-f"]), expected("ro", true));
        assert!(parse_args(&["-o".to_string()]).is_err());
    }
}
