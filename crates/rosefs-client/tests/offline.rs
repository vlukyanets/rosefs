//! End-to-end tests of offline mode: a real `rosefsd`, a real FUSE mount.
//!
//! Each test mounts a share, interrupts the connection (by stopping the server
//! or cutting it in a TCP proxy), changes files through the mount and, for
//! conflicts, directly in the exported directory, restores the connection and
//! checks what both sides end up with.
//!
//! No root needed, but `/dev/fuse` and `fusermount3` are. Without them the
//! tests are skipped with a message, or fail if `ROSEFS_REQUIRE_FUSE` is set.

use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::{CString, OsStr},
    fs::{self, File, Permissions},
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    os::{fd::AsRawFd, unix::{ffi::OsStrExt, fs::{DirEntryExt, FileExt, FileTypeExt, MetadataExt, PermissionsExt, symlink}, net::UnixListener}},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use rosefs_client::mount::is_mounted;
use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(20);
const HOUR: Duration = Duration::from_secs(3600);

fn fuse_available() -> bool {
    let ok = File::options().read(true).write(true).open("/dev/fuse").is_ok()
        && Command::new("fusermount3").arg("-V").output().is_ok_and(|o| o.status.success());
    if !ok {
        assert!(std::env::var_os("ROSEFS_REQUIRE_FUSE").is_none(), "/dev/fuse or fusermount3 is not usable");
        eprintln!("SKIPPED: /dev/fuse or fusermount3 is not usable");
    }
    ok
}

/// Whether we can become root of a user namespace.
fn namespaces_available() -> bool {
    let ok = Command::new("unshare").args(["-rm", "true"]).status().is_ok_and(|s| s.success());
    if !ok {
        assert!(std::env::var_os("ROSEFS_REQUIRE_FUSE").is_none(), "user namespaces are not usable");
        eprintln!("SKIPPED: user namespaces are not usable");
    }
    ok
}

/// Path of the SSH daemon, which wants to be started by its full path.
fn sshd() -> Option<&'static str> {
    let found = ["/usr/sbin/sshd", "/usr/bin/sshd"].into_iter().find(|p| Path::new(p).exists());
    if found.is_none() {
        assert!(std::env::var_os("ROSEFS_REQUIRE_FUSE").is_none(), "sshd is not installed");
        eprintln!("SKIPPED: sshd is not installed");
    }
    found
}

/// Path of an up-to-date `rosefsd`. Cargo only provides the binaries of the
/// package under test, so build the server's explicitly.
fn rosefsd() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let out = Command::new(env!("CARGO"))
            .args(["build", "-p", "rosefs-server", "--bin", "rosefsd", "--message-format=json"])
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .stderr(Stdio::inherit())
            .output()
            .expect("running cargo");
        assert!(out.status.success(), "building rosefsd failed");
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .filter(|m| m["target"]["name"] == "rosefsd")
            .find_map(|m| m["executable"].as_str().map(PathBuf::from))
            .expect("cargo did not report the rosefsd executable")
    })
}

#[track_caller]
fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn read(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path).ok()
}

/// A free address for a server. It must stay free while the server is down, so
/// every test gets its own loopback IP: a port alone could be taken by another
/// test or by an outgoing connection.
fn server_address() -> SocketAddr {
    static NEXT: AtomicU8 = AtomicU8::new(1);
    let pid = std::process::id();
    let ip = [127, 1 + ((pid >> 8) % 254) as u8, pid as u8, NEXT.fetch_add(1, Ordering::Relaxed)];
    TcpListener::bind(SocketAddr::from((ip, 0))).unwrap().local_addr().unwrap()
}

/// Reproducible incompressible data.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    std::iter::repeat_with(|| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as u8
    })
    .take(len)
    .collect()
}

/// Run a command to completion and return its trimmed stdout.
#[track_caller]
fn run(cmd: &mut Command) -> String {
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{cmd:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

type Trigger = Box<dyn FnMut() -> bool + Send>;

#[derive(Default)]
struct Link {
    /// Refuse connections.
    down: bool,
    /// Cut the link after this many more bytes from the client.
    upload_budget: Option<usize>,
    /// Checked before a reply is passed on; `true` cuts the link instead.
    cut_before_reply: Option<Trigger>,
    /// Do not pass on what the client sends; the connection stays up.
    hold_upstream: bool,
    /// Pass on only that many bytes per second in each direction.
    rate: Option<u64>,
    streams: Vec<TcpStream>,
}

impl Link {
    fn cut(&mut self) {
        self.down = true;
        for s in self.streams.drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

/// TCP proxy between client and server that can break the connection at a
/// chosen moment while the server keeps running.
struct Proxy {
    address: SocketAddr,
    link: Arc<Mutex<Link>>,
}

impl Proxy {
    fn start(server: SocketAddr) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let link = Arc::new(Mutex::new(Link::default()));
        let l = link.clone();
        // Ends with the test process.
        std::thread::spawn(move || {
            for client in listener.incoming().map_while(Result::ok) {
                let mut link = l.lock().unwrap();
                if link.down {
                    continue;
                }
                let Ok(server) = TcpStream::connect(server) else { continue };
                link.streams.extend([client.try_clone().unwrap(), server.try_clone().unwrap()]);
                let (c, s) = (client.try_clone().unwrap(), server.try_clone().unwrap());
                let (up, down) = (l.clone(), l.clone());
                std::thread::spawn(move || Self::pump(client, server, &up, true));
                std::thread::spawn(move || Self::pump(s, c, &down, false));
            }
        });
        Proxy { address, link }
    }

    fn pump(mut from: TcpStream, mut to: TcpStream, link: &Mutex<Link>, upstream: bool) {
        let mut buf = vec![0; 64 << 10];
        while let Ok(n @ 1..) = from.read(&mut buf) {
            let mut pass = n;
            let rate = link.lock().unwrap().rate;
            if let Some(rate) = rate {
                std::thread::sleep(Duration::from_secs_f64(n as f64 / rate as f64));
            }
            while upstream && link.lock().unwrap().hold_upstream {
                std::thread::sleep(Duration::from_millis(5));
            }
            {
                let mut link = link.lock().unwrap();
                if upstream {
                    if let Some(budget) = &mut link.upload_budget {
                        pass = n.min(*budget);
                        *budget -= pass;
                    }
                } else if link.cut_before_reply.as_mut().is_some_and(|t| t()) {
                    link.cut();
                    break;
                }
            }
            if to.write_all(&buf[..pass]).is_err() {
                break;
            }
            if pass < n {
                link.lock().unwrap().cut();
                break;
            }
        }
        let _ = from.shutdown(Shutdown::Both);
        let _ = to.shutdown(Shutdown::Both);
    }

    fn is_down(&self) -> bool {
        self.link.lock().unwrap().down
    }

    fn restore(&self) {
        *self.link.lock().unwrap() = Link::default();
    }
}

/// Sorted names in a directory.
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> =
        fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    v.sort();
    v
}

/// How to set up a [`Rig`].
struct Setup<'a> {
    policy: &'a str,
    encryption: &'a str,
    /// Connect the client through a [`Proxy`].
    proxy: bool,
    /// Never fetch a whole file because it is written.
    write_in_place: bool,
    /// Files that exist from the start; they are read once through the mount,
    /// so the client has them cached.
    files: &'a [(&'a str, &'a [u8])],
}

impl Default for Setup<'_> {
    fn default() -> Self {
        Setup { policy: "keep-both", encryption: "token", proxy: false, write_in_place: false, files: &[] }
    }
}

/// An SSH server of our own (`encryption = "ssh"`). Its files are in the rig's
/// directory: `sshd.log`, `authorized_keys`, and for the client `known_hosts`,
/// which does not exist at first.
struct Sshd {
    root: PathBuf,
    address: SocketAddr,
    process: Option<Child>,
}

impl Sshd {
    fn new(root: &Path) -> Sshd {
        let r = root.display();
        // A name that `ssh` would take apart or expand.
        for key in ["host_key", "client key%d"] {
            run(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(root.join(key)));
        }
        let address = server_address();
        let config = format!(
            "ListenAddress {address}\nHostKey {r}/host_key\nAuthorizedKeysFile {r}/authorized_keys\nPidFile none\n\
             StrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n\
             ForceCommand {r}/bin/login-shell\n"
        );
        fs::write(root.join("sshd_config"), config).unwrap();
        let config = format!(
            "Host nas-ssh\nHostName {}\nPort {}\nUserKnownHostsFile {r}/known_hosts\nGlobalKnownHostsFile none\n",
            address.ip(),
            address.port()
        );
        fs::write(root.join("ssh_config"), config).unwrap();
        // Nothing may depend on the configuration of who runs the tests.
        fs::create_dir(root.join("bin")).unwrap();
        fs::create_dir(root.join("home")).unwrap();
        let script = |name: &str, text: String| {
            let path = root.join("bin").join(name);
            fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
            fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        };
        let real = run(Command::new("sh").args(["-c", "command -v ssh"]));
        script("ssh", format!("exec {real} -F {r}/ssh_config \"$@\""));
        script("rosefsd", format!("exec {} -c {r}/server.toml \"$@\"", rosefsd().display()));
        script("login-shell", format!("HOME={r}/home PATH={r}/bin:/usr/bin:/bin exec sh -c \"$SSH_ORIGINAL_COMMAND\""));
        let sshd = Sshd { root: root.into(), address, process: None };
        sshd.authorize(true);
        sshd
    }

    fn start(&mut self) {
        let log = File::options().create(true).append(true).open(self.root.join("sshd.log")).unwrap();
        let config = self.root.join("sshd_config");
        self.process = Some(Command::new(sshd().unwrap()).args(["-D", "-e", "-f"]).arg(config).stderr(log).spawn().unwrap());
        wait_for("sshd listens", || TcpStream::connect(self.address).is_ok());
    }

    /// Existing connections stay.
    fn stop(&mut self) {
        if let Some(mut p) = self.process.take() {
            let _ = p.kill();
            let _ = p.wait();
        }
    }

    /// Make `key` the known host key of the server.
    fn know_host(&self, key: &str) {
        let public = read(self.root.join(key).with_extension("pub")).unwrap();
        let line = format!("[{}]:{} {public}", self.address.ip(), self.address.port());
        fs::write(self.root.join("known_hosts"), line).unwrap();
    }

    fn authorize(&self, yes: bool) {
        let public = read(self.root.join("client key%d.pub")).unwrap();
        fs::write(self.root.join("authorized_keys"), if yes { public } else { String::new() }).unwrap();
    }

    /// The server processes that clients have started.
    fn sessions(&self) -> usize {
        let config = self.root.join("server.toml");
        let pids = fs::read_dir("/proc").unwrap().filter_map(|e| Some(e.ok()?.path()));
        pids.filter(|p| {
            read(p.join("comm")).is_some_and(|c| c.trim() == "rosefsd")
                && read(p.join("cmdline")).is_some_and(|c| c.contains(config.to_str().unwrap()) && c.contains("ssh-session"))
        })
        .count()
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        self.stop();
    }
}

/// One server exporting `share` and one client mounting it at `mnt`.
struct Rig {
    _dir: tempfile::TempDir,
    root: PathBuf,
    share: PathBuf,
    mnt: PathBuf,
    address: SocketAddr,
    proxy: Option<Proxy>,
    server: Option<Child>,
    client: Option<Child>,
    ssh: Option<Sshd>,
}

impl Rig {
    fn new(setup: Setup) -> Rig {
        let dir = tempfile::Builder::new().prefix("rosefs-e2e").tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let (share, mnt) = (root.join("share"), root.join("mnt"));
        for d in [&share, &mnt, &root.join("run")] {
            fs::create_dir(d).unwrap();
        }
        for (name, content) in setup.files {
            fs::write(share.join(name), content).unwrap();
        }
        let address = server_address();
        let proxy = setup.proxy.then(|| Proxy::start(address));
        let ssh = (setup.encryption == "ssh").then(|| Sshd::new(&root));
        let mut connect_to = proxy.as_ref().map_or(address, |p| p.address).to_string();
        let (r, encryption, policy) = (root.display(), setup.encryption, setup.policy);
        let (mut server_encryption, mut ssh_key) = (encryption.to_string(), String::new());
        if ssh.is_some() {
            connect_to = "nas-ssh".into();
            server_encryption = "token\"\nssh = true\nname = \"nas".into();
            ssh_key = format!("ssh_key = \"{r}/client key%d\"\n");
        }
        let more = if setup.write_in_place { "write_fetch_limit = 1\n" } else { "" };
        let token_file = if ssh.is_some() { String::new() } else { format!("token_file = \"{r}/e2e.token\"\n") };
        fs::write(
            root.join("server.toml"),
            format!(
                "[server]\nlisten = [\"{address}\"]\ntokens_file = \"{r}/tokens.toml\"\n\
                 encryption = \"{server_encryption}\"\n\
                 [tls]\ncert = \"{r}/s.crt\"\nkey = \"{r}/s.key\"\n\
                 next_cert = \"{r}/next.crt\"\nnext_key = \"{r}/next.key\"\n\
                 [share.docs]\npath = \"{r}/share\"\n"
            ),
        )
        .unwrap();
        fs::write(
            root.join("client.toml"),
            format!(
                "[defaults]\ncache_dir = \"{r}/cache\"\nknown_servers = \"{r}/known_servers.toml\"\n\
                 encryption = \"{encryption}\"\nconflict_policy = \"{policy}\"\nclient_name = \"laptop\"\n\
                 reconnect_secs = 1\nio_timeout_secs = 5\n{more}\
                 [server.nas]\naddress = \"{connect_to}\"\n{token_file}{ssh_key}"
            ),
        )
        .unwrap();

        let mut rig = Rig { _dir: dir, root, share, mnt, address, proxy, server: None, client: None, ssh };
        if rig.ssh.is_none() {
            let token = rig.rosefsd(&["token", "add", "--name", "e2e", "--share", "docs=rw"]);
            fs::write(rig.root.join("e2e.token"), token).unwrap();
        }
        if encryption == "tls" {
            let fingerprint = rig.rosefsd(&["tls", "generate"]);
            rig.trust(&fingerprint);
        }
        rig.start_server();
        rig.mount();
        wait_for("the client is online", || rig.online());
        for (name, content) in setup.files {
            assert!(fs::read(rig.mnt.join(name)).unwrap() == *content, "{name} differs");
        }
        rig
    }

    /// Run an administrative `rosefsd` command.
    #[track_caller]
    fn rosefsd(&self, args: &[&str]) -> String {
        run(Command::new(rosefsd()).arg("-c").arg(self.root.join("server.toml")).args(args))
    }

    #[track_caller]
    fn trust(&self, fingerprint: &str) {
        run(Command::new(env!("CARGO_BIN_EXE_rosefs"))
            .args(["trust", "add", "rosefs://nas/docs", "--fingerprint", fingerprint, "--config"])
            .arg(self.root.join("client.toml")));
    }

    /// With SSH that is `sshd`; there is no daemon.
    fn start_server(&mut self) {
        if let Some(ssh) = &mut self.ssh {
            return ssh.start();
        }
        self.start_server_with(&mut Command::new(rosefsd()));
    }

    /// `command` runs `rosefsd` with the arguments appended to it.
    fn start_server_with(&mut self, command: &mut Command) {
        let child = command.arg("-c").arg(self.root.join("server.toml")).spawn().unwrap();
        self.server = Some(child);
        wait_for("the server listens", || TcpStream::connect(self.address).is_ok());
    }

    /// The command that mounts the share at `mnt`, with this rig's cache.
    fn mount_command(&self, mnt: &Path) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rosefs"));
        cmd.args(["mount", "--foreground", "rosefs://nas/docs"])
            .arg(mnt)
            .arg("-o")
            .arg(format!("config={}/client.toml", self.root.display()))
            .env("XDG_RUNTIME_DIR", self.root.join("run"))
            .env("PATH", self.path());
        cmd
    }

    /// `PATH` with the `ssh` of [`Sshd`].
    fn path(&self) -> String {
        format!("{}/bin:{}", self.root.display(), std::env::var("PATH").unwrap())
    }

    /// The error of `rosefs check`.
    fn check_error(&self) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_rosefs"))
            .args(["check", "rosefs://nas/docs", "-o"])
            .arg(format!("config={}/client.toml", self.root.display()))
            .env("PATH", self.path())
            .output()
            .unwrap();
        assert!(!out.status.success(), "{out:?}");
        String::from_utf8(out.stderr).unwrap()
    }

    fn mount(&mut self) {
        self.client = Some(self.mount_command(&self.mnt).spawn().unwrap());
        wait_for("the share is mounted", || is_mounted(&self.mnt));
        wait_for("the client answers", || self.status().is_some());
    }

    /// Unmount regularly and wait for the client to exit.
    fn unmount(&mut self) {
        // Busy for a moment if another test starts a process, which inherits open files.
        wait_for("the share can be unmounted", || {
            Command::new("fusermount3").arg("-u").arg(&self.mnt).status().unwrap().success()
        });
        let status = self.client.take().expect("client is running").wait().unwrap();
        assert!(status.success(), "client: {status}");
    }

    /// Kill the client without giving it a chance to save anything.
    fn crash_client(&mut self) {
        let mut client = self.client.take().expect("client is running");
        client.kill().unwrap();
        client.wait().unwrap();
        run(Command::new("fusermount3").arg("-uz").arg(&self.mnt));
        wait_for("the dead mount is gone", || !is_mounted(&self.mnt));
    }

    /// `rosefs status --json`; `None` while the control socket is not there.
    fn status(&self) -> Option<Value> {
        let out = Command::new(env!("CARGO_BIN_EXE_rosefs"))
            .args(["status", "--json"])
            .arg(&self.mnt)
            .env("XDG_RUNTIME_DIR", self.root.join("run"))
            .output()
            .unwrap();
        out.status.success().then(|| serde_json::from_slice(&out.stdout).unwrap())
    }

    fn online(&self) -> bool {
        self.status().is_some_and(|s| s["online"] == true)
    }

    fn go_offline(&mut self) {
        if let Some(ssh) = &mut self.ssh {
            ssh.stop();
            self.kill_ssh();
            return wait_for("the client is offline", || self.status().is_some_and(|s| s["online"] == false));
        }
        let mut server = self.server.take().expect("server is running");
        server.kill().unwrap();
        server.wait().unwrap();
        wait_for("the client is offline", || self.status().is_some_and(|s| s["online"] == false));
    }

    /// Kill the `ssh` of the client. Returns its process ID.
    fn kill_ssh(&self) -> u32 {
        let ssh = ssh_of(self.client.as_ref().unwrap().id()).unwrap();
        // SAFETY: plain system call.
        assert_eq!(unsafe { libc::kill(ssh as i32, libc::SIGKILL) }, 0);
        ssh
    }

    /// Restart the server and wait until the queue is applied. Returns the
    /// number of conflicts the client has seen.
    fn reconnect(&mut self) -> u64 {
        self.start_server();
        self.wait_synced()
    }

    #[track_caller]
    fn wait_synced(&self) -> u64 {
        let mut last = Value::Null;
        wait_for("queued changes are applied", || {
            last = self.status().unwrap_or_default();
            last["online"] == true && last["queue"]["ops"] == 0
        });
        assert_eq!(last["last_error"], Value::Null, "{last:#}");
        last["conflicts"]["since_mount"].as_u64().unwrap()
    }

    /// Change a file in the exported directory, as a local program on the
    /// server would, with the given modification time.
    fn server_write(&self, name: &str, content: &str, mtime: SystemTime) {
        let path = self.share.join(name);
        fs::write(&path, content).unwrap();
        File::options().write(true).open(&path).unwrap().set_modified(mtime).unwrap();
    }

    /// Contents of the versions the client moved to its cache's `conflicts/`.
    fn preserved(&self) -> Vec<String> {
        let status = self.status().unwrap();
        let dir = PathBuf::from(status["conflicts"]["dir"].as_str().unwrap());
        names(&dir).iter().map(|n| read(dir.join(n)).unwrap()).collect()
    }

    /// The mount must show exactly the files of the share.
    #[track_caller]
    fn assert_converged(&self) {
        let expected = names(&self.share);
        let mut found = Vec::new();
        let deadline = Instant::now() + TIMEOUT;
        while found != expected {
            assert!(Instant::now() < deadline, "the mount lists {found:?}, the share {expected:?}");
            found = names(&self.mnt);
            std::thread::sleep(Duration::from_millis(50));
        }
        for name in expected.iter().filter(|n| self.share.join(n).is_file()) {
            wait_for(&format!("{name:?} is the same on both sides"), || {
                fs::read(self.mnt.join(name)).ok() == fs::read(self.share.join(name)).ok()
            });
        }
    }
}

/// Another client of the same share, with its own cache.
struct SecondClient {
    mnt: PathBuf,
    process: Child,
}

impl SecondClient {
    fn mount(rig: &Rig) -> SecondClient {
        let (mnt, run_dir) = (rig.root.join("mnt2"), rig.root.join("run2"));
        fs::create_dir(&mnt).unwrap();
        fs::create_dir(&run_dir).unwrap();
        let r = rig.root.display();
        // Not through the proxy: it stays online when the first client is cut off.
        let mut config = read(rig.root.join("client.toml")).unwrap();
        if let Some(proxy) = &rig.proxy {
            config = config.replace(&proxy.address.to_string(), &rig.address.to_string());
        }
        fs::write(rig.root.join("client2.toml"), config).unwrap();
        let process = Command::new(env!("CARGO_BIN_EXE_rosefs"))
            .args(["mount", "--foreground", "rosefs://nas/docs"])
            .arg(&mnt)
            .arg("-o")
            .arg(format!("config={r}/client2.toml,cache_dir={r}/cache2,client_name=desktop"))
            .env("XDG_RUNTIME_DIR", run_dir)
            .spawn()
            .unwrap();
        let client = SecondClient { mnt, process };
        wait_for("the second client has mounted the share", || is_mounted(&client.mnt));
        client
    }
}

impl Drop for SecondClient {
    fn drop(&mut self) {
        let _ = Command::new("fusermount3").arg("-uz").arg(&self.mnt).status();
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        // Lazy, so that a failed test cannot leave the mount behind.
        if is_mounted(&self.mnt) {
            let _ = Command::new("fusermount3").arg("-uz").arg(&self.mnt).status();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        if let Some(client) = &mut self.client {
            while matches!(client.try_wait(), Ok(None)) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        for mut child in self.client.take().into_iter().chain(self.server.take()) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn offline_changes_are_replayed() {
    if !fuse_available() {
        return;
    }
    let files: [(&str, &[u8]); 4] =
        [("edit.txt", b"old"), ("remove.txt", b"bye"), ("rename.txt", b"moved"), ("keep.txt", b"same")];
    let mut rig = Rig::new(Setup { files: &files, ..Setup::default() });
    rig.go_offline();

    assert_eq!(read(rig.mnt.join("keep.txt")).as_deref(), Some("same"), "cached files stay readable");
    fs::write(rig.mnt.join("edit.txt"), "edited offline").unwrap();
    fs::write(rig.mnt.join("new.txt"), "created offline").unwrap();
    fs::create_dir(rig.mnt.join("dir")).unwrap();
    fs::write(rig.mnt.join("dir/nested.txt"), "nested").unwrap();
    fs::remove_file(rig.mnt.join("remove.txt")).unwrap();
    fs::rename(rig.mnt.join("rename.txt"), rig.mnt.join("renamed.txt")).unwrap();
    assert_eq!(read(rig.mnt.join("edit.txt")).as_deref(), Some("edited offline"), "own changes are visible offline");
    // Meanwhile, an unrelated change on the server.
    rig.server_write("remote.txt", "from the server", SystemTime::now());
    assert_eq!(read(rig.share.join("edit.txt")).as_deref(), Some("old"), "nothing reaches the share yet");

    assert_eq!(rig.reconnect(), 0, "no conflicts");
    assert_eq!(
        names(&rig.share),
        ["dir", "edit.txt", "keep.txt", "new.txt", "remote.txt", "renamed.txt"]
    );
    let on_server = |name: &str| read(rig.share.join(name)).unwrap();
    assert_eq!(on_server("edit.txt"), "edited offline");
    assert_eq!(on_server("new.txt"), "created offline");
    assert_eq!(on_server("dir/nested.txt"), "nested");
    assert_eq!(on_server("renamed.txt"), "moved");
    assert_eq!(on_server("keep.txt"), "same");
    assert_eq!(on_server("remote.txt"), "from the server");
    rig.assert_converged();
}

/// Bring about two conflicts under `policy`: `both.txt` was changed on both
/// sides, `deleted.txt` was changed by the client and deleted on the server.
fn conflict(policy: &str, server_mtime: SystemTime) -> Rig {
    let mut rig = Rig::new(Setup {
        policy,
        files: &[("both.txt", b"base"), ("deleted.txt", b"base")],
        ..Setup::default()
    });
    rig.go_offline();
    fs::write(rig.mnt.join("both.txt"), "client version").unwrap();
    fs::write(rig.mnt.join("deleted.txt"), "client data").unwrap();
    rig.server_write("both.txt", "server", server_mtime);
    fs::remove_file(rig.share.join("deleted.txt")).unwrap();
    assert_eq!(rig.reconnect(), 2, "both files conflict");
    rig
}

#[test]
fn conflict_keep_both() {
    if !fuse_available() {
        return;
    }
    let rig = conflict("keep-both", SystemTime::now());
    let files = names(&rig.share);
    let [copy, both, deleted] = files.as_slice() else { panic!("{files:?}") };
    assert!(copy.starts_with("both (conflict from laptop ") && copy.ends_with(").txt"), "{copy}");
    assert_eq!((both.as_str(), deleted.as_str()), ("both.txt", "deleted.txt"));
    assert_eq!(read(rig.share.join(copy)).as_deref(), Some("client version"));
    assert_eq!(read(rig.share.join("both.txt")).as_deref(), Some("server"));
    assert_eq!(read(rig.share.join("deleted.txt")).as_deref(), Some("client data"));
    rig.assert_converged();
}

#[test]
fn conflict_server_wins() {
    if !fuse_available() {
        return;
    }
    let rig = conflict("server-wins", SystemTime::now());
    assert_eq!(names(&rig.share), ["both.txt"]);
    assert_eq!(read(rig.share.join("both.txt")).as_deref(), Some("server"));
    assert_eq!(rig.preserved(), ["client version", "client data"], "the losing versions are kept in the cache");
    rig.assert_converged();
}

#[test]
fn conflict_client_wins() {
    if !fuse_available() {
        return;
    }
    let rig = conflict("client-wins", SystemTime::now());
    assert_eq!(names(&rig.share), ["both.txt", "deleted.txt"]);
    assert_eq!(read(rig.share.join("both.txt")).as_deref(), Some("client version"));
    assert_eq!(read(rig.share.join("deleted.txt")).as_deref(), Some("client data"));
    rig.assert_converged();
}

#[test]
fn conflict_newest_wins_client_newer() {
    if !fuse_available() {
        return;
    }
    let rig = conflict("newest-wins", SystemTime::now() - HOUR);
    assert_eq!(names(&rig.share), ["both.txt", "deleted.txt"]);
    assert_eq!(read(rig.share.join("both.txt")).as_deref(), Some("client version"));
    assert_eq!(read(rig.share.join("deleted.txt")).as_deref(), Some("client data"));
    rig.assert_converged();
}

#[test]
fn conflict_newest_wins_server_newer() {
    if !fuse_available() {
        return;
    }
    let rig = conflict("newest-wins", SystemTime::now() + HOUR);
    // A deletion has no time: the client's data is kept.
    assert_eq!(names(&rig.share), ["both.txt", "deleted.txt"]);
    assert_eq!(read(rig.share.join("both.txt")).as_deref(), Some("server"));
    assert_eq!(read(rig.share.join("deleted.txt")).as_deref(), Some("client data"));
    assert_eq!(rig.preserved(), ["client version"], "the losing version is kept in the cache");
    rig.assert_converged();
}

/// Queue changes offline, restart the client with `restart` while the server
/// is still away, and check that nothing is lost.
fn queue_survives(restart: fn(&mut Rig)) {
    let mut rig =
        Rig::new(Setup { files: &[("edit.txt", b"old"), ("rename.txt", b"moved")], ..Setup::default() });
    // Else its contents are not known offline.
    assert_eq!(names(&rig.mnt), ["edit.txt", "rename.txt"]);
    rig.go_offline();
    fs::write(rig.mnt.join("edit.txt"), "edited offline").unwrap();
    fs::create_dir(rig.mnt.join("dir")).unwrap();
    fs::write(rig.mnt.join("dir/new.txt"), "created offline").unwrap();
    fs::rename(rig.mnt.join("rename.txt"), rig.mnt.join("renamed.txt")).unwrap();
    let queued = rig.status().unwrap()["queue"]["ops"].clone();
    assert_ne!(queued, 0);

    restart(&mut rig);
    rig.mount();
    let status = rig.status().unwrap();
    assert_eq!((&status["online"], &status["queue"]["ops"]), (&Value::Bool(false), &queued));
    assert_eq!(names(&rig.mnt), ["dir", "edit.txt", "renamed.txt"]);
    assert_eq!(read(rig.mnt.join("edit.txt")).as_deref(), Some("edited offline"));

    assert_eq!(rig.reconnect(), 0, "no conflicts");
    assert_eq!(names(&rig.share), ["dir", "edit.txt", "renamed.txt"]);
    assert_eq!(read(rig.share.join("edit.txt")).as_deref(), Some("edited offline"));
    assert_eq!(read(rig.share.join("dir/new.txt")).as_deref(), Some("created offline"));
    assert_eq!(read(rig.share.join("renamed.txt")).as_deref(), Some("moved"));
    rig.assert_converged();
}

#[test]
fn queue_survives_remount() {
    if fuse_available() {
        queue_survives(Rig::unmount);
    }
}

#[test]
fn queue_survives_client_crash() {
    if fuse_available() {
        queue_survives(Rig::crash_client);
    }
}

#[test]
fn connection_lost_during_upload() {
    if !fuse_available() {
        return;
    }
    let (old, new) = (noise(1 << 20, 1), noise(12 << 20, 2));
    let rig = Rig::new(Setup { proxy: true, files: &[("big.bin", &old)], ..Setup::default() });
    let proxy = rig.proxy.as_ref().unwrap();
    proxy.link.lock().unwrap().upload_budget = Some(5 << 20);
    fs::write(rig.mnt.join("big.bin"), &new).unwrap();
    wait_for("the connection is cut", || proxy.is_down());
    wait_for("the client is offline", || !rig.online());
    // The server drops the unfinished upload; the old version stays intact.
    wait_for("the partial upload is removed", || names(&rig.share) == ["big.bin"]);
    assert!(fs::read(rig.share.join("big.bin")).unwrap() == old, "the share must keep the old version");
    assert!(fs::read(rig.mnt.join("big.bin")).unwrap() == new, "the client must keep its version");

    proxy.restore();
    assert_eq!(rig.wait_synced(), 0, "no conflicts");
    assert_eq!(names(&rig.share), ["big.bin"]);
    assert!(fs::read(rig.share.join("big.bin")).unwrap() == new, "the whole new version arrived");
    rig.assert_converged();
}

/// The server commits "new version" of `a.txt`, but the connection breaks
/// before the client hears of it. `meanwhile` runs before it is restored.
/// Returns the number of conflicts.
fn lose_commit_reply(meanwhile: impl FnOnce(&Rig)) -> (Rig, u64) {
    let rig = Rig::new(Setup { proxy: true, files: &[("a.txt", b"old")], ..Setup::default() });
    let proxy = rig.proxy.as_ref().unwrap();
    let target = rig.share.join("a.txt");
    proxy.link.lock().unwrap().cut_before_reply =
        Some(Box::new(move || read(&target).as_deref() == Some("new version")));
    fs::write(rig.mnt.join("a.txt"), "new version").unwrap();
    wait_for("the connection is cut", || proxy.is_down());
    wait_for("the client is offline", || !rig.online());
    meanwhile(&rig);
    proxy.restore();
    let conflicts = rig.wait_synced();
    (rig, conflicts)
}

/// The retry must not mistake the client's own version for someone else's.
#[test]
fn lost_commit_reply_is_no_conflict() {
    if !fuse_available() {
        return;
    }
    let (rig, conflicts) = lose_commit_reply(|_| {});
    assert_eq!(names(&rig.share), ["a.txt"]);
    assert_eq!(conflicts, 0, "a client cannot conflict with itself");
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("new version"));
    rig.assert_converged();
}

#[test]
fn lost_commit_reply_then_edited_again() {
    if !fuse_available() {
        return;
    }
    let (rig, conflicts) =
        lose_commit_reply(|rig| fs::write(rig.mnt.join("a.txt"), "even newer version").unwrap());
    assert_eq!(names(&rig.share), ["a.txt"]);
    assert_eq!(conflicts, 0, "a client cannot conflict with itself");
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("even newer version"));
    rig.assert_converged();
}

/// The upload is not repeated, but it came without the new permissions.
#[test]
fn lost_commit_reply_then_chmod() {
    if !fuse_available() {
        return;
    }
    let (rig, conflicts) =
        lose_commit_reply(|rig| fs::set_permissions(rig.mnt.join("a.txt"), Permissions::from_mode(0o600)).unwrap());
    assert_eq!(conflicts, 0);
    assert_eq!(tree(&rig.share), BTreeMap::from([("a.txt".into(), "600 new version".into())]));
}

/// A real change by someone else after the lost reply is still a conflict.
#[test]
fn lost_commit_reply_then_changed_on_server() {
    if !fuse_available() {
        return;
    }
    // Same size as the client's version: only the time tells them apart.
    let (rig, conflicts) =
        lose_commit_reply(|rig| rig.server_write("a.txt", "their stuff", SystemTime::now()));
    assert_eq!(conflicts, 1);
    let files = names(&rig.share);
    let [copy, original] = files.as_slice() else { panic!("{files:?}") };
    assert_eq!(read(rig.share.join(original)).as_deref(), Some("their stuff"));
    assert_eq!(read(rig.share.join(copy)).as_deref(), Some("new version"));
    rig.assert_converged();
}

/// `a.txt` conflicts under `keep-both`; the server commits the conflict copy,
/// but the connection breaks before the client hears of it. `meanwhile` runs
/// before it is restored. There must be one copy, containing `want`.
fn lose_conflict_copy_reply(meanwhile: impl FnOnce(&Rig), want: &str) {
    let rig = Rig::new(Setup { proxy: true, files: &[("a.txt", b"old")], ..Setup::default() });
    let proxy = rig.proxy.as_ref().unwrap();
    proxy.link.lock().unwrap().cut();
    wait_for("the client is offline", || !rig.online());
    fs::write(rig.mnt.join("a.txt"), "client version").unwrap();
    rig.server_write("a.txt", "server", SystemTime::now());

    let share = rig.share.clone();
    let copied = move || names(&share).iter().any(|n| n.starts_with("a (conflict from laptop "));
    *proxy.link.lock().unwrap() = Link { cut_before_reply: Some(Box::new(copied)), ..Link::default() };
    wait_for("the connection is cut again", || proxy.is_down());
    wait_for("the client is offline again", || !rig.online());
    meanwhile(&rig);
    // Names of conflict copies contain the time in seconds.
    std::thread::sleep(Duration::from_millis(1100));
    proxy.restore();

    let conflicts = rig.wait_synced();
    let files = names(&rig.share);
    let [copy, original] = files.as_slice() else { panic!("{files:?}") };
    assert_eq!(read(rig.share.join(copy)).as_deref(), Some(want));
    assert_eq!(read(rig.share.join(original)).as_deref(), Some("server"));
    assert_eq!(conflicts, 1, "one conflict, counted once");
    rig.assert_converged();
}

#[test]
fn lost_conflict_copy_reply_leaves_one_copy() {
    if fuse_available() {
        lose_conflict_copy_reply(|_| {}, "client version");
    }
}

#[test]
fn lost_conflict_copy_reply_then_edited_again() {
    if fuse_available() {
        lose_conflict_copy_reply(
            |rig| fs::write(rig.mnt.join("a.txt"), "even newer version").unwrap(),
            "even newer version",
        );
    }
}

const MIB: usize = 1 << 20;

/// Change `big.bin` in place through the mount and return the expected
/// content: one small write in the middle and some appended data.
fn patch(rig: &Rig, base: &[u8]) -> Vec<u8> {
    let f = File::options().write(true).open(rig.mnt.join("big.bin")).unwrap();
    f.write_all_at(b"PATCH", 3 * MIB as u64 + 10).unwrap();
    f.write_all_at(b"TAIL", base.len() as u64).unwrap();
    let mut want = base.to_vec();
    want[3 * MIB + 10..][..5].copy_from_slice(b"PATCH");
    want.extend(b"TAIL");
    want
}

#[test]
fn delta_upload_sends_only_changes() {
    if !fuse_available() {
        return;
    }
    let base = noise(8 * MIB, 3);
    let mut rig = Rig::new(Setup { files: &[("big.bin", &base)], ..Setup::default() });
    rig.go_offline();
    let want = patch(&rig, &base);
    assert_eq!(rig.reconnect(), 0, "no conflicts");
    assert!(fs::read(rig.share.join("big.bin")).unwrap() == want, "wrong content after a delta upload");
    let sent = rig.status().unwrap()["transfer"]["up"].as_u64().unwrap();
    assert!((1..=MIB as u64).contains(&sent), "sent {sent} bytes for two changed blocks");

    // Shrink, then write behind the new end: the gap reads as zeros, not as
    // what the server still has there.
    rig.go_offline();
    let f = File::options().write(true).open(rig.mnt.join("big.bin")).unwrap();
    f.set_len(5 * MIB as u64 + 5).unwrap();
    f.write_all_at(b"END", 6 * MIB as u64).unwrap();
    drop(f);
    let mut want = want;
    want.truncate(5 * MIB + 5);
    want.resize(6 * MIB, 0);
    want.extend(b"END");
    assert_eq!(rig.reconnect(), 0, "no conflicts");
    assert!(fs::read(rig.share.join("big.bin")).unwrap() == want, "wrong content after truncating");
    rig.assert_converged();
}

#[test]
fn delta_upload_conflict_keeps_both_complete() {
    if !fuse_available() {
        return;
    }
    let (base, theirs) = (noise(8 * MIB, 4), noise(8 * MIB, 5));
    let mut rig = Rig::new(Setup { files: &[("big.bin", &base)], ..Setup::default() });
    rig.go_offline();
    let ours = patch(&rig, &base);
    fs::write(rig.share.join("big.bin"), &theirs).unwrap();
    assert_eq!(rig.reconnect(), 1);
    let files = names(&rig.share);
    let [copy, original] = files.as_slice() else { panic!("{files:?}") };
    assert_eq!(original, "big.bin");
    assert!(fs::read(rig.share.join(original)).unwrap() == theirs, "the server's version was changed");
    assert!(fs::read(rig.share.join(copy)).unwrap() == ours, "the conflict copy is not the client's version");
    rig.assert_converged();
}

#[test]
fn tls_replay_and_certificate_rotation() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { encryption: "tls", files: &[("a.txt", b"old")], ..Setup::default() });
    rig.go_offline();
    fs::write(rig.mnt.join("a.txt"), "first").unwrap();
    // The staged certificate is announced on the next connection.
    let next = rig.rosefsd(&["tls", "stage"]);
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("first"));
    wait_for("the client trusts the staged certificate", || {
        read(rig.root.join("known_servers.toml")).is_some_and(|s| s.contains(&next))
    });

    rig.go_offline();
    assert_eq!(rig.rosefsd(&["tls", "activate"]), next);
    fs::write(rig.mnt.join("a.txt"), "second").unwrap();
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("second"));
    rig.assert_converged();
}

#[test]
fn tls_unknown_certificate_is_refused() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { encryption: "tls", files: &[("a.txt", b"old")], ..Setup::default() });
    rig.go_offline();
    fs::write(rig.mnt.join("a.txt"), "secret").unwrap();
    let other = rig.rosefsd(&["tls", "generate", "--force"]);
    rig.start_server();
    // Several reconnect intervals.
    let end = Instant::now() + Duration::from_secs(4);
    while Instant::now() < end {
        assert!(!rig.online(), "connected to a server with an unknown certificate");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("old"));

    // Trusting it takes effect without a remount.
    rig.trust(&other);
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("secret"));
    rig.assert_converged();
}

#[test]
fn two_clients_upload_into_one_directory() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    let second = SecondClient::mount(&rig);
    // Large enough for the uploads to overlap.
    let data = [noise(6 * MIB, 10), noise(6 * MIB, 11)];
    for round in 0..3 {
        std::thread::scope(|s| {
            for (mnt, data) in [&rig.mnt, &second.mnt].into_iter().zip(&data) {
                let name = format!("{round}-{}", mnt.file_name().unwrap().display());
                s.spawn(move || fs::write(mnt.join(name), data).unwrap());
            }
        });
        for (client, data) in ["mnt", "mnt2"].into_iter().zip(&data) {
            let path = rig.share.join(format!("{round}-{client}"));
            wait_for(&format!("{path:?} is uploaded"), || fs::read(&path).is_ok_and(|d| d == *data));
        }
    }
    assert_eq!(rig.status().unwrap()["last_error"], Value::Null);
}

/// Files that were only listed, never opened, have no cached version. Removing
/// or replacing them offline must still spare what others wrote meanwhile.
#[test]
fn offline_removal_spares_newer_server_version() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    for name in ["changed", "replaced", "unchanged"] {
        rig.server_write(name, "old", SystemTime::now() - HOUR);
    }
    wait_for("the files are listed", || names(&rig.mnt).len() == 3);
    rig.go_offline();
    fs::remove_file(rig.mnt.join("changed")).unwrap();
    fs::remove_file(rig.mnt.join("unchanged")).unwrap();
    fs::write(rig.mnt.join("new"), "ours").unwrap();
    fs::rename(rig.mnt.join("new"), rig.mnt.join("replaced")).unwrap();
    rig.server_write("changed", "theirs", SystemTime::now());
    rig.server_write("replaced", "theirs", SystemTime::now());

    rig.reconnect();
    let files = names(&rig.share);
    let [changed, replaced, copy] = files.as_slice() else { panic!("{files:?}") };
    assert_eq!((changed.as_str(), replaced.as_str()), ("changed", "replaced"));
    assert_eq!(read(rig.share.join(changed)).as_deref(), Some("theirs"));
    assert_eq!(read(rig.share.join(replaced)).as_deref(), Some("theirs"));
    assert_eq!(read(rig.share.join(copy)).as_deref(), Some("ours"));
    rig.assert_converged();
}

#[test]
fn leftovers_of_a_server_crash_are_removed() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    fs::create_dir(rig.mnt.join("dir")).unwrap();
    rig.go_offline();
    let leftover = rig.share.join("dir/.rosefs-tmp.1.1");
    fs::write(&leftover, "half an upload").unwrap();
    rig.reconnect();
    wait_for("the leftover is removed", || !leftover.exists());
    fs::remove_dir(rig.mnt.join("dir")).unwrap();
    assert_eq!(names(&rig.share), [""; 0]);
}

/// Watches a file on the server while `work` runs. Panics if it is ever
/// missing or not one complete version (`version_text`).
fn always_complete(path: &Path, work: impl FnOnce()) {
    let done = AtomicBool::new(false);
    let bad = std::thread::scope(|s| {
        let watcher = s.spawn(|| {
            let mut bad = Vec::new();
            while !done.load(Ordering::Relaxed) {
                match read(path) {
                    None => bad.push("missing".to_string()),
                    Some(t) if t != version_text(t.lines().next().unwrap_or("")) => bad.push(format!("{} bytes", t.len())),
                    Some(_) => {}
                }
            }
            bad.dedup();
            bad
        });
        // Stop the watcher even if `work` panics.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
        done.store(true, Ordering::Relaxed);
        let bad = watcher.join().unwrap();
        result.unwrap_or_else(|p| std::panic::resume_unwind(p));
        bad
    });
    assert!(bad.is_empty(), "the file on the server was at times: {bad:?}");
}

fn version_text(version: &str) -> String {
    format!("{version}\n").repeat(300)
}

/// Save like many editors: write a temporary file, rename it over the target.
fn save_via_rename(mnt: &Path, version: &str) {
    fs::write(mnt.join("doc.tmp"), version_text(version)).unwrap();
    fs::rename(mnt.join("doc.tmp"), mnt.join("doc")).unwrap();
}

#[test]
fn rapid_saves_via_rename_are_atomic() {
    if !fuse_available() {
        return;
    }
    let first = version_text("v0");
    let rig = Rig::new(Setup { files: &[("doc", first.as_bytes())], ..Setup::default() });
    always_complete(&rig.share.join("doc"), || {
        for n in 1..=60 {
            save_via_rename(&rig.mnt, &format!("v{n}"));
            assert!(read(rig.mnt.join("doc")) == Some(version_text(&format!("v{n}"))), "own save {n} is visible");
        }
        assert_eq!(rig.wait_synced(), 0, "a single client cannot conflict");
    });
    assert_eq!(names(&rig.share), ["doc"]);
    assert!(read(rig.share.join("doc")) == Some(version_text("v60")));
    rig.assert_converged();
}

#[test]
fn offline_saves_via_rename_are_atomic() {
    if !fuse_available() {
        return;
    }
    let first = version_text("v0");
    let mut rig = Rig::new(Setup { files: &[("doc", first.as_bytes())], ..Setup::default() });
    let doc = rig.share.join("doc");
    rig.go_offline();
    for n in 1..=3 {
        save_via_rename(&rig.mnt, &format!("v{n}"));
    }
    always_complete(&doc, || assert_eq!(rig.reconnect(), 0));
    assert_eq!(names(&rig.share), ["doc"]);
    assert!(read(&doc) == Some(version_text("v3")));
    rig.assert_converged();
}

#[test]
fn offline_remove_recreate_remove() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("a", b"old"), ("b", b"old")], ..Setup::default() });
    rig.go_offline();
    for name in ["a", "b"] {
        fs::remove_file(rig.mnt.join(name)).unwrap();
        fs::write(rig.mnt.join(name), "new").unwrap();
    }
    fs::remove_file(rig.mnt.join("a")).unwrap();
    fs::rename(rig.mnt.join("b"), rig.mnt.join("c")).unwrap();
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(names(&rig.share), ["c"], "the old files are gone");
    assert_eq!(read(rig.share.join("c")).as_deref(), Some("new"));
    rig.assert_converged();
}

/// Rename over the target before the new file is closed: the server only has
/// an empty file under the temporary name at that time.
#[test]
fn rename_of_open_file_is_atomic() {
    if !fuse_available() {
        return;
    }
    let first = version_text("v0");
    let rig = Rig::new(Setup { files: &[("doc", first.as_bytes())], ..Setup::default() });
    always_complete(&rig.share.join("doc"), || {
        let mut f = File::create(rig.mnt.join("doc.tmp")).unwrap();
        f.write_all(version_text("v1").as_bytes()).unwrap();
        fs::rename(rig.mnt.join("doc.tmp"), rig.mnt.join("doc")).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        drop(f);
        assert_eq!(rig.wait_synced(), 0);
    });
    assert_eq!(names(&rig.share), ["doc"]);
    assert!(read(rig.share.join("doc")) == Some(version_text("v1")));
    rig.assert_converged();
}

/// A handle of a replaced file must neither change its successor nor keep it
/// from being uploaded.
#[test]
fn handle_of_replaced_file_is_detached() {
    if !fuse_available() {
        return;
    }
    let first = version_text("v0");
    let rig = Rig::new(Setup { files: &[("doc", first.as_bytes())], ..Setup::default() });
    let mut old = File::create(rig.mnt.join("doc.tmp")).unwrap();
    old.write_all(b"old").unwrap();
    fs::rename(rig.mnt.join("doc.tmp"), rig.mnt.join("doc")).unwrap();
    save_via_rename(&rig.mnt, "v1");
    // Uploaded although `old` is still open.
    assert_eq!(rig.wait_synced(), 0);
    assert!(read(rig.share.join("doc")) == Some(version_text("v1")));
    let uploads = || rig.status().unwrap()["transfer"]["uploads"].as_u64().unwrap();
    let before = uploads();
    old.write_all(b"more").unwrap();
    drop(old);
    std::thread::sleep(Duration::from_millis(700));
    assert_eq!(uploads(), before, "changes of the replaced file are not uploaded");
    save_via_rename(&rig.mnt, "v2");
    assert_eq!(rig.wait_synced(), 0);
    assert!(read(rig.share.join("doc")) == Some(version_text("v2")));
    assert_eq!(names(&rig.share), ["doc"]);
    rig.assert_converged();
}

/// Programs remove their temporary files while they still use them.
fn removed_file_stays_usable(rig: &Rig, name: &str) {
    let path = rig.mnt.join(name);
    let mut f = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
    f.write_all(b"scratch data").unwrap();
    fs::remove_file(&path).expect("removing a file that is open for writing");
    assert!(!path.exists());

    // A new file of the same name is independent of the open one.
    fs::write(&path, "successor").unwrap();
    f.write_all(b", more").unwrap();
    f.set_len(9).unwrap();
    f.set_modified(SystemTime::now() - HOUR).unwrap();
    assert_eq!(f.metadata().expect("fstat of a removed file").len(), 9);
    let mut buf = [0; 20];
    assert_eq!(f.read_at(&mut buf, 0).unwrap(), 9);
    assert_eq!(&buf[..9], b"scratch d");
    let md = fs::metadata(&path).unwrap();
    assert_eq!(md.len(), 9);
    assert!(md.modified().unwrap().elapsed().unwrap() < HOUR / 2, "the successor's time was changed");
    drop(f);
    assert_eq!(read(&path).as_deref(), Some("successor"));
}

#[test]
fn removing_an_open_file() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    removed_file_stays_usable(&rig, "online");
    assert_eq!(rig.wait_synced(), 0);
    // Removed for good: nothing brings it back when it is closed.
    let f = File::create(rig.mnt.join("gone")).unwrap();
    fs::remove_file(rig.mnt.join("gone")).unwrap();
    (&f).write_all(b"x").unwrap();
    drop(f);

    rig.go_offline();
    removed_file_stays_usable(&rig, "offline");
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(names(&rig.share), ["offline", "online"]);
    for name in ["offline", "online"] {
        assert_eq!(read(rig.share.join(name)).as_deref(), Some("successor"));
    }
    rig.assert_converged();
}

/// The single-writer rule still protects files that others are writing.
#[test]
fn removing_a_file_others_write_is_refused() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    let second = SecondClient::mount(&rig);
    let f = File::create(rig.mnt.join("busy")).unwrap();
    wait_for("the second client sees the file", || second.mnt.join("busy").exists());
    let busy = |e: std::io::Error| e.kind() == std::io::ErrorKind::ResourceBusy;
    // Another process on the same client, then another client.
    assert!(!Command::new("rm").arg("-f").arg(rig.mnt.join("busy")).status().unwrap().success());
    assert!(fs::remove_file(second.mnt.join("busy")).is_err_and(busy));
    drop(f);
    wait_for("the file can be removed once it is closed", || fs::remove_file(second.mnt.join("busy")).is_ok());

    // A local program on the server.
    fs::write(rig.share.join("local"), "x").unwrap();
    let local = File::open(rig.share.join("local")).unwrap();
    local.lock().unwrap();
    wait_for("the client sees the file", || rig.mnt.join("local").exists());
    assert!(fs::remove_file(rig.mnt.join("local")).is_err_and(busy));
}

/// Replacing a file is as good as writing it.
#[test]
fn replacing_a_file_others_write_is_refused() {
    if !fuse_available() {
        return;
    }
    let files: [(&str, &[u8]); 2] = [("doc", b"old content"), ("new", b"new content")];
    let rig = Rig::new(Setup { files: &files, ..Setup::default() });
    let replace = |mnt: &Path| fs::rename(mnt.join("new"), mnt.join("doc"));
    let busy = |e: std::io::Error| e.kind() == std::io::ErrorKind::ResourceBusy;

    // Another client.
    let second = SecondClient::mount(&rig);
    wait_for("the second client is online", || read(second.mnt.join("doc")).is_some());
    let f = File::options().write(true).open(second.mnt.join("doc")).unwrap();
    assert!(replace(&rig.mnt).is_err_and(busy));
    drop(f);

    // A local program on the server.
    let mut local = File::options().read(true).write(true).open(rig.share.join("doc")).unwrap();
    wait_for("the other client has released the file", || local.try_lock().is_ok());
    assert!(replace(&rig.mnt).is_err_and(busy));
    assert_eq!(names(&rig.share), ["doc", "new"]);
    local.write_all(b"their stuff").unwrap();
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("their stuff"));
    // Not just `drop`: a process being started by another test may have inherited it.
    local.unlock().unwrap();

    replace(&rig.mnt).expect("the file is not in use any more");
    assert_eq!(names(&rig.share), ["doc"]);
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("new content"));
    rig.assert_converged();
}

/// Content that is not sent yet is uploaded later, so such a rename succeeds.
/// It must not overwrite what the program on the server writes meanwhile.
#[test]
fn saving_via_rename_over_a_file_in_use_loses_nothing() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { files: &[("doc", b"old content")], ..Setup::default() });
    let mut local = File::options().read(true).write(true).open(rig.share.join("doc")).unwrap();
    local.lock().unwrap();
    let mut new = File::create(rig.mnt.join("new")).unwrap();
    new.write_all(b"new content").unwrap();
    fs::rename(rig.mnt.join("new"), rig.mnt.join("doc")).unwrap();
    drop(new);
    std::thread::sleep(Duration::from_secs(1));
    local.write_all(b"their stuff").unwrap();
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("their stuff"));
    drop(local);
    assert_eq!(rig.wait_synced(), 1);
    let files = names(&rig.share);
    let [doc, copy] = files.as_slice() else { panic!("{files:?}") };
    assert_eq!(read(rig.share.join(doc)).as_deref(), Some("their stuff"));
    assert_eq!(read(rig.share.join(copy)).as_deref(), Some("new content"));
    rig.assert_converged();
}

/// A file replaced by a rename stays usable for those who have it open.
fn replaced_file_stays_usable(rig: &Rig, name: &str) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let path = rig.mnt.join(name);
    let mut old = File::options().read(true).write(true).create(true).truncate(true).open(&path).unwrap();
    old.write_all(b"old content").unwrap();
    let new = rig.mnt.join(format!("{name}.new"));
    fs::write(&new, "new").unwrap();
    fs::rename(&new, &path).expect("replacing a file that is open for writing");

    let md = old.metadata().expect("fstat of a replaced file");
    assert_eq!((md.len(), md.nlink()), (11, 0));
    old.set_permissions(fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(old.metadata().unwrap().mode() & 0o777, 0o600);
    old.set_len(3).unwrap();
    old.write_all(b"!").unwrap();
    old.sync_all().unwrap();
    drop(old);
    assert_eq!(read(&path).as_deref(), Some("new"));
    assert_ne!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600, "the successor's mode was changed");
}

#[test]
fn replacing_an_open_file() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    replaced_file_stays_usable(&rig, "online");
    assert_eq!(rig.wait_synced(), 0);
    rig.go_offline();
    replaced_file_stays_usable(&rig, "offline");
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(names(&rig.share), ["offline", "online"]);
    for name in ["offline", "online"] {
        assert_eq!(read(rig.share.join(name)).as_deref(), Some("new"));
    }
    rig.assert_converged();
}

/// Removing or replacing an unchanged file does not change what its readers
/// see, also when only a part of it is cached.
#[test]
fn removing_a_file_being_read() {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt},
    };
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    for (name, size, replace) in [("small", 8, false), ("large", 4 << 20, false), ("replaced", 4 << 20, true)] {
        let file = File::create(rig.share.join(name)).unwrap();
        (&file).write_all(&vec![b'd'; size]).unwrap();
        file.set_modified(SystemTime::now() - HOUR).unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o640)).unwrap();
        drop(file);
        let path = rig.mnt.join(name);
        wait_for("the client sees the file", || fs::metadata(&path).is_ok_and(|m| m.len() == size as u64 && m.mode() & 0o777 == 0o640));
        let f = File::open(&path).unwrap();
        // The kernel must ask again: its cache would hide what we lost.
        let read = || {
            // SAFETY: plain syscall on a valid fd.
            assert_eq!(unsafe { libc::posix_fadvise(f.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED) }, 0);
            let mut buf = [0; 8];
            f.read_exact_at(&mut buf, 0).map(|()| buf)
        };
        assert_eq!(&read().unwrap(), b"dddddddd");
        let state = || f.metadata().map(|m| (m.ino(), m.len(), m.mode(), m.mtime(), m.mtime_nsec())).unwrap();
        let before = state();
        if replace {
            fs::write(rig.mnt.join("new"), "successor").unwrap();
            fs::rename(rig.mnt.join("new"), &path).unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        assert_eq!(state(), before, "{name}");
        assert_eq!(f.metadata().unwrap().nlink(), 0, "{name}");
        assert_eq!(&read().unwrap_or_else(|e| panic!("{name}: {e}")), b"dddddddd");
        if size > 8 {
            // Never fetched, and gone on the server: an error, not zeros.
            assert!(f.read_exact_at(&mut [0; 8], size as u64 - 8).is_err(), "{name}");
        }
    }
}

/// The size of an open file as RoseFS reports it, not from the kernel's cache.
fn fstat_uncached(f: &File) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;
    // SAFETY: valid fd, C string and buffer; all-zero is a valid `statx`.
    unsafe {
        let mut st: libc::statx = std::mem::zeroed();
        let flags = libc::AT_EMPTY_PATH | libc::AT_STATX_FORCE_SYNC;
        match libc::statx(f.as_raw_fd(), c"".as_ptr(), flags, libc::STATX_BASIC_STATS, &mut st) {
            0 => Ok(st.stx_size),
            _ => Err(std::io::Error::last_os_error()),
        }
    }
}

/// While a file is being replaced, `fstat` never shows the new file instead.
#[test]
fn fstat_during_replacement() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    let (path, new) = (rig.mnt.join("doc"), rig.mnt.join("doc.new"));
    let started = std::time::Instant::now();
    let mut round = 0;
    while started.elapsed() < Duration::from_secs(4) {
        round += 1;
        let mut f = File::create(&path).unwrap();
        f.write_all(b"old").unwrap();
        fs::write(&new, "new content").unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let stats = s.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    assert_eq!(fstat_uncached(&f).expect("fstat"), 3, "round {round}");
                }
            });
            fs::rename(&new, &path).unwrap();
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            stats.join().unwrap();
        });
    }
}

/// Processes started by `parent`.
fn children_of(parent: u32) -> Vec<u32> {
    let pids = fs::read_dir("/proc").unwrap().filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok());
    pids.filter(|pid| {
        let stat = read(format!("/proc/{pid}/stat")).unwrap_or_default();
        // PID (NAME) STATE PPID ...
        stat.rsplit(") ").next().and_then(|s| s.split(' ').nth(1)) == Some(&parent.to_string())
    })
    .collect()
}

/// The client is killed while one of its threads is stuck in the kernel: the
/// notification thread waits for a directory that is locked by an operation
/// which in turn waits for the client. Nobody may hang because of that.
#[test]
fn killed_client_does_not_hang_the_mount() {
    use std::os::unix::fs::MetadataExt;
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    let abort = format!("/sys/fs/fuse/connections/{}/abort", libc::minor(fs::metadata(&rig.mnt).unwrap().dev()));
    let hold = |on| rig.proxy.as_ref().unwrap().link.lock().unwrap().hold_upstream = on;
    hold(true);
    let dir = rig.mnt.join("dir");
    let operation = std::thread::spawn(move || fs::create_dir(dir));
    std::thread::sleep(Duration::from_millis(300));
    fs::write(rig.share.join("changed"), "on the server").unwrap();
    let client = rig.client.as_ref().unwrap().id();
    wait_for("the notification thread is stuck", || {
        fs::read_dir(format!("/proc/{client}/task")).unwrap().any(|t| {
            let stat = read(t.unwrap().path().join("stat")).unwrap_or_default();
            stat.contains("(rosefs-notify) D ")
        })
    });
    assert!(!operation.is_finished());

    let mut process = rig.client.take().unwrap();
    process.kill().unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut recovered = false;
    while !recovered && Instant::now() < deadline {
        recovered = operation.is_finished() && process.try_wait().unwrap().is_some();
        std::thread::sleep(Duration::from_millis(20));
    }
    if !recovered {
        // Do not leave unkillable processes behind.
        fs::write(&abort, "1").unwrap();
    }
    assert!(operation.join().unwrap().is_err());
    process.wait().unwrap();
    run(Command::new("fusermount3").arg("-uz").arg(&rig.mnt));
    assert!(recovered, "the mount hung after the client was killed");

    hold(false);
    rig.mount();
    rig.wait_synced();
    rig.assert_converged();
}

/// The process that watches the client neither ends early nor stays behind.
#[test]
fn watchdog_lives_as_long_as_the_client() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    let client = rig.client.as_ref().unwrap().id();
    let watchdog = children_of(client);
    assert_eq!(watchdog.len(), 1);
    // Signals for the whole process group (Ctrl-C) are the client's business.
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: plain syscall.
        assert_eq!(unsafe { libc::kill(watchdog[0] as i32, signal) }, 0);
    }
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(children_of(client), watchdog);
    fs::write(rig.mnt.join("file"), "x").unwrap();
    // It must not keep files of the client open, above all not /dev/fuse.
    let fds = fs::read_dir(format!("/proc/{}/fd", watchdog[0])).unwrap();
    assert_eq!(fds.count(), 3);
    rig.unmount();
    assert!(!Path::new(&format!("/proc/{}", watchdog[0])).exists());
}

/// What was sent but not confirmed is still the client's own version: removing
/// the file removes that, too.
#[test]
fn lost_commit_reply_then_removed() {
    if !fuse_available() {
        return;
    }
    let (rig, conflicts) = lose_commit_reply(|rig| fs::remove_file(rig.mnt.join("a.txt")).unwrap());
    assert_eq!(conflicts, 0);
    assert_eq!(names(&rig.share), [""; 0]);
    rig.assert_converged();
}

/// But not what someone else has written since.
#[test]
fn lost_commit_reply_then_changed_on_server_and_removed() {
    if !fuse_available() {
        return;
    }
    let (rig, _) = lose_commit_reply(|rig| {
        // Same size as the client's version: only the time tells them apart.
        rig.server_write("a.txt", "NEW VERSION", SystemTime::now() - HOUR);
        fs::remove_file(rig.mnt.join("a.txt")).unwrap();
    });
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("NEW VERSION"));
    rig.assert_converged();
}

#[test]
fn lost_commit_reply_then_renamed() {
    if !fuse_available() {
        return;
    }
    let (rig, conflicts) =
        lose_commit_reply(|rig| fs::rename(rig.mnt.join("a.txt"), rig.mnt.join("b.txt")).unwrap());
    assert_eq!(conflicts, 0, "a client cannot conflict with itself");
    assert_eq!(names(&rig.share), ["b.txt"]);
    assert_eq!(read(rig.share.join("b.txt")).as_deref(), Some("new version"));
    rig.assert_converged();
}

/// Files created offline whose upload was committed without the client knowing.
#[test]
fn lost_commit_reply_of_new_files() {
    if !fuse_available() {
        return;
    }
    // Only one upload can be unconfirmed at a time, hence a mount for each.
    type Change = fn(&Path);
    let cases: [(&str, Change, &[&str]); 3] = [
        ("removed", |mnt| fs::remove_file(mnt.join("new")).unwrap(), &["target"]),
        ("renamed", |mnt| fs::rename(mnt.join("new"), mnt.join("newer")).unwrap(), &["newer", "target"]),
        ("renamed over", |mnt| fs::rename(mnt.join("new"), mnt.join("target")).unwrap(), &["target"]),
    ];
    for (what, change, expected) in cases {
        let rig = Rig::new(Setup { proxy: true, files: &[("target", b"target")], ..Setup::default() });
        let proxy = rig.proxy.as_ref().unwrap();
        proxy.link.lock().unwrap().cut();
        wait_for("the client is offline", || !rig.online());
        fs::write(rig.mnt.join("new"), "content").unwrap();
        let sent = rig.share.join("new");
        *proxy.link.lock().unwrap() = Link {
            cut_before_reply: Some(Box::new(move || read(&sent).as_deref() == Some("content"))),
            ..Link::default()
        };
        wait_for("the connection is cut again", || proxy.is_down());
        wait_for("the client is offline", || !rig.online());
        change(&rig.mnt);
        proxy.restore();
        assert_eq!(rig.wait_synced(), 0, "{what}");
        assert_eq!(names(&rig.share), expected, "{what}");
        if what != "removed" {
            assert_eq!(read(rig.share.join(expected[0])).as_deref(), Some("content"), "{what}");
        }
        rig.assert_converged();
    }
}

/// The client does not forget what it may have sent when it is killed.
#[test]
fn lost_commit_reply_then_killed_and_removed() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { proxy: true, files: &[("a.txt", b"old")], ..Setup::default() });
    let target = rig.share.join("a.txt");
    rig.proxy.as_ref().unwrap().link.lock().unwrap().cut_before_reply =
        Some(Box::new(move || read(&target).as_deref() == Some("new version")));
    fs::write(rig.mnt.join("a.txt"), "new version").unwrap();
    wait_for("the connection is cut", || rig.proxy.as_ref().unwrap().is_down());
    rig.crash_client();
    rig.mount();
    fs::remove_file(rig.mnt.join("a.txt")).unwrap();
    // Neither before nor after the removal.
    rig.crash_client();
    rig.mount();
    rig.proxy.as_ref().unwrap().restore();
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(names(&rig.share), [""; 0]);
    rig.assert_converged();
}

/// Two files, `new` renamed over `doc` while the client is offline.
fn offline_replacement() -> Rig {
    let files: [(&str, &[u8]); 2] = [("doc", b"old content"), ("new", b"new content")];
    let rig = Rig::new(Setup { proxy: true, files: &files, ..Setup::default() });
    rig.proxy.as_ref().unwrap().link.lock().unwrap().cut();
    wait_for("the client is offline", || !rig.online());
    fs::rename(rig.mnt.join("new"), rig.mnt.join("doc")).unwrap();
    rig
}

#[track_caller]
fn assert_replaced(rig: &Rig) {
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(names(&rig.share), ["doc"]);
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("new content"));
    rig.assert_converged();
}

/// The target must not be missing on the server at any time: the connection
/// may break just then.
#[test]
fn offline_rename_over_a_file_is_atomic() {
    if !fuse_available() {
        return;
    }
    let rig = offline_replacement();
    let proxy = rig.proxy.as_ref().unwrap();
    let doc = rig.share.join("doc");
    *proxy.link.lock().unwrap() = Link { cut_before_reply: Some(Box::new(move || !doc.exists())), ..Link::default() };
    wait_for("the rename is applied", || proxy.is_down() || !rig.share.join("new").exists());
    assert!(!proxy.is_down(), "the target was missing on the server");
    assert_replaced(&rig);
}

#[test]
fn offline_rename_over_a_file_with_lost_reply() {
    if !fuse_available() {
        return;
    }
    let rig = offline_replacement();
    let proxy = rig.proxy.as_ref().unwrap();
    let doc = rig.share.join("doc");
    *proxy.link.lock().unwrap() = Link {
        cut_before_reply: Some(Box::new(move || read(&doc).as_deref() == Some("new content"))),
        ..Link::default()
    };
    wait_for("the connection is cut again", || proxy.is_down());
    wait_for("the client is offline", || !rig.online());
    proxy.restore();
    assert_replaced(&rig);
}

#[test]
fn offline_rename_over_a_file_changed_on_the_server() {
    if !fuse_available() {
        return;
    }
    let rig = offline_replacement();
    // Same size: only the time tells the versions apart.
    rig.server_write("doc", "their stuff", SystemTime::now());
    rig.proxy.as_ref().unwrap().restore();
    rig.wait_synced();
    assert_eq!(names(&rig.share), ["doc", "new"], "both are kept");
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("their stuff"));
    assert_eq!(read(rig.share.join("new")).as_deref(), Some("new content"));
    rig.assert_converged();
}

/// There is nothing left to replace the target with, so it stays.
#[test]
fn offline_rename_of_a_file_removed_on_the_server() {
    if !fuse_available() {
        return;
    }
    let rig = offline_replacement();
    fs::remove_file(rig.share.join("new")).unwrap();
    rig.proxy.as_ref().unwrap().restore();
    rig.wait_synced();
    assert_eq!(names(&rig.share), ["doc"]);
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("old content"));
    rig.assert_converged();
}

/// A program on the server uses the target: the rename waits for it.
#[test]
fn offline_rename_over_a_file_in_use_on_the_server() {
    if !fuse_available() {
        return;
    }
    let rig = offline_replacement();
    let user = File::options().read(true).write(true).open(rig.share.join("doc")).unwrap();
    user.lock().unwrap();
    rig.proxy.as_ref().unwrap().restore();
    wait_for("the client is online", || rig.online());
    // Long enough for several attempts.
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(names(&rig.share), ["doc", "new"]);
    assert_eq!(rig.status().unwrap()["queue"]["ops"], 2, "still queued");
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("old content"));
    drop(user);
    assert_replaced(&rig);
}

/// The client's local copy of a file.
fn data_file(rig: &Rig, name: &str) -> PathBuf {
    let caches = fs::read_dir(rig.root.join("cache")).unwrap().map(|e| e.unwrap().path());
    caches.map(|c| c.join("data").join(name)).find(|p| p.exists()).expect("the file is cached")
}

/// Fetched data is not synced at once, but the cache state is, whenever
/// something else needs it. After a power loss the file has its size, but not
/// its content.
#[test]
fn fetched_data_lost_with_the_power_is_not_used() {
    if !fuse_available() {
        return;
    }
    let content = noise(600_000, 1);
    let mut rig = Rig::new(Setup::default());
    fs::write(rig.share.join("doc"), &content).unwrap();
    // Too slow, and the data may have been synced in the background.
    for attempt in 1.. {
        rig.unmount();
        let start = Instant::now();
        rig.mount();
        run(Command::new(env!("CARGO_BIN_EXE_rosefs"))
            .args(["cache", "clear"])
            .arg(&rig.mnt)
            .env("XDG_RUNTIME_DIR", rig.root.join("run")));
        wait_for("the file can be read", || fs::read(rig.mnt.join("doc")).is_ok_and(|c| c == content));
        fs::write(rig.mnt.join("other"), "saves the state").unwrap();
        rig.crash_client();
        if start.elapsed() < Duration::from_secs(4) {
            break;
        }
        assert!(attempt < 5, "this computer is too slow for the test");
        rig.mount();
    }
    fs::write(data_file(&rig, "doc"), vec![0; content.len()]).unwrap();
    rig.mount();
    wait_for("the client is online", || rig.online());
    assert!(fs::read(rig.mnt.join("doc")).unwrap() == content, "lost blocks were served from the cache");
}

/// A changed file is fetched into a new local file. If the client is killed
/// then, that must not be taken for the complete old version.
#[test]
fn half_fetched_file_is_not_taken_for_the_old_version() {
    use std::io::Seek;
    if !fuse_available() {
        return;
    }
    let (old, new) = (noise(8 << 20, 1), noise(8 << 20, 2));
    let mut rig = Rig::new(Setup { files: &[("doc", &old)], ..Setup::default() });
    rig.unmount();
    rig.mount();
    wait_for("the client is online", || rig.online());
    fs::write(rig.share.join("doc"), &new).unwrap();
    let mut buf = [0; 4096];
    wait_for("the new version is visible", || {
        let mut f = File::open(rig.mnt.join("doc")).unwrap();
        f.rewind().unwrap();
        f.read_exact(&mut buf).is_ok() && buf[..] == new[..4096]
    });
    rig.crash_client();
    rig.mount();
    rig.go_offline();
    if let Ok(data) = fs::read(rig.mnt.join("doc")) {
        assert!(data == old || data == new, "neither the old nor the new version");
    }
}

#[test]
fn fetched_files_are_available_offline_after_a_remount() {
    if !fuse_available() {
        return;
    }
    let content = noise(600_000, 1);
    let mut rig = Rig::new(Setup { files: &[("doc", &content), ("small", b"x")], ..Setup::default() });
    rig.unmount();
    rig.mount();
    rig.go_offline();
    assert!(fs::read(rig.mnt.join("doc")).unwrap() == content);
    assert_eq!(read(rig.mnt.join("small")).as_deref(), Some("x"));
}

/// Once a file is changed all of it counts as local data, which will be
/// uploaded: what was fetched must be on disk by then.
#[test]
fn fetched_data_is_synced_before_it_is_changed() {
    if !fuse_available() {
        return;
    }
    let content = noise(600_000, 1);
    let mut rig = Rig::new(Setup { files: &[("doc", &content)], ..Setup::default() });
    let f = File::options().write(true).open(rig.mnt.join("doc")).unwrap();
    fs::write(rig.mnt.join("other"), "saves the state").unwrap();
    rig.crash_client();
    drop(f);
    rig.mount();
    rig.go_offline();
    assert!(fs::read(rig.mnt.join("doc")).is_ok_and(|c| c == content), "not saved as synced");
}

/// Changes `dir/a` offline while another client has it open, so that the
/// first queued change has to wait. Everything that builds on it must wait,
/// too, but nothing else. Returns the files in the share after that.
fn postponed(change: impl FnOnce(&Path)) -> Vec<(String, String)> {
    let rig = Rig::new(Setup { proxy: true, files: &[("other", b"old")], ..Setup::default() });
    fs::create_dir(rig.mnt.join("dir")).unwrap();
    fs::write(rig.mnt.join("dir/a"), "content").unwrap();
    rig.wait_synced();
    let second = SecondClient::mount(&rig);
    wait_for("the second client is online", || read(second.mnt.join("dir/a")).is_some());
    let proxy = rig.proxy.as_ref().unwrap();
    proxy.link.lock().unwrap().cut();
    wait_for("the client is offline", || !rig.online());

    let user = File::options().write(true).open(second.mnt.join("dir/a")).unwrap();
    change(&rig.mnt);
    fs::write(rig.mnt.join("other"), "new").unwrap();
    proxy.restore();
    wait_for("independent changes are uploaded", || read(rig.share.join("other")).as_deref() == Some("new"));
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(names(&rig.share), ["dir", "other"], "too early");
    assert_eq!(names(&rig.share.join("dir")), ["a"], "too early");

    drop(user);
    assert_eq!(rig.wait_synced(), 0, "nobody else has changed anything");
    assert_eq!(rig.preserved(), [""; 0]);
    rig.assert_converged();
    let mut files = Vec::new();
    for d in names(&rig.share).into_iter().filter(|n| n != "other") {
        for n in names(&rig.share.join(&d)) {
            files.push((format!("{d}/{n}"), read(rig.share.join(&d).join(n)).unwrap()));
        }
    }
    files
}

fn file(path: &str, content: &str) -> (String, String) {
    (path.into(), content.into())
}

#[test]
fn changes_after_a_postponed_rename_wait() {
    if !fuse_available() {
        return;
    }
    let files = postponed(|mnt| {
        fs::rename(mnt.join("dir/a"), mnt.join("dir/b")).unwrap();
        fs::write(mnt.join("dir/b"), "changed").unwrap();
    });
    assert_eq!(files, [file("dir/b", "changed")]);
}

/// The last change has no path in common with the first one.
#[test]
fn changes_after_postponed_renames_wait_in_turn() {
    if !fuse_available() {
        return;
    }
    let files = postponed(|mnt| {
        fs::rename(mnt.join("dir/a"), mnt.join("dir/b")).unwrap();
        fs::rename(mnt.join("dir/b"), mnt.join("dir/c")).unwrap();
        fs::write(mnt.join("dir/c"), "changed").unwrap();
    });
    assert_eq!(files, [file("dir/c", "changed")]);
}

#[test]
fn new_file_in_a_postponed_directory_waits() {
    if !fuse_available() {
        return;
    }
    let files = postponed(|mnt| {
        fs::rename(mnt.join("dir"), mnt.join("moved")).unwrap();
        fs::write(mnt.join("moved/new"), "new file").unwrap();
    });
    assert_eq!(files, [file("moved/a", "content"), file("moved/new", "new file")]);
}

/// Neither a file that is still open nor one that was just closed is lost
/// when the client is killed.
#[test]
fn new_files_survive_a_client_crash() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    rig.go_offline();
    let mut open = File::create(rig.mnt.join("open")).unwrap();
    open.write_all(b"not closed").unwrap();
    for i in 0..5 {
        fs::write(rig.mnt.join(format!("closed{i}")), "closed").unwrap();
    }
    rig.crash_client();
    drop(open);
    rig.mount();
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(names(&rig.share), ["closed0", "closed1", "closed2", "closed3", "closed4", "open"]);
    assert_eq!(read(rig.share.join("open")).as_deref(), Some("not closed"));
    assert_eq!(read(rig.share.join("closed4")).as_deref(), Some("closed"));
    rig.assert_converged();
}

/// The same with a file that is created but not written yet: only its
/// creation can have been saved.
#[test]
fn created_file_survives_a_client_crash() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    rig.go_offline();
    let open = File::create(rig.mnt.join("open")).unwrap();
    rig.crash_client();
    drop(open);
    rig.mount();
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(names(&rig.share), ["open"]);
}

/// That an upload is done is not synced at once. After a power loss it is
/// sent again, which must not be a conflict with itself.
#[test]
fn upload_forgotten_with_the_power_is_no_conflict() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("doc", b"old")], ..Setup::default() });
    let log = data_file(&rig, "doc").ancestors().nth(2).unwrap().join("state.log");
    let state = |log: &Path| fs::read(log).unwrap_or_default();
    rig.go_offline();
    fs::write(rig.mnt.join("doc"), "new").unwrap();
    fs::write(rig.mnt.join("created"), "new").unwrap();
    let before = state(&log);
    rig.reconnect();
    rig.crash_client();
    assert!(state(&log).starts_with(&before) && state(&log).len() > before.len());
    fs::write(&log, &before).unwrap();
    rig.mount();
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(names(&rig.share), ["created", "doc"]);
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("new"));
    rig.assert_converged();
}

/// Once `close` has returned the change must survive a power loss.
#[test]
fn closed_file_is_on_disk() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    rig.go_offline();
    for i in 0..5 {
        fs::write(rig.mnt.join(format!("f{i}")), "x").unwrap();
        let status = rig.status().unwrap();
        assert_eq!((&status["queue"]["ops"], &status["cache"]["synced"]), (&(i + 1).into(), &true.into()));
    }
}

/// As systemd does it: root runs the helper, which mounts without fusermount3.
/// Root of a user namespace is enough for that.
#[test]
fn mount_helper_as_root() {
    if !fuse_available() {
        return;
    }
    let as_root = |script: &str| {
        let mut cmd = Command::new("unshare");
        cmd.args(["--user", "--map-root-user", "--mount", "--propagation", "slave", "sh", "-ec", script]);
        cmd
    };
    if !namespaces_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("doc", b"content")], ..Setup::default() });
    rig.unmount();
    symlink(env!("CARGO_BIN_EXE_rosefs"), rig.root.join("mount.rosefs")).unwrap();
    let out = run(as_root(
        "./mount.rosefs rosefs://nas/docs mnt -o rw,config=client.toml 2>log || { cat log >&2; exit 1; }
         grep \" $PWD/mnt \" /proc/self/mountinfo | grep -o ' - fuse.* rosefs://nas/docs'
         cat mnt/doc; echo
         echo new > mnt/new
         umount mnt
         until grep -q 'mount: unmounted' log; do sleep 0.05; done
         grep ERROR log || true",
    )
    .current_dir(&rig.root));
    assert_eq!(out, "- fuse.rosefs rosefs://nas/docs\ncontent");
    wait_for("the new file is uploaded", || read(rig.share.join("new")).as_deref() == Some("new\n"));
}

/// Write a file whose upload hangs: the server gets nothing from the moment on
/// when the file is closed.
fn close_unsent(rig: &Rig, name: &str, content: &str) {
    let mut file = File::create(rig.mnt.join(name)).unwrap();
    file.write_all(content.as_bytes()).unwrap();
    rig.proxy.as_ref().unwrap().link.lock().unwrap().hold_upstream = true;
}

/// A client that is still uploading after the unmount and the next one must not
/// work with the same cache: the old one makes way and leaves the queue behind.
#[test]
fn remount_while_the_last_client_uploads() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    close_unsent(&rig, "first", "1");
    let mut old = rig.client.take().unwrap();
    wait_for("the share can be unmounted", || {
        Command::new("fusermount3").arg("-u").arg(&rig.mnt).status().unwrap().success()
    });
    std::thread::sleep(Duration::from_millis(300));
    assert!(old.try_wait().unwrap().is_none(), "the old client is still uploading");

    let start = Instant::now();
    rig.client = Some(rig.mount_command(&rig.mnt).spawn().unwrap());
    wait_for("the old client is gone", || old.try_wait().unwrap().is_some());
    // The new one cannot connect yet, that takes up to `io_timeout`.
    assert!(start.elapsed() < Duration::from_secs(4), "the old client did not make way: {:?}", start.elapsed());
    rig.proxy.as_ref().unwrap().restore();
    wait_for("the share is mounted", || is_mounted(&rig.mnt));
    wait_for("the new client can be controlled", || rig.status().is_some());
    fs::write(rig.mnt.join("second"), "2").unwrap();
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(names(&rig.share), ["first", "second"]);
    rig.assert_converged();
}

/// While the last client uploads after the unmount, a signal ends it early
/// (system shutdown). What is left is uploaded at the next mount.
#[test]
fn signal_ends_the_last_uploads() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    close_unsent(&rig, "file", "content");
    let mut old = rig.client.take().unwrap();
    wait_for("the share can be unmounted", || {
        Command::new("fusermount3").arg("-u").arg(&rig.mnt).status().unwrap().success()
    });
    std::thread::sleep(Duration::from_millis(300));
    let start = Instant::now();
    // SAFETY: a child that was not waited for yet.
    unsafe { libc::kill(old.id() as i32, libc::SIGTERM) };
    assert!(old.wait().unwrap().success());
    assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    rig.proxy.as_ref().unwrap().restore();
    rig.mount();
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(read(rig.share.join("file")).as_deref(), Some("content"));
}

/// Mounting the share a second time needs a cache of its own.
#[test]
fn cache_in_use_is_refused() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    let second = rig.root.join("mnt2");
    fs::create_dir(&second).unwrap();
    let mut client = rig.mount_command(&second).stderr(std::process::Stdio::piped()).spawn().unwrap();
    wait_for("the second mount is refused", || {
        assert!(!is_mounted(&second) || Command::new("fusermount3").arg("-uz").arg(&second).status().is_err());
        client.try_wait().unwrap().is_some()
    });
    let out = client.wait_with_output().unwrap();
    let log = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{log}");
    assert!(log.contains(rig.mnt.to_str().unwrap()) && log.contains("cache_dir"), "{log}");
    // The first one does not notice.
    fs::write(rig.mnt.join("file"), "content").unwrap();
    assert_eq!(rig.wait_synced(), 0);
    rig.unmount();
    rig.mount();
}

/// The client is just trying to reconnect to a server that does not answer.
#[test]
fn unresponsive_server_does_not_delay_the_exit() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    rig.proxy.as_ref().unwrap().link.lock().unwrap().hold_upstream = true;
    // Noticed by the first request (`io_timeout`).
    fs::write(rig.mnt.join("file"), "content").unwrap();
    wait_for("the client is offline", || !rig.online());
    std::thread::sleep(Duration::from_millis(1500));
    let start = Instant::now();
    rig.unmount();
    assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
    rig.proxy.as_ref().unwrap().restore();
    rig.mount();
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(read(rig.share.join("file")).as_deref(), Some("content"));
}

/// With an automount unit only processes of systemd's process group may touch
/// the mount point before the share is mounted, everybody else waits for that.
/// So the client must not leave the group of the helper earlier.
#[test]
fn client_keeps_the_process_group_until_mounted() {
    if !fuse_available() {
        return;
    }
    // (process group, session)
    let ids = |pid: u32| -> Option<(u32, u32)> {
        let stat = read(format!("/proc/{pid}/stat"))?;
        let mut fields = stat.rsplit_once(") ")?.1.split(' ').skip(2);
        Some((fields.next()?.parse().ok()?, fields.next()?.parse().ok()?))
    };
    let mut rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    rig.unmount();
    // The client has to wait while it connects.
    rig.proxy.as_ref().unwrap().link.lock().unwrap().hold_upstream = true;
    let helper_path = rig.root.join("mount.rosefs");
    symlink(env!("CARGO_BIN_EXE_rosefs"), &helper_path).unwrap();
    let mut helper = Command::new(&helper_path)
        .arg("rosefs://nas/docs")
        .arg(&rig.mnt)
        .arg("-o")
        .arg(format!("config={}/client.toml", rig.root.display()))
        .env("XDG_RUNTIME_DIR", rig.root.join("run"))
        .spawn()
        .unwrap();
    let mut client = 0;
    wait_for("the helper has started the client", || {
        let children = read(format!("/proc/{0}/task/{0}/children", helper.id())).unwrap_or_default();
        client = children.trim().parse().unwrap_or(0);
        client != 0
    });
    std::thread::sleep(Duration::from_millis(300));
    let before = ids(client);
    assert!(!is_mounted(&rig.mnt));
    assert_eq!(before, ids(helper.id()));
    rig.proxy.as_ref().unwrap().restore();
    assert!(helper.wait().unwrap().success());
    // Then it is on its own: closing the terminal must not end it.
    wait_for("the client has its own session", || ids(client) == Some((client, client)));
}

/// The client dies while a program changes a file in place. The cached copy is
/// no longer what the server has, and must not be taken for it afterwards.
#[test]
fn unfinished_change_in_place_is_not_taken_for_the_server_version() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("doc", b"old content")], ..Setup::default() });
    // Saved as cached.
    rig.unmount();
    rig.mount();
    let mut file = File::options().write(true).open(rig.mnt.join("doc")).unwrap();
    file.write_all(b"new").unwrap();
    rig.crash_client();
    drop(file);
    rig.mount();
    rig.wait_synced();
    rig.assert_converged();
}

/// `fsync` covers the metadata too: a new file must not be forgotten.
#[test]
fn fsync_saves_the_state() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    rig.go_offline();
    // Not with `rosefs status`: starting a process duplicates open files for a
    // moment, which makes the client save.
    let socket = fs::read_dir(rig.root.join("run/rosefs")).unwrap().next().unwrap().unwrap().path();
    let synced = || {
        let mut s = std::os::unix::net::UnixStream::connect(&socket).unwrap();
        s.write_all(b"{\"cmd\":\"status\"}\n").unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        serde_json::from_str::<Value>(&reply).unwrap()["cache"]["synced"] == true
    };
    let mut open = Vec::new();
    for i in 0..10 {
        let mut file = File::create(rig.mnt.join(format!("doc{i}"))).unwrap();
        file.write_all(b"content").unwrap();
        file.sync_all().unwrap();
        // Other tests start processes. After 0.5 s it would be saved anyway.
        let start = Instant::now();
        while !synced() {
            assert!(start.elapsed() < Duration::from_millis(400), "{i}");
            std::thread::sleep(Duration::from_millis(5));
        }
        // Closing would save as well.
        open.push(file);
    }
}

/// Replacing the content of a file does not need the old one.
#[test]
fn overwrite_does_not_fetch() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    fs::write(rig.share.join("doc"), "on the server").unwrap();
    wait_for("the file is listed", || names(&rig.mnt) == ["doc"]);
    fs::metadata(rig.mnt.join("doc")).unwrap();
    rig.go_offline();
    assert!(fs::read(rig.mnt.join("doc")).is_err(), "not cached");
    let mut reader = File::options().read(true).write(true).truncate(true).open(rig.mnt.join("doc")).unwrap();
    fs::write(rig.mnt.join("doc"), "mine").unwrap();
    let mut text = String::new();
    reader.read_to_string(&mut text).unwrap();
    assert_eq!(text, "mine", "open files see the new content");
    drop(reader);
    // Truncated and nothing written: still a change.
    fs::write(rig.mnt.join("doc"), "more").unwrap();
    File::create(rig.mnt.join("doc")).unwrap();
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some(""));
    // The same online, while somebody has the file open.
    let mut reader = File::open(rig.mnt.join("doc")).unwrap();
    fs::write(rig.mnt.join("doc"), "online").unwrap();
    text.clear();
    reader.read_to_string(&mut text).unwrap();
    assert_eq!(text, "online");
    drop(reader);
    rig.wait_synced();
    rig.assert_converged();
}

/// What we may have sent is remembered across restarts: the server's version is
/// our own former one, although the local copy has changed since.
#[test]
fn lost_commit_reply_then_changed_and_restarted() {
    if !fuse_available() {
        return;
    }
    // Whether the client learns that the connection broke, or is killed before
    // it does and the file is changed after the restart.
    for (killed_first, removed) in [(false, false), (true, false), (false, true), (true, true)] {
        let what = format!("killed first: {killed_first}, removed: {removed}");
        let mut rig = Rig::new(Setup { proxy: true, files: &[("doc", b"old")], ..Setup::default() });
        let doc = rig.share.join("doc");
        rig.proxy.as_ref().unwrap().link.lock().unwrap().cut_before_reply =
            Some(Box::new(move || read(&doc).as_deref() == Some("first")));
        fs::write(rig.mnt.join("doc"), "first").unwrap();
        wait_for("the connection is cut", || rig.proxy.as_ref().unwrap().is_down());
        if killed_first {
            rig.crash_client();
            rig.mount();
        } else {
            wait_for("the client is offline", || !rig.online());
        }
        fs::write(rig.mnt.join("doc"), "the second").unwrap();
        rig.crash_client();
        rig.mount();
        if removed {
            fs::remove_file(rig.mnt.join("doc")).unwrap();
        }
        rig.proxy.as_ref().unwrap().restore();
        assert_eq!(rig.wait_synced(), 0, "{what}");
        if removed {
            assert_eq!(names(&rig.share), [""; 0], "{what}");
        } else {
            assert_eq!(names(&rig.share), ["doc"], "{what}");
            assert_eq!(read(rig.share.join("doc")).as_deref(), Some("the second"), "{what}");
        }
        rig.assert_converged();
    }
}

/// A conflict copy that was sent without an answer is not sent again under
/// another name after a restart, even if it has changed since.
#[test]
fn conflict_copy_with_lost_reply_and_restart() {
    if !fuse_available() {
        return;
    }
    for changed in [false, true] {
        let mut rig = Rig::new(Setup { proxy: true, files: &[("doc", b"old")], ..Setup::default() });
        rig.proxy.as_ref().unwrap().link.lock().unwrap().cut();
        wait_for("the client is offline", || !rig.online());
        fs::write(rig.mnt.join("doc"), "mine").unwrap();
        fs::write(rig.share.join("doc"), "from the server").unwrap();
        let share = rig.share.clone();
        *rig.proxy.as_ref().unwrap().link.lock().unwrap() = Link {
            cut_before_reply: Some(Box::new(move || {
                names(&share).iter().any(|n| n.contains("conflict from") && read(share.join(n)).as_deref() == Some("mine"))
            })),
            ..Link::default()
        };
        wait_for("the connection is cut again", || rig.proxy.as_ref().unwrap().is_down());
        rig.crash_client();
        // The name of the copy contains the time in seconds.
        std::thread::sleep(Duration::from_millis(1100));
        rig.mount();
        if changed {
            fs::write(rig.mnt.join("doc"), "mine again").unwrap();
            rig.crash_client();
            rig.mount();
        }
        rig.proxy.as_ref().unwrap().restore();
        rig.wait_synced();
        let found = names(&rig.share);
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(read(rig.share.join("doc")).as_deref(), Some("from the server"));
        let copy = found.iter().find(|n| *n != "doc").unwrap();
        assert_eq!(read(rig.share.join(copy)).as_deref(), Some(if changed { "mine again" } else { "mine" }));
        rig.assert_converged();
    }
}

/// The queued upload of a closed file keeps its lease, which ends with the
/// connection. Opening the file again must cope with the outdated one.
#[test]
fn reopening_a_file_queued_on_the_last_connection() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { proxy: true, files: &[("f", b"a")], ..Setup::default() });
    let link = &rig.proxy.as_ref().unwrap().link;
    let mut f = File::options().append(true).open(rig.mnt.join("f")).unwrap();
    f.write_all(b"b").unwrap();
    link.lock().unwrap().hold_upstream = true;
    drop(f);
    wait_for("the change is queued and the file released", || {
        rig.status().is_some_and(|s| s["queue"]["ops"] == 1 && s["cache"]["open_files"] == 0)
    });
    std::thread::sleep(Duration::from_millis(200));
    link.lock().unwrap().cut();

    // A program on the server keeps the upload waiting after the reconnect.
    let in_use = File::options().write(true).open(rig.share.join("f")).unwrap();
    // SAFETY: valid fd.
    wait_for("the old lease is gone", || unsafe { libc::flock(in_use.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0);
    rig.proxy.as_ref().unwrap().restore();
    wait_for("the client is online", || rig.online());

    let (done, opened) = std::sync::mpsc::channel();
    let path = rig.mnt.join("f");
    std::thread::spawn(move || {
        let result = File::options().append(true).open(path).and_then(|mut f| f.write_all(b"c"));
        let _ = done.send(result);
    });
    opened.recv_timeout(Duration::from_secs(10)).expect("opening the file hangs").unwrap();
    drop(in_use);
    wait_for("the change is uploaded", || read(rig.share.join("f")).as_deref() == Some("abc"));
}

/// Shares whose names differ only in characters that are not used in the name
/// of the cache directory.
#[test]
fn shares_with_similar_names_have_separate_caches() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    rig.unmount();
    let shares = ["Фото", "Кино"];
    let mut config = read(rig.root.join("server.toml")).unwrap();
    for s in shares {
        fs::create_dir(rig.root.join(s)).unwrap();
        config += &format!("[share.\"{s}\"]\npath = \"{}/{s}\"\n", rig.root.display());
    }
    fs::write(rig.root.join("server.toml"), config).unwrap();
    let token = rig.rosefsd(&["token", "add", "--name", "all", "--share", "*=rw"]);
    fs::write(rig.root.join("e2e.token"), token).unwrap();
    let mount = |rig: &mut Rig, share: &str| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_rosefs"));
        cmd.args(["mount", "--foreground"]).arg(format!("rosefs://nas/{share}")).arg(&rig.mnt);
        cmd.arg("-o").arg(format!("config={}/client.toml", rig.root.display()));
        rig.client = Some(cmd.env("XDG_RUNTIME_DIR", rig.root.join("run")).spawn().unwrap());
        wait_for("the share is mounted", || is_mounted(&rig.mnt));
        wait_for("the client answers", || rig.status().is_some());
    };
    let restart = |rig: &mut Rig| {
        let mut server = rig.server.take().unwrap();
        server.kill().unwrap();
        server.wait().unwrap();
        rig.start_server();
    };
    restart(&mut rig);
    mount(&mut rig, shares[0]);
    names(&rig.mnt);
    rig.go_offline();
    fs::write(rig.mnt.join("new"), "x").unwrap();
    rig.unmount();

    rig.start_server();
    mount(&mut rig, shares[1]);
    rig.wait_synced();
    assert_eq!(names(&rig.root.join(shares[1])), Vec::<String>::new());
    rig.unmount();
    mount(&mut rig, shares[0]);
    rig.wait_synced();
    assert_eq!(names(&rig.root.join(shares[0])), ["new"]);
}

/// A program on the server replaces a file (as editors do) that is open for
/// writing here. Another program here reading the file must not take the local
/// copy away from the writer.
#[test]
fn writes_to_a_file_replaced_on_the_server_are_kept() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { files: &[("log", b"line1\n")], ..Setup::default() });
    let mut writer = File::options().append(true).open(rig.mnt.join("log")).unwrap();
    fs::write(rig.root.join("new"), "line1\nfrom the server\n").unwrap();
    fs::rename(rig.root.join("new"), rig.share.join("log")).unwrap();
    // Long enough for the notification.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(read(rig.mnt.join("log")).as_deref(), Some("line1\n"), "readers see what the writer sees");
    writer.write_all(b"mine\n").unwrap();
    writer.sync_all().unwrap();
    drop(writer);
    wait_for("both versions are on the server", || names(&rig.share).len() == 2);
    rig.wait_synced();
    let mut versions: Vec<_> = names(&rig.share).iter().map(|n| read(rig.share.join(n)).unwrap()).collect();
    versions.sort();
    assert_eq!(versions, ["line1\nfrom the server\n", "line1\nmine\n"]);
    rig.assert_converged();
}

/// The same if the file was removed there.
#[test]
fn writes_to_a_file_removed_on_the_server_are_kept() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { files: &[("log", b"line1\n")], ..Setup::default() });
    let mut writer = File::options().append(true).open(rig.mnt.join("log")).unwrap();
    fs::remove_file(rig.share.join("log")).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let _ = names(&rig.mnt);
    let _ = fs::metadata(rig.mnt.join("log"));
    writer.write_all(b"mine\n").unwrap();
    writer.sync_all().unwrap();
    drop(writer);
    wait_for("the file is back", || read(rig.share.join("log")).as_deref() == Some("line1\nmine\n"));
    rig.wait_synced();
    rig.assert_converged();
}

/// A directory disappears on the server while a file in it is written here.
/// The file has no place on the server any more, but it must not be lost.
#[test]
fn writes_below_a_directory_removed_on_the_server_are_preserved() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    fs::create_dir(rig.mnt.join("d")).unwrap();
    let mut writer = File::create(rig.mnt.join("d/f")).unwrap();
    writer.write_all(b"important").unwrap();
    writer.sync_all().unwrap();
    fs::rename(rig.share.join("d"), rig.share.join("e")).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let _ = fs::metadata(rig.mnt.join("d"));
    let _ = names(&rig.mnt);
    writer.write_all(b" data").unwrap();
    writer.sync_all().unwrap();
    drop(writer);
    wait_for("the content is preserved", || rig.preserved() == ["important data"]);
    // Nothing local is left in it, so the directory is gone here as well.
    rig.assert_converged();
}

fn set_mtime(path: &Path, t: SystemTime) {
    let d = t.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    let t = libc::timespec { tv_sec: d.as_secs() as _, tv_nsec: d.subsec_nanos() as _ };
    let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
    // By name: opening the file would revalidate it. SAFETY: valid C string and array.
    assert_eq!(unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), [t, t].as_ptr(), 0) }, 0);
}

/// Setting the time of a file must not declare a cached old version current,
/// or the next upload would mix blocks of two versions.
#[test]
fn touching_a_changed_file_does_not_revive_the_cached_version() {
    if !fuse_available() {
        return;
    }
    let (old, new) = (noise(1 << 20, 1), noise(1 << 20, 2));
    let rig = Rig::new(Setup { files: &[("f", &old)], ..Setup::default() });
    fs::metadata(rig.mnt.join("f")).unwrap();
    // At once, before the client is notified.
    fs::write(rig.share.join("f"), &new).unwrap();
    set_mtime(&rig.mnt.join("f"), SystemTime::now() - HOUR);
    std::thread::sleep(Duration::from_millis(500));
    assert!(fs::read(rig.mnt.join("f")).unwrap() == new, "the old version is served");
    let f = File::options().write(true).open(rig.mnt.join("f")).unwrap();
    f.write_all_at(b"X", 0).unwrap();
    drop(f);
    wait_for("the change is uploaded", || fs::read(rig.share.join("f")).unwrap()[0] == b'X');
    assert_eq!(rig.wait_synced(), 0);
    assert!(fs::read(rig.share.join("f")).unwrap()[1..] == new[1..], "two versions were mixed");
}

/// The time set offline is that of the cached version: once it is applied to
/// what the server has now, both look the same.
#[test]
fn time_set_offline_does_not_revive_the_cached_version() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("f", b"old")], ..Setup::default() });
    let mtime = fs::metadata(rig.share.join("f")).unwrap().modified().unwrap();
    rig.go_offline();
    set_mtime(&rig.mnt.join("f"), mtime);
    rig.server_write("f", "new", SystemTime::now() - HOUR);
    rig.reconnect();
    assert_eq!(fs::metadata(rig.share.join("f")).unwrap().modified().unwrap(), mtime);
    assert_eq!(read(rig.mnt.join("f")).as_deref(), Some("new"));
}

/// Offline, overwrites `d/a` in a mount that has never listed `d`, which holds
/// `a`, `b` and `c`, and reconnects while the server cannot accept that yet.
/// The returned file keeps it waiting.
fn queued_in_unlisted_directory(change: impl FnOnce(&Path)) -> (Rig, File) {
    let mut rig = Rig::new(Setup::default());
    fs::create_dir(rig.share.join("d")).unwrap();
    for n in ["a", "b", "c"] {
        fs::write(rig.share.join("d").join(n), n).unwrap();
    }
    wait_for("the file is visible", || read(rig.mnt.join("d/a")).as_deref() == Some("a"));
    rig.go_offline();
    fs::write(rig.mnt.join("d/a"), "changed").unwrap();
    change(&rig.mnt);
    let in_use = File::options().write(true).open(rig.share.join("d/a")).unwrap();
    // SAFETY: valid fd.
    assert_eq!(unsafe { libc::flock(in_use.as_raw_fd(), libc::LOCK_EX) }, 0);
    rig.start_server();
    wait_for("the client is online", || rig.online());
    (rig, in_use)
}

#[test]
fn unlisted_directory_with_queued_changes_is_listed_completely() {
    if !fuse_available() {
        return;
    }
    let (rig, in_use) = queued_in_unlisted_directory(|mnt| fs::write(mnt.join("d/new"), "new").unwrap());
    assert_eq!(names(&rig.mnt.join("d")), ["a", "b", "c", "new"]);
    assert_eq!(read(rig.mnt.join("d/a")).as_deref(), Some("changed"));
    drop(in_use);
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(names(&rig.share.join("d")), ["a", "b", "c", "new"]);
    assert_eq!(read(rig.share.join("d/a")).as_deref(), Some("changed"));
}

/// The server still knows the directory by its former name, and still has what
/// was removed here.
#[test]
fn unlisted_directory_renamed_offline_is_listed_completely() {
    if !fuse_available() {
        return;
    }
    let (rig, in_use) = queued_in_unlisted_directory(|mnt| {
        fs::remove_file(mnt.join("d/b")).unwrap_or(()); // not known here
        fs::rename(mnt.join("d/a"), mnt.join("d/z")).unwrap();
        fs::rename(mnt.join("d"), mnt.join("d2")).unwrap();
    });
    assert!(fs::metadata(rig.mnt.join("d2/c")).is_ok(), "not found without listing the directory first");
    assert_eq!(names(&rig.mnt.join("d2")), ["b", "c", "z"]);
    drop(in_use);
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(names(&rig.share.join("d2")), ["b", "c", "z"]);
    assert_eq!(read(rig.share.join("d2/z")).as_deref(), Some("changed"));
}

/// Offline, the contents of a directory that was never listed are unknown. It
/// must not look empty: programs that mirror it would delete everything.
#[test]
fn unlisted_directory_is_not_empty_offline() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    for d in ["d", "listed", "empty"] {
        fs::create_dir(rig.share.join(d)).unwrap();
    }
    fs::write(rig.share.join("d/a"), "a").unwrap();
    fs::write(rig.share.join("listed/a"), "a").unwrap();
    wait_for("the directories are visible", || names(&rig.mnt) == ["d", "empty", "listed"]);
    assert_eq!(names(&rig.mnt.join("listed")), ["a"]);
    assert_eq!(names(&rig.mnt.join("empty")), [""; 0]);
    rig.go_offline();
    let error = |r: std::io::Result<()>| r.expect_err("claims to know the directory").raw_os_error();
    assert_eq!(error(fs::read_dir(rig.mnt.join("d")).map(drop)), Some(libc::EIO));
    assert_eq!(error(fs::remove_dir(rig.mnt.join("d"))), Some(libc::EIO));
    fs::create_dir(rig.mnt.join("new")).unwrap();
    assert_eq!(error(fs::rename(rig.mnt.join("new"), rig.mnt.join("d"))), Some(libc::EIO));
    assert_eq!(names(&rig.mnt.join("listed")), ["a"]);
    fs::remove_dir(rig.mnt.join("empty")).unwrap();
    // Creating files there still works.
    fs::write(rig.mnt.join("d/new"), "new").unwrap();
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(names(&rig.share), ["d", "listed", "new"]);
    assert_eq!(names(&rig.share.join("d")), ["a", "new"]);
}

/// The local version loses a conflict, but cannot be moved to `conflicts/`:
/// it stays where it is until that is possible.
#[test]
fn local_version_is_not_dropped_unless_preserved() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { policy: "server-wins", files: &[("f", b"old")], ..Setup::default() });
    let conflicts = PathBuf::from(rig.status().unwrap()["conflicts"]["dir"].as_str().unwrap());
    rig.go_offline();
    fs::write(rig.mnt.join("f"), "mine").unwrap();
    rig.server_write("f", "theirs", SystemTime::now());
    fs::remove_dir(&conflicts).unwrap();
    fs::write(&conflicts, "in the way").unwrap();
    rig.start_server();
    wait_for("the client is online", || rig.online());
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(read(rig.mnt.join("f")).as_deref(), Some("mine"));

    fs::remove_file(&conflicts).unwrap();
    fs::create_dir(&conflicts).unwrap();
    wait_for("the queue is empty", || rig.status().unwrap()["queue"]["ops"] == 0);
    assert_eq!(rig.preserved(), ["mine"]);
    wait_for("the server's version is visible", || read(rig.mnt.join("f")).as_deref() == Some("theirs"));
}

/// The path is longer than a file name may be.
#[test]
fn local_version_with_a_long_path_is_preserved() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { policy: "server-wins", ..Setup::default() });
    let dir = [["a"; 90].concat(), ["b"; 90].concat(), ["ж"; 45].concat()].join("/");
    fs::create_dir_all(rig.share.join(&dir)).unwrap();
    let f = format!("{dir}/f.txt");
    fs::write(rig.share.join(&f), "old").unwrap();
    wait_for("the file is visible", || read(rig.mnt.join(&f)).as_deref() == Some("old"));
    rig.go_offline();
    fs::write(rig.mnt.join(&f), "mine").unwrap();
    rig.server_write(&f, "theirs", SystemTime::now());
    rig.reconnect();
    assert_eq!(rig.preserved(), ["mine"]);
    assert_eq!(read(rig.mnt.join(&f)).as_deref(), Some("theirs"));
}

/// A transfer may take as long as it needs, as long as it goes on: here
/// several times the I/O timeout (5 s).
fn over_a_slow_link(transfer: impl FnOnce(&Rig, &[u8])) {
    let data = noise(4 << 20, 16);
    let rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    let link = &rig.proxy.as_ref().unwrap().link;
    let since = rig.status().unwrap()["session"]["connected_secs"].as_u64().unwrap();
    link.lock().unwrap().rate = Some(400_000);
    let start = Instant::now();
    transfer(&rig, &data);
    let elapsed = start.elapsed();
    assert!(elapsed > Duration::from_secs(8), "the link was not slow: {elapsed:?}");
    let status = rig.status().unwrap();
    let connected = status["session"]["connected_secs"].as_u64().unwrap_or(0);
    assert!(connected >= since + elapsed.as_secs(), "the connection was lost: {status:#}");
    link.lock().unwrap().rate = None;
}

#[test]
fn upload_over_a_slow_link() {
    if !fuse_available() {
        return;
    }
    over_a_slow_link(|rig, data| {
        fs::write(rig.mnt.join("big"), data).unwrap();
        wait_for("the file is uploaded", || fs::read(rig.share.join("big")).is_ok_and(|d| d == data));
    });
}

#[test]
fn download_over_a_slow_link() {
    if !fuse_available() {
        return;
    }
    over_a_slow_link(|rig, data| {
        fs::write(rig.share.join("big"), data).unwrap();
        let mut read = Err(std::io::ErrorKind::NotFound.into());
        wait_for("the file is visible", || {
            read = fs::read(rig.mnt.join("big"));
            !read.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        });
        assert!(read.unwrap() == data);
    });
}

/// One program's absurd offset must not end the mount for all others.
#[test]
fn absurd_sizes_are_refused() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { files: &[("a", b"abc"), ("b", b"b")], ..Setup::default() });
    let too_big = |r: std::io::Result<()>| assert_eq!(r.unwrap_err().raw_os_error(), Some(libc::EFBIG));
    let f = File::options().read(true).write(true).open(rig.mnt.join("a")).unwrap();
    too_big(f.write_all_at(b"x", 1 << 62));
    too_big(f.set_len(1 << 62));
    // Large sparse files are fine.
    f.write_all_at(b"x", 1 << 40).unwrap();
    f.set_len(3).unwrap();
    drop(f);
    // Without a handle.
    let path = std::ffi::CString::new(rig.mnt.join("b").to_str().unwrap()).unwrap();
    // SAFETY: valid C string.
    assert_eq!(unsafe { libc::truncate(path.as_ptr(), 1 << 62) }, -1);
    too_big(Err(std::io::Error::last_os_error()));
    rig.wait_synced();
    assert_eq!(read(rig.mnt.join("a")).as_deref(), Some("abc"));

    // Not every file system can hold such a file.
    if File::create(rig.share.join("huge")).unwrap().set_len(1 << 62).is_ok() {
        wait_for("the file is visible", || fs::metadata(rig.mnt.join("huge")).is_ok_and(|m| m.len() == 1 << 62));
        too_big(File::open(rig.mnt.join("huge")).map(drop));
    }
    assert_eq!(read(rig.mnt.join("b")).as_deref(), Some("b"), "the mount still works");
}

/// The server keeps a limited number of files open for its clients. Whoever
/// needs more waits a moment; nothing is lost.
#[test]
fn opening_many_files_waits_for_the_server() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    rig.go_offline();
    // Room for 16 files open for writing.
    rig.start_server_with(Command::new("sh").args(["-c", "ulimit -n 64; exec \"$0\" \"$@\""]).arg(rosefsd()));
    wait_for("the client is online", || rig.online());
    let create = |i: usize| -> std::io::Result<File> {
        let mut f = File::create(rig.mnt.join(format!("f{i:02}")))?;
        write!(f, "{i}")?;
        Ok(f)
    };
    let mut open: Vec<File> = (0..16).map(|i| create(i).unwrap()).collect();
    std::thread::scope(|s| {
        let next = s.spawn(|| create(16));
        std::thread::sleep(Duration::from_secs(1));
        assert!(!next.is_finished(), "there was room for another file: {:?}", next.join());
        open.clear();
        next.join().unwrap().unwrap();
    });
    for i in 17..60 {
        create(i).unwrap();
    }
    rig.wait_synced();
    assert_eq!(names(&rig.share).len(), 60);
    rig.assert_converged();
}

/// Opening a file for writing fetches all of it first.
#[test]
fn uncached_file_can_be_changed() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    let mut expected = noise(600 << 10, 17);
    for (name, append) in [("changed", false), ("appended", true)] {
        fs::write(rig.share.join(name), &expected).unwrap();
        wait_for("the file is visible", || rig.mnt.join(name).exists());
        let f = File::options().read(true).write(!append).append(append).open(rig.mnt.join(name)).unwrap();
        f.write_all_at(b"new", if append { expected.len() as u64 } else { 5 }).unwrap();
    }
    rig.wait_synced();
    let changed = [&expected[..5], b"new", &expected[8..]].concat();
    assert!(fs::read(rig.share.join("changed")).unwrap() == changed);
    expected.extend(b"new");
    assert!(fs::read(rig.share.join("appended")).unwrap() == expected);
}

/// Without the list of revoked certificates nobody can be trusted.
#[test]
fn unreadable_trust_list_is_no_reason_to_trust() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { encryption: "tls", ..Setup::default() });
    let known = rig.root.join("known_servers.toml");
    let good = read(&known).unwrap();
    // Pinned in client.toml as well, so that only the revocation speaks against it.
    let fingerprint = good.split('"').find(|s| s.starts_with("sha256:")).unwrap();
    let config = rig.root.join("client.toml");
    fs::write(&config, format!("{}fingerprint = \"{fingerprint}\"\n", read(&config).unwrap())).unwrap();
    rig.unmount();
    rig.mount();
    wait_for("the client is online", || rig.online());
    rig.go_offline();
    fs::write(&known, format!("{}\n[[server]\n", good.replace("\"trusted\"", "\"revoked\""))).unwrap();
    rig.start_server();
    std::thread::sleep(Duration::from_secs(4));
    assert!(!rig.online(), "connected although the certificate is revoked");
    fs::write(&known, good).unwrap();
    wait_for("the client is online", || rig.online());
}

/// A server that hangs must not prevent working with what is cached.
#[test]
fn silent_server_does_not_prevent_mounting() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("a.txt", b"cached")], ..Setup::default() });
    rig.unmount();
    let mut server = rig.server.take().unwrap();
    server.kill().unwrap();
    server.wait().unwrap();
    let config = rig.root.join("client.toml");
    let patient = read(&config).unwrap().replace("io_timeout_secs = 5", "io_timeout_secs = 60\nconnect_timeout_secs = 1");
    fs::write(&config, patient).unwrap();
    // Connections are accepted, but nobody answers.
    let _silent = TcpListener::bind(rig.address).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_rosefs"))
        .args(["mount", "rosefs://nas/docs"])
        .arg(&rig.mnt)
        .arg("-o")
        .arg(format!("config={}", config.display()))
        .env("XDG_RUNTIME_DIR", rig.root.join("run"))
        .status()
        .unwrap();
    assert!(status.success(), "not mounted: {status}");
    assert_eq!(read(rig.mnt.join("a.txt")).as_deref(), Some("cached"));
    // It is not our child: do not leave its directory before it ends.
    run(Command::new("fusermount3").arg("-u").arg(&rig.mnt));
    wait_for("the client has ended", || File::open(rig.root.join("cache")).is_ok() && cache_is_free(&rig));
}

fn cache_is_free(rig: &Rig) -> bool {
    let caches = rig.root.join("cache");
    // SAFETY: flock on a valid fd.
    let free = |f: File| unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    names(&caches).iter().all(|n| File::open(caches.join(n).join("lock")).is_ok_and(free))
}

/// A full disk is no reason to give up a change: there may be room later.
#[test]
fn upload_waits_for_room_on_the_server() {
    if !fuse_available() || !namespaces_available() {
        return;
    }
    let mut rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    rig.go_offline();
    // The share is a small file system, visible to this server only.
    // Unmounting must reach the copies of other tests' mounts in there (slave).
    let mount = "mount -t tmpfs -o size=1m tmpfs \"$0\" && exec \"$@\"";
    rig.start_server_with(Command::new("unshare").args(["-rm", "--propagation", "slave", "sh", "-c", mount]).arg(rig.share.clone()).arg(rosefsd()));
    let pid = rig.server.as_ref().unwrap().id();
    let share = PathBuf::from(format!("/proc/{pid}/root{}", rig.share.display()));
    fs::write(share.join("filler"), noise(900 << 10, 1)).unwrap();
    wait_for("the client is online", || rig.online());

    let work = "work ".repeat(60 << 10);
    fs::write(rig.mnt.join("work"), &work).unwrap();
    fs::create_dir(rig.mnt.join("dir")).unwrap();
    wait_for("the upload has failed", || rig.status().is_some_and(|s| !s["last_error"].is_null()));
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(rig.preserved(), [""; 0], "given up");
    assert_eq!(rig.status().unwrap()["queue"]["ops"], 1, "still queued");
    assert!(read(rig.mnt.join("work")).unwrap() == work);

    fs::remove_file(share.join("filler")).unwrap();
    assert_eq!(rig.wait_synced(), 0);
    assert!(read(share.join("work")).unwrap() == work);

    // A removal that is queued behind the upload makes room for it.
    let filler = share.join("filler");
    fs::write(&filler, noise(600 << 10, 1)).unwrap();
    wait_for("the client sees the other file", || rig.mnt.join("filler").exists());
    rig.proxy.as_ref().unwrap().link.lock().unwrap().cut();
    wait_for("the client is offline", || !rig.online());
    let more = "more ".repeat(60 << 10);
    fs::write(rig.mnt.join("more"), &more).unwrap();
    fs::write(rig.mnt.join("more2"), "small").unwrap();
    fs::remove_file(rig.mnt.join("filler")).unwrap();
    rig.proxy.as_ref().unwrap().restore();
    assert_eq!(rig.wait_synced(), 0);
    assert!(read(share.join("more")).unwrap() == more);
    assert_eq!(names(&share), ["dir", "more", "more2", "work"]);
}

/// What cannot be created on the server for good must not look as if it were there.
#[test]
fn refused_directory_leaves_no_ghost() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    let parent = rig.share.join("theirs");
    fs::create_dir(&parent).unwrap();
    wait_for("the directory is listed", || names(&rig.mnt) == ["theirs"]);
    assert_eq!(names(&rig.mnt.join("theirs")), [""; 0]);
    rig.go_offline();
    fs::create_dir(rig.mnt.join("theirs/dir")).unwrap();
    fs::write(rig.mnt.join("theirs/dir/file"), "work").unwrap();
    let allow = |mode| fs::set_permissions(&parent, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    allow(0o555);
    rig.start_server();
    wait_for("the queue is empty", || rig.status().is_some_and(|s| s["online"] == true && s["queue"]["ops"] == 0));
    wait_for("the mount shows what the server has", || names(&rig.mnt.join("theirs")).is_empty());
    assert_eq!(rig.preserved(), ["work"]);
    allow(0o755);
    wait_for("the directory can be created", || fs::create_dir(rig.mnt.join("theirs/dir")).is_ok());
    assert!(rig.share.join("theirs/dir").is_dir());
}

/// A file created offline that is still open when the server is back: nothing
/// is queued for it yet, but the server does not know it either.
#[test]
fn open_file_created_offline_can_be_renamed_and_removed() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("replaced", b"old")], ..Setup::default() });
    rig.go_offline();
    // In a process of its own: ours may start others that inherit the files,
    // and closing those queues an upload.
    let script = "import os, sys
os.chdir(sys.argv[1])
files = [open(n, 'w') for n in 'abc']
for f in files:
    f.write(f.name); f.flush()
print('ready', flush=True)
sys.stdin.readline()
os.rename('a', 'renamed'); os.rename('b', 'replaced'); os.unlink('c')";
    let mut writer = Command::new("python3")
        .args(["-c", script])
        .arg(&rig.mnt)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    writer.stdout.as_mut().unwrap().read_exact(&mut [0; 6]).unwrap();
    rig.start_server();
    wait_for("the client is online", || rig.online());
    assert_eq!(rig.status().unwrap()["queue"]["ops"], 0);
    writer.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    assert!(writer.wait().unwrap().success());
    assert_eq!(rig.wait_synced(), 0);
    wait_for("the files are uploaded", || names(&rig.share) == ["renamed", "replaced"]);
    wait_for("both have their content", || {
        read(rig.share.join("renamed")).as_deref() == Some("a") && read(rig.share.join("replaced")).as_deref() == Some("b")
    });
    rig.assert_converged();
}

/// Setting the time makes a new version on the server. What is queued after
/// that is based on this one, whatever the file is called by then.
#[test]
fn touched_and_renamed_offline_is_no_conflict() {
    if !fuse_available() {
        return;
    }
    let names_of = ["edited", "removed", "replaced", "saved", "touched"];
    let files = names_of.map(|n| (n, b"old".as_slice()));
    let mut rig = Rig::new(Setup { files: &files, ..Setup::default() });
    // Listed, but its content is not cached.
    fs::write(rig.share.join("uncached"), "old").unwrap();
    wait_for("the new file is listed", || names(&rig.mnt).contains(&"uncached".to_string()));
    fs::metadata(rig.mnt.join("uncached")).unwrap();
    rig.go_offline();
    let time = SystemTime::now() - HOUR;
    for n in names_of.iter().chain(&["uncached"]) {
        set_mtime(&rig.mnt.join(n), time);
    }
    let mv = |a: &str, b: &str| fs::rename(rig.mnt.join(a), rig.mnt.join(b)).unwrap();
    mv("edited", "edited2");
    mv("edited2", "edited3");
    fs::write(rig.mnt.join("edited3"), "new").unwrap();
    mv("removed", "removed2");
    fs::remove_file(rig.mnt.join("removed2")).unwrap();
    mv("uncached", "uncached2");
    fs::remove_file(rig.mnt.join("uncached2")).unwrap();
    fs::write(rig.mnt.join("tmp"), "saved again").unwrap();
    mv("tmp", "saved");
    mv("touched", "replaced");

    assert_eq!(rig.reconnect(), 0, "conflicts");
    assert_eq!(names(&rig.share), ["edited3", "replaced", "saved"]);
    assert_eq!(read(rig.share.join("edited3")).as_deref(), Some("new"));
    assert_eq!(read(rig.share.join("saved")).as_deref(), Some("saved again"));
    rig.assert_converged();
}

/// Requests that wait for an upload must not keep others from being answered.
#[test]
fn waiting_requests_do_not_block_the_mount() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { proxy: true, files: &[("small", b"x"), ("big", b"y")], ..Setup::default() });
    names(&rig.mnt);
    close_unsent(&rig, "big", "new");
    std::thread::sleep(Duration::from_millis(500));
    // More than there are threads. They end when the connection times out.
    let waiting: Vec<_> = (0..20)
        .map(|_| {
            let path = rig.mnt.join("big");
            std::thread::spawn(move || drop(File::options().append(true).open(path)))
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));
    let start = Instant::now();
    assert_eq!(fs::metadata(rig.mnt.join("small")).unwrap().len(), 1);
    // Everything needed for this is here, even of the file being uploaded.
    assert_eq!(read(rig.mnt.join("big")).as_deref(), Some("new"));
    assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
    rig.proxy.as_ref().unwrap().link.lock().unwrap().hold_upstream = false;
    for w in waiting {
        w.join().unwrap();
    }
}

#[test]
fn truncating_a_file_others_write_is_refused() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { files: &[("f", b"0123456789")], ..Setup::default() });
    let mut file = File::options().append(true).open(rig.mnt.join("f")).unwrap();
    file.write_all(b"abc").unwrap();
    let truncate = |size: &str| {
        let script = "import os, sys; os.truncate(sys.argv[1], int(sys.argv[2]))";
        Command::new("python3").args(["-c", script]).arg(rig.mnt.join("f")).arg(size).output().unwrap()
    };
    let out = truncate("0");
    let error = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(error.contains("Errno 16"), "{error}");
    assert_eq!(file.metadata().unwrap().len(), 13);
    // The writer itself may.
    file.set_len(5).unwrap();
    drop(file);
    wait_for("the change is uploaded", || read(rig.share.join("f")).as_deref() == Some("01234"));
    wait_for("nobody writes the file any more", || truncate("2").status.success());
    wait_for("the change is uploaded", || read(rig.share.join("f")).as_deref() == Some("01"));
}

fn ssh_rig() -> Option<Rig> {
    let usable = fuse_available() && sshd().is_some();
    usable.then(|| Rig::new(Setup { encryption: "ssh", files: &[("a.txt", b"old")], ..Setup::default() }))
}

/// The `ssh` that the client has started.
fn ssh_of(client: u32) -> Option<u32> {
    children_of(client).into_iter().find(|p| read(format!("/proc/{p}/comm")).is_some_and(|c| c.trim() == "ssh"))
}

/// Nothing but `sshd` runs on the server, and nothing was done on the client.
#[test]
fn ssh_mounts_without_preparation() {
    let Some(mut rig) = ssh_rig() else { return };
    let status = rig.status().unwrap();
    assert_eq!((&status["encryption"], &status["access"]), (&"ssh".into(), &"ReadWrite".into()), "{status:#}");
    assert!(read(rig.root.join("known_hosts")).is_some_and(|k| k.contains("ssh-ed25519")), "the host key is not remembered");
    let big = noise(5 << 20, 1);
    fs::write(rig.mnt.join("big"), &big).unwrap();
    assert_eq!(rig.wait_synced(), 0);
    assert!(fs::read(rig.share.join("big")).unwrap() == big, "the upload was damaged");
    // Change notifications work: without them it takes 3 s, but only once the watch is set up.
    fs::write(rig.share.join("a.txt"), "by a program on the server").unwrap();
    wait_for("the change is seen", || read(rig.mnt.join("a.txt")).as_deref() == Some("by a program on the server"));

    rig.go_offline();
    fs::write(rig.mnt.join("a.txt"), "first").unwrap();
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("first"));
    // Only the connection breaks.
    let ssh = rig.kill_ssh();
    let client = rig.client.as_ref().unwrap().id();
    wait_for("ssh is started again", || ssh_of(client).is_some_and(|p| p != ssh));
    fs::write(rig.mnt.join("a.txt"), "second").unwrap();
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("second"));
    rig.assert_converged();
}

/// SSH works, but the administrator has not allowed RoseFS to use it.
#[test]
fn ssh_must_be_enabled_on_the_server() {
    let Some(mut rig) = ssh_rig() else { return };
    let config = rig.root.join("server.toml");
    let enabled = read(&config).unwrap();
    fs::write(&config, enabled.replace("ssh = true\n", "")).unwrap();
    let e = rig.check_error();
    assert!(e.contains("not enabled") && e.contains("ssh = true"), "{e}");
    rig.unmount();
    let mount = rig.mount_command(&rig.mnt).stderr(Stdio::piped()).output().unwrap();
    assert!(!mount.status.success() && !is_mounted(&rig.mnt), "{mount:?}");
    assert!(String::from_utf8_lossy(&mount.stderr).contains("ssh = true"), "{mount:?}");

    fs::remove_file(rig.root.join("bin/rosefsd")).unwrap();
    let e = rig.check_error();
    assert!(e.contains("not installed"), "{e}");
}

#[test]
fn ssh_changed_host_key_is_refused() {
    let Some(mut rig) = ssh_rig() else { return };
    rig.go_offline();
    fs::write(rig.mnt.join("a.txt"), "secret").unwrap();
    // Another server answers: only its key differs from the known one.
    rig.ssh.as_ref().unwrap().know_host("client key%d");
    let known = read(rig.root.join("known_hosts"));
    rig.start_server();
    let e = rig.check_error();
    assert!(e.contains("has changed"), "{e}");
    let end = Instant::now() + Duration::from_secs(3);
    while Instant::now() < end {
        assert!(!rig.online(), "connected to a server with a changed host key");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(read(rig.root.join("known_hosts")), known, "the key was accepted");
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("old"));

    // Correcting it takes effect without a remount.
    rig.ssh.as_ref().unwrap().know_host("host_key");
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(read(rig.share.join("a.txt")).as_deref(), Some("secret"));
}

/// SSH servers block machines from which many logins fail.
#[test]
fn ssh_login_refused() {
    let Some(mut rig) = ssh_rig() else { return };
    rig.ssh.as_ref().unwrap().authorize(false);
    rig.go_offline();
    rig.start_server();
    let failures = || read(rig.root.join("sshd.log")).unwrap().matches("Connection closed by authenticating user").count();
    wait_for("the client has tried", || failures() > 0);
    // Several reconnect intervals.
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(failures(), 1);
    let e = rig.check_error();
    assert!(e.contains("SSH login refused") && e.contains("Permission denied"), "{e}");
    assert_eq!(read(rig.mnt.join("a.txt")).as_deref(), Some("old"), "cached");
}

/// Neither `ssh` nor the server process stays behind.
#[test]
fn ssh_ends_with_the_client() {
    let Some(mut rig) = ssh_rig() else { return };
    let ssh_of_client = |rig: &Rig| ssh_of(rig.client.as_ref().unwrap().id()).unwrap();
    let gone = |rig: &Rig, pid: u32| !Path::new(&format!("/proc/{pid}")).exists() && rig.ssh.as_ref().unwrap().sessions() == 0;

    let ssh = ssh_of_client(&rig);
    assert_eq!(rig.ssh.as_ref().unwrap().sessions(), 1);
    // Not what would keep the mount alive without the client, and no signal of the terminal.
    for fd in fs::read_dir(format!("/proc/{ssh}/fd")).unwrap() {
        let target = fs::read_link(fd.unwrap().path()).unwrap();
        assert!(!target.starts_with(&rig.root) && target != Path::new("/dev/fuse"), "ssh has {target:?} open");
    }
    // SAFETY: plain system calls.
    assert_eq!(unsafe { libc::getpgid(ssh as i32) }, ssh as i32);
    rig.unmount();
    wait_for("both have ended", || gone(&rig, ssh));

    rig.mount();
    wait_for("the client is online", || rig.online());
    let ssh = ssh_of_client(&rig);
    rig.crash_client();
    wait_for("both have ended", || gone(&rig, ssh));
}

/// `s`, readable and unambiguous if it is not UTF-8.
fn text(s: &OsStr) -> String {
    s.to_str().map_or_else(|| format!("{s:?}"), str::to_string)
}

fn c_path(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

fn os_result(r: impl TryInto<usize>) -> std::io::Result<usize> {
    r.try_into().map_err(|_| std::io::Error::last_os_error())
}

fn set_xattr(path: &Path, name: &str, value: &[u8]) -> std::io::Result<()> {
    set_xattr_if(path, name, value, 0)
}

fn set_xattr_if(path: &Path, name: &str, value: &[u8], flags: i32) -> std::io::Result<()> {
    let (path, name) = (c_path(path), CString::new(name).unwrap());
    // SAFETY: the strings end with NUL, `value` has the given length.
    os_result(unsafe { libc::lsetxattr(path.as_ptr(), name.as_ptr(), value.as_ptr().cast(), value.len(), flags) }).map(drop)
}

fn remove_xattr(path: &Path, name: &str) -> std::io::Result<()> {
    let (path, name) = (c_path(path), CString::new(name).unwrap());
    // SAFETY: the strings end with NUL.
    os_result(unsafe { libc::lremovexattr(path.as_ptr(), name.as_ptr()) }).map(drop)
}

fn xattr(path: &Path, name: &str) -> std::io::Result<Vec<u8>> {
    let (path, name) = (c_path(path), CString::new(name).unwrap());
    let mut value = vec![0; 65536];
    // SAFETY: the strings end with NUL, `value` has the given length.
    let n = os_result(unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), value.as_mut_ptr().cast(), value.len()) })?;
    value.truncate(n);
    Ok(value)
}

/// The extended attributes that are shared.
fn xattrs(path: &Path) -> std::io::Result<BTreeMap<String, Vec<u8>>> {
    let c = c_path(path);
    let mut names = vec![0u8; 65536];
    // SAFETY: the path ends with NUL, `names` has the given length.
    let n = os_result(unsafe { libc::llistxattr(c.as_ptr(), names.as_mut_ptr().cast(), names.len()) })?;
    let names = names[..n].split(|b| *b == 0).filter(|n| !n.is_empty()).map(|n| String::from_utf8(n.to_vec()).unwrap());
    names.filter(|n| rosefs_proto::is_shared_xattr(n)).map(|n| Ok((n.clone(), xattr(path, &n)?))).collect()
}

fn make_node(path: &Path, mode: u32) -> std::io::Result<()> {
    // SAFETY: the path ends with NUL.
    os_result(unsafe { libc::mknod(c_path(path).as_ptr(), mode, 0) }).map(drop)
}

/// Everything below `dir`: directories, and files with their permissions
/// and content; with the extended attributes, if there are any.
fn tree(dir: &Path) -> BTreeMap<String, String> {
    fn walk(root: &Path, dir: &Path, found: &mut BTreeMap<String, String>) {
        for e in fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            let name = text(path.strip_prefix(root).unwrap().as_os_str());
            let md = fs::symlink_metadata(&path).unwrap();
            let mode = md.permissions().mode() & 0o777;
            let kind = md.file_type();
            let mut what = if kind.is_symlink() {
                format!("-> {}", text(fs::read_link(&path).unwrap().as_os_str()))
            } else if kind.is_dir() {
                walk(root, &path, found);
                "directory".into()
            } else if kind.is_fifo() || kind.is_socket() {
                format!("{mode:o} {}", if kind.is_fifo() { "fifo" } else { "socket" })
            } else {
                format!("{mode:o} {}", read(&path).unwrap())
            };
            let xattrs = xattrs(&path).unwrap();
            if !xattrs.is_empty() {
                what += &format!(" with {xattrs:?}");
            }
            found.insert(name, what);
        }
    }
    let mut found = BTreeMap::new();
    walk(dir, dir, &mut found);
    found
}

/// Do `work` offline, in the mount and in a directory that is just that. After
/// the reconnect the server must have what the plain directory has.
#[track_caller]
fn assert_replayed(files: &[&str], work: impl Fn(&Path)) {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    let plain = rig.root.join("plain");
    fs::create_dir(&plain).unwrap();
    for dir in [&rig.share, &plain] {
        for f in files {
            fs::create_dir_all(dir.join(f).parent().unwrap()).unwrap();
            fs::write(dir.join(f), f).unwrap();
        }
    }
    let listed = tree(&plain);
    wait_for("the mount shows the files", || tree(&rig.mnt) == listed);
    rig.go_offline();
    work(&plain);
    work(&rig.mnt);
    assert_eq!(tree(&rig.mnt), tree(&plain), "offline");
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(tree(&rig.share), tree(&plain), "on the server");
    wait_for("the mount shows the same", || tree(&rig.mnt) == tree(&plain));
}

/// The directory only existed for a moment, but a file of the server was in it.
#[test]
fn file_moved_through_a_new_directory() {
    assert_replayed(&["f"], |d| {
        fs::create_dir(d.join("tmp")).unwrap();
        fs::rename(d.join("f"), d.join("tmp/f")).unwrap();
        fs::rename(d.join("tmp/f"), d.join("g")).unwrap();
        fs::remove_dir(d.join("tmp")).unwrap();
    });
}

#[test]
fn directory_removed_in_a_new_directory() {
    assert_replayed(&["d/x", "d/y", "keep"], |d| {
        fs::create_dir(d.join("n")).unwrap();
        fs::rename(d.join("d"), d.join("n/d")).unwrap();
        fs::remove_dir_all(d.join("n")).unwrap();
    });
}

#[test]
fn new_directory_renamed_after_a_file_was_in_it() {
    assert_replayed(&["f", "h"], |d| {
        fs::create_dir(d.join("n")).unwrap();
        fs::rename(d.join("f"), d.join("n/f")).unwrap();
        fs::rename(d.join("n/f"), d.join("g")).unwrap();
        fs::rename(d.join("h"), d.join("f")).unwrap();
        fs::rename(d.join("n"), d.join("o")).unwrap();
    });
}

/// Directories created below one that is then renamed.
#[test]
fn new_directories_in_a_renamed_one() {
    assert_replayed(&["d/a"], |d| {
        for name in ["removed", "renamed"] {
            fs::create_dir(d.join("d").join(name)).unwrap();
        }
        fs::rename(d.join("d"), d.join("e")).unwrap();
        fs::remove_dir(d.join("e/removed")).unwrap();
        fs::rename(d.join("e/renamed"), d.join("e/r")).unwrap();
        fs::write(d.join("e/r/new"), "new").unwrap();
    });
}

/// Names in a new directory that is called like a renamed one.
#[test]
fn names_below_a_former_directory() {
    assert_replayed(&["d/a"], |d| {
        fs::set_permissions(d.join("d/a"), Permissions::from_mode(0o600)).unwrap();
        fs::create_dir(d.join("d/x")).unwrap();
        fs::write(d.join("d/x/new"), "new").unwrap();
        fs::rename(d.join("d"), d.join("e")).unwrap();
        fs::create_dir(d.join("d")).unwrap();
        fs::create_dir(d.join("d/x")).unwrap();
        fs::remove_dir(d.join("d/x")).unwrap();
        fs::write(d.join("d/a"), "tmp").unwrap();
        fs::remove_file(d.join("d/a")).unwrap();
    });
}

#[test]
fn removal_spares_the_change_of_a_former_file() {
    assert_replayed(&["f", "h"], |d| {
        fs::set_permissions(d.join("f"), Permissions::from_mode(0o600)).unwrap();
        fs::rename(d.join("f"), d.join("g")).unwrap();
        fs::rename(d.join("h"), d.join("f")).unwrap();
        fs::remove_file(d.join("f")).unwrap();
    });
}

/// Moved into a new directory and removed with it: not if it was changed by
/// somebody else meanwhile.
#[test]
fn removal_in_a_new_directory_spares_newer_version() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("f", b"F")], ..Setup::default() });
    assert_eq!(names(&rig.mnt), ["f"]);
    rig.go_offline();
    fs::create_dir(rig.mnt.join("n")).unwrap();
    fs::rename(rig.mnt.join("f"), rig.mnt.join("n/f")).unwrap();
    fs::remove_dir_all(rig.mnt.join("n")).unwrap();
    rig.server_write("f", "edited by a colleague", SystemTime::now());
    rig.reconnect();
    assert_eq!(tree(&rig.share).values().filter(|v| v.ends_with("edited by a colleague")).count(), 1);
}

/// Whatever is done offline, the server must have the same in the end. Other
/// changes are tried with `ROSEFS_SEED` set to another number.
#[test]
fn random_offline_changes_are_replayed() {
    if !fuse_available() {
        return;
    }
    std::thread::scope(|s| {
        let first = std::env::var("ROSEFS_SEED").map_or(1, |s| s.parse().unwrap());
        for seed in first..first + 4 {
            s.spawn(move || random_offline_changes(seed));
        }
    });
}

// The last is not UTF-8.
const PATHS: [&[u8]; 13] =
    [b"a", b"b", b"c", b"d", b"d/a", b"d/b", b"d/c", b"d/c/a", b"e", b"e/a", b"e/c", b"e/c/a", b"d/\xe9"];

/// Numbers below its argument, the same ones for the same seed.
fn random(seed: u64) -> impl FnMut(usize) -> usize {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    move |n| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 20) as usize % n
    }
}

/// One of 15 kinds of changes, in `d`. Returns whether it succeeded.
fn random_change(d: &Path, op: usize, p: &OsStr, q: &OsStr, content: &str) -> bool {
    let (p, q) = (d.join(p), d.join(q));
    match op {
        0..=2 => fs::create_dir(p),
        // Opening a FIFO waits for a reader.
        3 if fs::metadata(&p).is_ok_and(|m| m.file_type().is_fifo()) => return false,
        3 => fs::write(p, content),
        4 => fs::set_permissions(&p, Permissions::from_mode(if p.is_dir() { 0o755 } else { 0o600 })),
        5 => fs::remove_file(p),
        6 => fs::remove_dir(p),
        7 => symlink(["a", "../b", "e", "nowhere"][content.len() % 4], p),
        8 => make_node(&p, libc::S_IFIFO | 0o640),
        9 | 10 => set_xattr(&p, ["user.a", "user.b"][op - 9], content.as_bytes()),
        11 => remove_xattr(&p, "user.a"),
        _ => fs::rename(p, q),
    }
    .is_ok()
}

fn random_offline_changes(seed: u64) {
    let mut rig = Rig::new(Setup::default());
    let plain = rig.root.join("plain");
    fs::create_dir(&plain).unwrap();
    let mut rnd = random(seed);
    for round in 0..8 {
        // Known completely, so that everything works offline.
        wait_for("the mount shows the same", || tree(&rig.mnt) == tree(&plain));
        rig.go_offline();
        let mut done = Vec::new();
        for step in 0..12 {
            let (p, q, op) = (PATHS[rnd(13)], PATHS[rnd(13)], rnd(15));
            let (p, q) = (OsStr::from_bytes(p), OsStr::from_bytes(q));
            let content = format!("{seed} {round} {step}");
            let work = |d: &Path| random_change(d, op, p, q, &content);
            let ok = work(&plain);
            if ok {
                done.push(format!("{op} {p:?} {q:?}"));
            }
            assert_eq!(work(&rig.mnt), ok, "seed {seed} round {round}: {op} {p:?} {q:?} after {done:#?}");
        }
        assert_eq!(tree(&rig.mnt), tree(&plain), "seed {seed} round {round}, offline: {done:#?}");
        rig.start_server();
        let mut last = Value::Null;
        wait_for("queued changes are applied", || {
            last = rig.status().unwrap_or_default();
            last["online"] == true && last["queue"]["ops"] == 0
        });
        assert_eq!(tree(&rig.share), tree(&plain), "seed {seed} round {round}, on the server: {done:#?} {last:#}");
        assert_eq!(last["last_error"], Value::Null, "seed {seed} round {round}: {done:#?}");
        assert_eq!(last["conflicts"]["since_mount"], 0, "seed {seed} round {round}: {done:#?}");
    }
}

/// The connection may break at any moment, also between a change on the server
/// and its confirmation.
#[test]
fn random_changes_survive_lost_replies() {
    if !fuse_available() {
        return;
    }
    std::thread::scope(|s| {
        let first = std::env::var("ROSEFS_SEED").map_or(1, |s| s.parse().unwrap());
        for seed in first..first + 4 {
            s.spawn(move || random_lost_replies(seed));
        }
    });
}

fn random_lost_replies(seed: u64) {
    let rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    let plain = rig.root.join("plain");
    fs::create_dir(&plain).unwrap();
    let proxy = rig.proxy.as_ref().unwrap();
    let mut rnd = random(seed);
    for round in 0..8 {
        wait_for("the mount shows the same", || tree(&rig.mnt) == tree(&plain));
        let mut replies = rnd(25);
        proxy.link.lock().unwrap().cut_before_reply = Some(Box::new(move || {
            replies = replies.saturating_sub(1);
            replies == 0
        }));
        let mut done = Vec::new();
        for step in 0..12 {
            let (p, q, op) = (OsStr::from_bytes(PATHS[rnd(13)]), OsStr::from_bytes(PATHS[rnd(13)]), rnd(12));
            // No extended attributes: those not seen before are unknown offline.
            let op = if op > 8 { 12 } else { op };
            let content = format!("{seed} {round} {step}");
            let ok = random_change(&plain, op, p, q, &content);
            if ok {
                done.push(format!("{op} {p:?} {q:?}{}", if proxy.is_down() { " offline" } else { "" }));
            }
            let here = random_change(&rig.mnt, op, p, q, &content);
            assert_eq!(here, ok, "seed {seed} round {round}: {op} {p:?} {q:?} after {done:#?}");
        }
        proxy.restore();
        let mut last = Value::Null;
        wait_for("queued changes are applied", || {
            last = rig.status().unwrap_or_default();
            last["online"] == true && last["queue"]["ops"] == 0
        });
        assert_eq!(tree(&rig.share), tree(&plain), "seed {seed} round {round}, on the server: {done:#?} {last:#}");
        assert_eq!(last["conflicts"]["since_mount"], 0, "seed {seed} round {round}: {done:#?}");
    }
}

/// Hold back what the client sends while `open` runs, replace `doc` by an
/// unsent file meanwhile. The new content must not suffer.
fn replaced_while_opening(open: fn(&Path) -> std::io::Result<Vec<u8>>) {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { proxy: true, files: &[("doc", b"v1")], ..Setup::default() });
    let (doc, tmp) = (rig.mnt.join("doc"), rig.mnt.join("tmp"));
    assert_eq!(read(&doc).as_deref(), Some("v1"));
    let mut f = File::create(&tmp).unwrap();
    f.write_all(b"v2, the user's work").unwrap();
    // The server's notifications have come.
    std::thread::sleep(Duration::from_millis(500));
    assert!(fs::metadata(&doc).is_ok() && fs::metadata(&tmp).is_ok());
    let link = &rig.proxy.as_ref().unwrap().link;
    link.lock().unwrap().hold_upstream = true;
    let content = std::thread::scope(|s| {
        let opened = s.spawn(|| open(&doc));
        std::thread::sleep(Duration::from_millis(200));
        fs::rename(&tmp, &doc).unwrap();
        link.lock().unwrap().hold_upstream = false;
        opened.join().unwrap()
    });
    drop(f);
    rig.wait_synced();
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("v2, the user's work"), "the opener got {content:?}");
    assert_eq!(names(&rig.share), ["doc"]);
    rig.assert_converged();
}

#[test]
fn file_replaced_while_opened_for_reading() {
    replaced_while_opening(|p| fs::read(p));
}

#[test]
fn file_replaced_while_opened_for_writing() {
    replaced_while_opening(|p| File::options().read(true).write(true).open(p).map(|_| Vec::new()));
}

/// The server tells of the creation, but does not know the permissions yet.
#[test]
fn permissions_of_a_file_being_written_are_kept() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    let path = rig.mnt.join("secret");
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let mut f = File::create(&path).unwrap();
    f.write_all(b"s").unwrap();
    f.set_permissions(Permissions::from_mode(0o600)).unwrap();
    for _ in 0..50 {
        assert_eq!(mode(&path), 0o600);
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(f);
    wait_for("the file is uploaded", || read(rig.share.join("secret")).as_deref() == Some("s"));
    assert_eq!(mode(&rig.share.join("secret")), 0o600);
}

/// Run a shell script in `dir`. Its commands are processes of their own.
#[track_caller]
fn script(dir: &Path, script: &str) {
    let out = Command::new("sh").current_dir(dir).args(["-ec", script]).output().unwrap();
    assert!(out.status.success(), "{script}: {}", String::from_utf8_lossy(&out.stderr));
}

fn append(path: &Path, text: &str) {
    File::options().append(true).open(path).unwrap().write_all(text.as_bytes()).unwrap();
}

/// The kernel appends where it thinks the end is, which another client may
/// have moved.
#[test]
fn appending_after_another_client() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { files: &[("log", b"0\n")], ..Setup::default() });
    let second = SecondClient::mount(&rig);
    let (here, there, server) = (rig.mnt.join("log"), second.mnt.join("log"), rig.share.join("log"));
    wait_for("both clients have the file", || read(&here).is_some() && read(&there).is_some());
    let mut want = read(&server).unwrap();
    for round in 0..5 {
        fs::metadata(&here).unwrap();
        append(&there, "there\n");
        want += "there\n";
        while read(&server).as_ref() != Some(&want) {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(read(&here).as_ref(), Some(&want), "round {round}: read");
        append(&there, "again\n");
        want += "again\n";
        while read(&server).as_ref() != Some(&want) {
            std::thread::sleep(Duration::from_millis(1));
        }
        append(&here, "here\n");
        want += "here\n";
        wait_for("the change is uploaded", || read(&server).is_some_and(|s| s.len() >= want.len()));
        assert_eq!(read(&server).as_ref(), Some(&want), "round {round}");
    }
}

/// E.g. mounted in a terminal that is closed later.
#[test]
fn client_survives_the_end_of_its_log() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("a", b"x")], ..Setup::default() });
    rig.unmount();
    let mut client = rig.mount_command(&rig.mnt).stderr(Stdio::piped()).spawn().unwrap();
    // Nobody reads what is written from now on.
    drop(client.stderr.take());
    rig.client = Some(client);
    wait_for("the share is mounted", || is_mounted(&rig.mnt) && rig.online());
    assert_eq!(read(rig.mnt.join("a")).as_deref(), Some("x"));
    rig.go_offline();
    fs::write(rig.mnt.join("b"), "y").unwrap();
    rig.reconnect();
    assert_eq!(read(rig.share.join("b")).as_deref(), Some("y"));
}

/// `close` does not wait until we have noticed it, the next command must not
/// find the file in use.
#[test]
fn next_command_finds_the_file_closed() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    script(&rig.mnt, "for i in 1 2 3 4 5; do truncate -s 5 a$i; sh -c \"echo b >> a$i\"; done");
    script(&rig.mnt, "for i in 1 2 3 4 5; do truncate -s 5 r$i; rm r$i; done");
    rig.wait_synced();
    rig.go_offline();
    script(&rig.mnt, "for i in 1 2 3 4 5; do touch b$i; sh -c \"echo b > b$i\"; touch c$i; mv c$i d$i; touch e$i; rm e$i; done");
    rig.reconnect();
    let want: Vec<_> = ["a", "b", "d"].iter().flat_map(|n| (1..=5).map(move |i| format!("{n}{i}"))).collect();
    assert_eq!(names(&rig.share), want);
    assert_eq!(fs::read(rig.share.join("a1")).unwrap(), b"\0\0\0\0\0b\n");
}

#[test]
fn eviction_spares_a_file_being_opened() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    let data = noise(2 << 20, 3);
    fs::write(rig.share.join("big"), &data).unwrap();
    wait_for("the file is listed", || rig.mnt.join("big").exists());
    // Partly cached.
    File::open(rig.mnt.join("big")).unwrap().read_exact(&mut [0; 10]).unwrap();
    rig.proxy.as_ref().unwrap().link.lock().unwrap().rate = Some(2 << 20);
    std::thread::scope(|s| {
        let open = s.spawn(|| File::options().write(true).open(rig.mnt.join("big")));
        for _ in 0..8 {
            std::thread::sleep(Duration::from_millis(100));
            let clear = &mut Command::new(env!("CARGO_BIN_EXE_rosefs"));
            run(clear.args(["cache", "clear"]).arg(&rig.mnt).env("XDG_RUNTIME_DIR", rig.root.join("run")));
        }
        open.join().unwrap().unwrap().write_all_at(b"changed", 0).unwrap();
    });
    rig.proxy.as_ref().unwrap().link.lock().unwrap().rate = None;
    let want = [b"changed", &data[7..]].concat();
    wait_for("the change is uploaded", || fs::read(rig.share.join("big")).unwrap() == want);
}

/// Usually 1024 is just what a process gets unless it asks for more.
#[test]
fn more_than_1024_open_files() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    rig.unmount();
    // This process needs as many.
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: valid pointers.
    unsafe {
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit);
        limit.rlim_cur = limit.rlim_max;
        libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
    }
    let mount = rig.mount_command(&rig.mnt);
    let mut limited = Command::new("sh");
    limited.args(["-c", "ulimit -Sn 1024; exec \"$0\" \"$@\""]).arg(mount.get_program()).args(mount.get_args());
    limited.envs(mount.get_envs().filter_map(|(k, v)| Some((k, v?))));
    rig.client = Some(limited.spawn().unwrap());
    wait_for("the share is mounted", || is_mounted(&rig.mnt) && rig.online());
    fs::write(rig.mnt.join("f"), "x").unwrap();
    let open: Vec<_> = (0..1100).map(|_| File::open(rig.mnt.join("f")).unwrap()).collect();
    fs::write(rig.mnt.join("new"), "x").unwrap();
    drop(open);
}

#[test]
fn reader_sees_changes_made_here() {
    if !fuse_available() {
        return;
    }
    let data = noise(4 << 20, 3);
    let rig = Rig::new(Setup { files: &[("log", b"old old old old\n")], ..Setup::default() });
    fs::write(rig.share.join("big"), &data).unwrap();
    wait_for("the file is listed", || rig.mnt.join("big").exists());

    // Emptied by name, as for the rotation of a log.
    let mut log = File::open(rig.mnt.join("log")).unwrap();
    let name = std::ffi::CString::new(rig.mnt.join("log").to_str().unwrap()).unwrap();
    // SAFETY: a valid string.
    assert_eq!(unsafe { libc::truncate(name.as_ptr(), 0) }, 0);
    append(&rig.mnt.join("log"), "new\n");
    rig.wait_synced();
    let mut text = String::new();
    log.read_to_string(&mut text).unwrap();
    assert_eq!(text, "new\n");

    // Only the start is cached when another process changes the file.
    let mut big = File::open(rig.mnt.join("big")).unwrap();
    let mut read = vec![0; 10];
    big.read_exact(&mut read).unwrap();
    script(&rig.mnt, "printf xyz | dd of=big bs=1 seek=3000000 conv=notrunc status=none");
    rig.wait_synced();
    big.read_to_end(&mut read).unwrap();
    assert!(read == [&data[..3_000_000], b"xyz", &data[3_000_003..]].concat());
}

/// Lock files are often created like that and kept open.
#[test]
fn files_created_for_reading_are_not_in_use() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("t", b"content")], ..Setup::default() });
    let open = |name: &str, flags| {
        let name = std::ffi::CString::new(rig.mnt.join(name).to_str().unwrap()).unwrap();
        // SAFETY: a valid string; the new descriptor is ours.
        unsafe {
            let fd = libc::open(name.as_ptr(), flags, 0o644);
            assert!(fd >= 0, "{name:?}: {}", std::io::Error::last_os_error());
            <File as std::os::fd::FromRawFd>::from_raw_fd(fd)
        }
    };
    let lock = open("lock", libc::O_RDONLY | libc::O_CREAT);
    script(&rig.mnt, "echo x > lock");
    // The content may be discarded without writing.
    let emptied = open("t", libc::O_RDONLY | libc::O_TRUNC);
    assert_eq!(read(rig.mnt.join("t")).as_deref(), Some(""));
    drop((lock, emptied));
    rig.wait_synced();
    wait_for("the changes are uploaded", || read(rig.share.join("t")).as_deref() == Some(""));
    assert_eq!(read(rig.share.join("lock")).as_deref(), Some("x\n"));
    rig.go_offline();
    let name = std::ffi::CString::new(rig.mnt.join("offline").to_str().unwrap()).unwrap();
    // SAFETY: a valid string.
    unsafe { libc::close(libc::open(name.as_ptr(), libc::O_RDONLY | libc::O_CREAT, 0o644)) };
    rig.reconnect();
    assert_eq!(names(&rig.share), ["lock", "offline", "t"]);
}

/// `sshd` blocks addresses from which logins fail too often: see `SSH_LOGIN_PAUSE`.
#[test]
fn ssh_login_refused_at_first_is_not_repeated_soon() {
    let Some(mut rig) = ssh_rig() else { return };
    rig.unmount();
    rig.ssh.as_ref().unwrap().authorize(false);
    rig.mount();
    std::thread::sleep(Duration::from_secs(4));
    let log = read(rig.root.join("sshd.log")).unwrap();
    assert_eq!(log.matches("Connection closed by authenticating user").count(), 1, "{log}");
}

/// Like in a plain directory, whatever happens to a new symlink or around it.
#[test]
fn symlinks_are_created_offline() {
    assert_replayed(&["f", "g", "d/a", "dir/x"], |d| {
        symlink("f", d.join("link")).unwrap();
        symlink("/nowhere", d.join("renamed")).unwrap();
        fs::rename(d.join("renamed"), d.join("d/dangling")).unwrap();
        symlink("f", d.join("removed")).unwrap();
        fs::remove_file(d.join("removed")).unwrap();
        fs::create_dir(d.join("new")).unwrap();
        symlink("../g", d.join("new/link")).unwrap();
        fs::rename(d.join("new"), d.join("new2")).unwrap();
        // Below a directory of the server that is renamed then.
        symlink("x", d.join("dir/link")).unwrap();
        fs::rename(d.join("dir"), d.join("moved")).unwrap();
        fs::rename(d.join("moved/link"), d.join("moved/link2")).unwrap();
        // Over a file of the server.
        symlink("f", d.join("tmp")).unwrap();
        fs::rename(d.join("tmp"), d.join("g")).unwrap();
        assert_eq!(read(d.join("link")).as_deref(), Some("f"));
        assert!(symlink("other", d.join("link")).is_err());
    });
}

#[test]
fn symlink_created_offline_survives_a_crash() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    assert_eq!(names(&rig.mnt), [""; 0]);
    rig.go_offline();
    symlink("target", rig.mnt.join("link")).unwrap();
    rig.crash_client();
    rig.mount();
    assert_eq!(fs::read_link(rig.mnt.join("link")).unwrap(), Path::new("target"));
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(fs::read_link(rig.share.join("link")).unwrap(), Path::new("target"));
}

/// Where the links of a listed directory lead is known offline.
#[test]
fn symlinks_never_read_work_offline() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("f", b"content")], ..Setup::default() });
    symlink("f", rig.share.join("link")).unwrap();
    wait_for("the link is listed", || names(&rig.mnt) == ["f", "link"]);
    rig.go_offline();
    assert_eq!(read(rig.mnt.join("link")).as_deref(), Some("content"));
}

/// Create the symlink `x` offline while the server gets another one, `then`
/// it is what the server has after the reconnect.
#[track_caller]
fn symlink_conflict(policy: &str, theirs: impl Fn(&Path), then: impl Fn(&Rig, BTreeMap<String, String>)) {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { policy, ..Setup::default() });
    assert_eq!(names(&rig.mnt), [""; 0]);
    rig.go_offline();
    symlink("ours", rig.mnt.join("x")).unwrap();
    theirs(&rig.share.join("x"));
    assert_eq!(rig.reconnect(), 1);
    let found = tree(&rig.share);
    wait_for("the mount shows the same", || tree(&rig.mnt) == found);
    then(&rig, found);
}

/// The one link in the directory for local versions.
fn preserved_link(rig: &Rig) -> PathBuf {
    let dir = PathBuf::from(rig.status().unwrap()["conflicts"]["dir"].as_str().unwrap());
    let names = names(&dir);
    assert_eq!(names.len(), 1, "{names:?}");
    fs::read_link(dir.join(&names[0])).unwrap()
}

#[test]
fn symlink_conflict_keeps_both() {
    symlink_conflict("keep-both", |x| fs::write(x, "theirs").unwrap(), |_, found| {
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found["x"].ends_with("theirs"), "{found:?}");
        assert!(found.iter().any(|(n, v)| n.contains("conflict from laptop") && v == "-> ours"), "{found:?}");
    });
}

#[test]
fn symlink_conflict_server_wins() {
    symlink_conflict("server-wins", |x| symlink("theirs", x).unwrap(), |rig, found| {
        assert_eq!(found, BTreeMap::from([("x".to_string(), "-> theirs".to_string())]));
        assert_eq!(preserved_link(rig), Path::new("ours"));
    });
}

#[test]
fn symlink_conflict_client_wins() {
    symlink_conflict("client-wins", |x| fs::write(x, "theirs").unwrap(), |_, found| {
        assert_eq!(found, BTreeMap::from([("x".to_string(), "-> ours".to_string())]));
    });
    // Nothing replaces a directory.
    symlink_conflict("client-wins", |x| fs::create_dir(x).unwrap(), |_, found| {
        assert_eq!((found.len(), found["x"].as_str()), (2, "directory"), "{found:?}");
    });
}

#[test]
fn symlink_conflict_newest_wins() {
    let theirs = |x: &Path, mtime| {
        fs::write(x, "theirs").unwrap();
        File::options().write(true).open(x).unwrap().set_modified(mtime).unwrap();
    };
    symlink_conflict("newest-wins", |x| theirs(x, SystemTime::now() - HOUR), |_, found| {
        assert_eq!(found, BTreeMap::from([("x".to_string(), "-> ours".to_string())]));
    });
    symlink_conflict("newest-wins", |x| theirs(x, SystemTime::now() + HOUR), |rig, found| {
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(preserved_link(rig), Path::new("ours"));
    });
}

/// The same link on both sides is none.
#[test]
fn same_symlink_is_no_conflict() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    assert_eq!(names(&rig.mnt), [""; 0]);
    rig.go_offline();
    symlink("same", rig.mnt.join("x")).unwrap();
    symlink("same", rig.share.join("x")).unwrap();
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(names(&rig.share), ["x"]);
}

#[test]
fn symlink_in_a_directory_removed_on_the_server_is_kept() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    fs::create_dir(rig.share.join("d")).unwrap();
    wait_for("the directory is listed", || names(&rig.mnt) == ["d"] && names(&rig.mnt.join("d")).is_empty());
    rig.go_offline();
    symlink("ours", rig.mnt.join("d/x")).unwrap();
    fs::remove_dir(rig.share.join("d")).unwrap();
    rig.start_server();
    wait_for("the change is given up", || rig.status().is_some_and(|s| s["online"] == true && s["queue"]["ops"] == 0));
    assert_eq!(preserved_link(&rig), Path::new("ours"));
    wait_for("the mount shows the same", || names(&rig.mnt).is_empty());
}

/// Changing the size without opening the file does not cost the copy in the cache.
#[test]
fn file_truncated_by_name_stays_cached() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("cut", b"0123456789"), ("grown", b"0123")], ..Setup::default() });
    for (name, size) in [("cut", 4), ("grown", 6)] {
        // `truncate(1)` opens the file.
        let script = "import os, sys; os.truncate(sys.argv[1], int(sys.argv[2]))";
        run(Command::new("python3").args(["-c", script]).arg(rig.mnt.join(name)).arg(size.to_string()));
        assert_eq!(fs::metadata(rig.share.join(name)).unwrap().len(), size);
    }
    rig.go_offline();
    assert_eq!(read(rig.mnt.join("cut")).as_deref(), Some("0123"));
    assert_eq!(read(rig.mnt.join("grown")).as_deref(), Some("0123\0\0"));
    rig.crash_client();
    rig.mount();
    assert_eq!(read(rig.mnt.join("cut")).as_deref(), Some("0123"));
}

/// Names in `dir` that disappear while `work` runs.
fn deleted_during(dir: &Path, work: impl FnOnce()) -> Vec<String> {
    let path = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
    // SAFETY: valid C string; the new fd is owned by `events`.
    let mut events = unsafe {
        let fd = libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC);
        assert!(libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_DELETE) >= 0);
        <File as std::os::fd::FromRawFd>::from_raw_fd(fd)
    };
    work();
    let (mut found, mut buf) = (Vec::new(), [0; 4096]);
    while let Ok(n @ 1..) = events.read(&mut buf) {
        let mut rest = &buf[..n];
        while !rest.is_empty() {
            // `struct inotify_event`: the length of the name is the last of four numbers.
            let len = u32::from_ne_bytes(rest[12..16].try_into().unwrap()) as usize;
            found.push(String::from_utf8_lossy(&rest[16..16 + len]).trim_end_matches('\0').to_string());
            rest = &rest[16 + len..];
        }
    }
    found
}

#[test]
fn directory_is_replaced_in_one_step() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    fs::create_dir_all(rig.share.join("from/sub")).unwrap();
    fs::create_dir(rig.share.join("to")).unwrap();
    wait_for("the directories are listed", || tree(&rig.mnt).len() == 3);
    rig.go_offline();
    fs::rename(rig.mnt.join("from"), rig.mnt.join("to")).unwrap();
    let share = rig.share.clone();
    assert_eq!(deleted_during(&share, || assert_eq!(rig.reconnect(), 0)), [""; 0]);
    assert_eq!(tree(&rig.share).into_keys().collect::<Vec<_>>(), ["to", "to/sub"]);
}

/// Somebody has put something into the directory meanwhile: both are kept.
#[test]
fn directory_in_use_is_not_replaced() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    for d in ["from", "to"] {
        fs::create_dir(rig.share.join(d)).unwrap();
    }
    wait_for("the directories are listed", || tree(&rig.mnt).len() == 2);
    rig.go_offline();
    fs::rename(rig.mnt.join("from"), rig.mnt.join("to")).unwrap();
    fs::write(rig.share.join("to/new"), "").unwrap();
    rig.reconnect();
    assert_eq!(tree(&rig.share).into_keys().collect::<Vec<_>>(), ["from", "to", "to/new"]);
    wait_for("the mount shows the same", || tree(&rig.mnt) == tree(&rig.share));
}

/// Queued changes that wait do not keep a file from being read that the server
/// still has under its old name.
#[test]
fn file_with_a_queued_rename_is_fetched() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    let big = noise(3 << 20, 7);
    fs::create_dir(rig.share.join("d")).unwrap();
    fs::write(rig.share.join("a"), &big).unwrap();
    fs::write(rig.share.join("b"), "old").unwrap();
    fs::write(rig.share.join("d/c"), "c").unwrap();
    symlink("d/c", rig.share.join("link")).unwrap();
    wait_for("the files are listed", || fs::read_dir(&rig.mnt).unwrap().count() == 4 && names(&rig.mnt.join("d")) == ["c"]);
    rig.go_offline();
    fs::rename(rig.mnt.join("a"), rig.mnt.join("b")).unwrap();
    fs::rename(rig.mnt.join("d"), rig.mnt.join("b.d")).unwrap();
    fs::rename(rig.mnt.join("b.d/c"), rig.mnt.join("c")).unwrap();
    // As long as the target is in use on the server the renames wait.
    let in_use = File::options().write(true).open(rig.share.join("b")).unwrap();
    // SAFETY: valid fd.
    assert_eq!(unsafe { libc::flock(in_use.as_raw_fd(), libc::LOCK_EX) }, 0);
    rig.start_server();
    wait_for("the client is online", || rig.online());
    assert!(fs::read(rig.mnt.join("b")).unwrap() == big, "the content is not that of the renamed file");
    assert_eq!(read(rig.share.join("b")).as_deref(), Some("old"), "the rename did not wait");
    drop(in_use);
    assert_eq!(rig.wait_synced(), 0);
    assert!(fs::read(rig.share.join("b")).unwrap() == big);
    assert_eq!(read(rig.mnt.join("c")).as_deref(), Some("c"));
}

fn raw(name: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(name))
}

/// What a program sees that asks for `path`.
#[track_caller]
fn assert_errno<T: std::fmt::Debug>(result: std::io::Result<T>, errno: i32) {
    assert_eq!(result.unwrap_err().raw_os_error(), Some(errno));
}

/// Linux allows any bytes in names, and what is there must be usable.
#[test]
fn names_that_are_not_utf8() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    let (share, mnt) = (rig.share.clone(), rig.mnt.clone());
    fs::write(share.join(raw(b"caf\xe9")), "latin-1").unwrap();
    fs::create_dir(share.join(raw(b"\xff"))).unwrap();
    // One that looks like our own spelling of such a name.
    fs::write(share.join("caf\u{10fee9}"), "another file").unwrap();
    wait_for("the mount shows them", || tree(&mnt) == tree(&share));
    let long = [&[0xe9u8; 254][..], b"x"].concat();
    fs::write(mnt.join(raw(b"\xff")).join(raw(&long)), "long").unwrap();
    symlink(raw(b"\xff/\xe9"), mnt.join(raw(b"link\xe9"))).unwrap();
    rig.wait_synced();
    assert_eq!(read(share.join(raw(b"\xff")).join(raw(&long))).as_deref(), Some("long"));
    assert_eq!(fs::read_link(share.join(raw(b"link\xe9"))).unwrap(), raw(b"\xff/\xe9"));
    assert_eq!(tree(&mnt), tree(&share));

    rig.go_offline();
    assert_eq!(read(mnt.join(raw(b"caf\xe9"))).as_deref(), Some("latin-1"));
    fs::write(mnt.join(raw(b"caf\xe9")), "changed").unwrap();
    fs::rename(mnt.join(raw(b"\xff")), mnt.join(raw(b"\xfe"))).unwrap();
    fs::write(mnt.join(raw(b"\xfe/new\x80")), "new").unwrap();
    let offline = tree(&mnt);
    assert_eq!(offline.len(), 6, "{offline:#?}");
    rig.unmount();
    rig.mount();
    assert_eq!(tree(&mnt), offline);
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(tree(&share), offline);
}

/// What is preserved has the name it had.
#[test]
fn conflict_of_a_name_that_is_not_utf8() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    let (ours, theirs) = (rig.mnt.join(raw(b"\xe9")), rig.share.join(raw(b"\xe9")));
    fs::write(&ours, "v1").unwrap();
    rig.wait_synced();
    rig.go_offline();
    fs::write(&ours, "ours").unwrap();
    fs::write(&theirs, "theirs").unwrap();
    assert_eq!(rig.reconnect(), 1);
    let mut found = tree(&rig.share);
    assert_eq!(found.remove("\"\\xE9\"").as_deref(), Some("644 theirs"), "{found:?}");
    let (name, content) = found.pop_first().unwrap();
    assert!(name.contains("\\xE9") && content == "644 ours", "{name}: {content}");
}

#[test]
fn fifos_and_sockets_work() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    let (share, mnt) = (rig.share.clone(), rig.mnt.clone());
    make_node(&mnt.join("fifo"), libc::S_IFIFO | 0o600).unwrap();
    // Without opening it.
    make_node(&mnt.join("file"), libc::S_IFREG | 0o600).unwrap();
    rig.wait_synced();
    let exchange = |fifo: &Path| {
        std::thread::scope(|s| {
            s.spawn(|| fs::write(fifo, "through the pipe").unwrap());
            assert_eq!(read(fifo).as_deref(), Some("through the pipe"));
        });
    };
    exchange(&mnt.join("fifo"));
    let on_server = tree(&share);
    assert_eq!((&on_server["fifo"][..], &on_server["file"][..]), ("600 fifo", "600 "));
    make_node(&share.join("theirs"), libc::S_IFIFO | 0o640).unwrap();
    wait_for("the mount shows theirs", || tree(&mnt) == tree(&share));

    rig.go_offline();
    exchange(&mnt.join("theirs"));
    make_node(&mnt.join("offline"), libc::S_IFIFO | 0o620).unwrap();
    assert_errno(make_node(&mnt.join("offline"), libc::S_IFIFO | 0o620), libc::EEXIST);
    exchange(&mnt.join("offline"));
    make_node(&mnt.join("socket"), libc::S_IFSOCK | 0o755).unwrap();
    fs::rename(mnt.join("fifo"), mnt.join("renamed")).unwrap();
    fs::remove_file(mnt.join("theirs")).unwrap();
    let offline = tree(&mnt);
    assert_eq!(offline["offline"], "600 fifo");
    rig.crash_client();
    rig.mount();
    assert_eq!(tree(&mnt), offline);
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(tree(&share), offline);
}

/// A socket that a program listens on.
#[test]
fn sockets_can_be_bound() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    // Paths of sockets are limited to 108 bytes.
    let path = rig.mnt.join("s");
    let _listener = UnixListener::bind(&path).unwrap();
    std::os::unix::net::UnixStream::connect(&path).unwrap();
    assert!(fs::symlink_metadata(rig.share.join("s")).unwrap().file_type().is_socket());
}

/// What the server has under that name is not replaced by an empty object.
#[test]
fn fifo_conflict_keeps_the_file_on_the_server() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    assert!(names(&rig.mnt).is_empty());
    rig.go_offline();
    for name in ["x", "same"] {
        make_node(&rig.mnt.join(name), libc::S_IFIFO | 0o600).unwrap();
    }
    fs::write(rig.share.join("x"), "theirs").unwrap();
    make_node(&rig.share.join("same"), libc::S_IFIFO | 0o600).unwrap();
    assert_eq!(rig.reconnect(), 1);
    assert_eq!(tree(&rig.share)["x"], "644 theirs");
    wait_for("the mount shows the same", || tree(&rig.mnt) == tree(&rig.share));
}

#[test]
fn hard_links() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("a", b"A")], ..Setup::default() });
    let (share, mnt) = (rig.share.clone(), rig.mnt.clone());
    let inode = |name: &str| fs::metadata(share.join(name)).unwrap().ino();
    fs::hard_link(mnt.join("a"), mnt.join("b")).unwrap();
    assert_eq!(inode("a"), inode("b"));
    for name in ["a", "b"] {
        assert_eq!(fs::metadata(mnt.join(name)).unwrap().nlink(), 2, "{name}");
        assert_eq!(read(mnt.join(name)).as_deref(), Some("A"));
    }
    assert_errno(fs::hard_link(mnt.join("a"), mnt.join("b")), libc::EEXIST);
    // Of a file just written, whose upload may not have ended yet.
    fs::write(mnt.join("new"), "just written").unwrap();
    fs::hard_link(mnt.join("new"), mnt.join("new2")).unwrap();
    assert_eq!(read(share.join("new2")).as_deref(), Some("just written"));
    assert_eq!(inode("new"), inode("new2"));
    // The other name keeps the file.
    fs::remove_file(mnt.join("a")).unwrap();
    assert_eq!(read(mnt.join("b")).as_deref(), Some("A"));
    wait_for("the count is updated", || fs::metadata(mnt.join("b")).unwrap().nlink() == 1);
    // As documented: other names keep the old content.
    fs::write(mnt.join("new"), "changed").unwrap();
    rig.wait_synced();
    assert_eq!(read(share.join("new2")).as_deref(), Some("just written"));

    rig.go_offline();
    assert_errno(fs::hard_link(mnt.join("b"), mnt.join("c")), libc::EPERM);
    rig.reconnect();
    assert_eq!(names(&mnt), ["b", "new", "new2"]);
}

/// The server only has the old content.
#[test]
fn file_being_written_is_not_linked() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { files: &[("a", b"old")], ..Setup::default() });
    let mut f = File::options().write(true).open(rig.mnt.join("a")).unwrap();
    f.write_all(b"new").unwrap();
    assert_errno(fs::hard_link(rig.mnt.join("a"), rig.mnt.join("b")), libc::EBUSY);
    drop(f);
    fs::hard_link(rig.mnt.join("a"), rig.mnt.join("b")).unwrap();
    assert_eq!(read(rig.share.join("b")).as_deref(), Some("new"));
}

/// `ln` right after the file was written.
#[test]
fn hard_link_waits_for_the_upload() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { proxy: true, files: &[("a", b"old")], ..Setup::default() });
    let link = &rig.proxy.as_ref().unwrap().link;
    let mut f = File::options().write(true).open(rig.mnt.join("a")).unwrap();
    f.write_all(b"new").unwrap();
    link.lock().unwrap().hold_upstream = true;
    drop(f);
    std::thread::scope(|s| {
        let linked = s.spawn(|| fs::hard_link(rig.mnt.join("a"), rig.mnt.join("b")));
        std::thread::sleep(Duration::from_millis(500));
        link.lock().unwrap().hold_upstream = false;
        linked.join().unwrap().unwrap();
    });
    assert_eq!(read(rig.share.join("b")).as_deref(), Some("new"));
}

#[test]
fn extended_attributes() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("f", b"F"), ("g", b"G")], ..Setup::default() });
    let (share, mnt) = (rig.share.clone(), rig.mnt.clone());
    let (f, g) = (mnt.join("f"), mnt.join("g"));
    set_xattr(&share.join("f"), "user.theirs", b"\0\xff").unwrap();
    wait_for("it is seen", || xattr(&f, "user.theirs").is_ok_and(|v| v == b"\0\xff"));
    set_xattr(&f, "user.ours", b"1").unwrap();
    assert_eq!(xattrs(&share.join("f")).unwrap(), xattrs(&f).unwrap());
    assert_errno(set_xattr_if(&f, "user.ours", b"2", libc::XATTR_CREATE), libc::EEXIST);
    assert_errno(set_xattr_if(&f, "user.none", b"2", libc::XATTR_REPLACE), libc::ENODATA);
    assert_errno(xattr(&f, "user.none"), libc::ENODATA);
    assert_errno(remove_xattr(&f, "user.none"), libc::ENODATA);
    remove_xattr(&f, "user.theirs").unwrap();
    set_xattr(&share.join("g"), "user.known", b"1").unwrap();
    wait_for("it is seen", || xattr(&g, "user.known").is_ok_and(|v| v == b"1"));
    set_xattr(&share.join("g"), "user.known", b"2").unwrap();
    wait_for("the change is seen", || xattr(&g, "user.known").is_ok_and(|v| v == b"2"));
    assert_eq!(xattrs(&share.join("f")).unwrap().into_keys().collect::<Vec<_>>(), ["user.ours"]);
    // They stay when the content is replaced.
    fs::write(&f, "changed").unwrap();
    rig.wait_synced();
    assert_eq!(tree(&share)["f"], tree(&mnt)["f"]);
    assert!(tree(&share)["f"].contains("user.ours"));
    // Of a file that is still being written.
    let mut new = File::create(mnt.join("new")).unwrap();
    new.write_all(b"N").unwrap();
    set_xattr(&mnt.join("new"), "user.a", b"while open").unwrap();
    drop(new);
    rig.wait_synced();
    assert_eq!(xattr(&share.join("new"), "user.a").unwrap(), b"while open");

    tree(&mnt);
    rig.go_offline();
    assert_eq!(xattr(&f, "user.ours").unwrap(), b"1");
    set_xattr(&f, "user.ours", b"2").unwrap();
    set_xattr(&f, "user.more", b"").unwrap();
    set_xattr(&g, "user.g", b"g").unwrap();
    // `g` is another file for us, but the same for the server.
    fs::rename(&f, &g).unwrap();
    let mut new = File::create(mnt.join("offline")).unwrap();
    set_xattr(&mnt.join("offline"), "user.a", b"while open").unwrap();
    new.write_all(b"O").unwrap();
    drop(new);
    let offline = tree(&mnt);
    assert!(offline["g"].ends_with(r#"with {"user.more": [], "user.ours": [50]}"#), "{offline:?}");
    rig.unmount();
    rig.mount();
    assert_eq!(tree(&mnt), offline);
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(tree(&share), offline);
    wait_for("the mount shows the same", || tree(&mnt) == offline);
}

/// Saved through a temporary file: then it has the attributes of that.
#[test]
fn replacing_a_file_replaces_its_attributes() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("old", b"1"), ("tmp", b"2")], ..Setup::default() });
    let (old, tmp) = (rig.mnt.join("old"), rig.mnt.join("tmp"));
    set_xattr(&old, "user.old", b"1").unwrap();
    set_xattr(&old, "user.both", b"1").unwrap();
    tree(&rig.mnt);
    rig.go_offline();
    fs::write(&tmp, "changed").unwrap();
    set_xattr(&tmp, "user.both", b"2").unwrap();
    fs::rename(&tmp, &old).unwrap();
    assert_eq!(rig.reconnect(), 0);
    let want = BTreeMap::from([("old".to_string(), r#"644 changed with {"user.both": [50]}"#.to_string())]);
    assert_eq!(tree(&rig.share), want);
    wait_for("the mount shows the same", || tree(&rig.mnt) == want);
}

#[test]
fn new_file_keeps_its_attributes_when_renamed() {
    assert_replayed(&["d/x"], |d| {
        fs::write(d.join("d/new"), "N").unwrap();
        set_xattr(&d.join("d/new"), "user.a", b"1").unwrap();
        fs::rename(d.join("d"), d.join("e")).unwrap();
        fs::write(d.join("new"), "N").unwrap();
        set_xattr(&d.join("new"), "user.a", b"1").unwrap();
        fs::rename(d.join("new"), d.join("renamed")).unwrap();
        make_node(&d.join("fifo"), libc::S_IFIFO | 0o600).unwrap();
        fs::set_permissions(d.join("fifo"), Permissions::from_mode(0o640)).unwrap();
        fs::rename(d.join("fifo"), d.join("fifo2")).unwrap();
    });
}

/// A copy of what is there must not lose attributes that cannot be read.
#[test]
fn unknown_attributes_are_not_taken_for_none() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("f", b"F"), ("none", b"")], ..Setup::default() });
    set_xattr(&rig.share.join("f"), "user.a", b"1").unwrap();
    wait_for("the client has heard of it", || {
        let ctime = |p: &Path| fs::metadata(p).map(|m| (m.ctime(), m.ctime_nsec())).unwrap();
        ctime(&rig.mnt.join("f")) == ctime(&rig.share.join("f"))
    });
    assert_eq!(names(&rig.mnt), ["f", "none"]);
    rig.go_offline();
    assert_errno(xattr(&rig.mnt.join("f"), "user.a"), libc::EOPNOTSUPP);
    assert_errno(set_xattr(&rig.mnt.join("f"), "user.b", b"2"), libc::EOPNOTSUPP);
    // Listings tell which files have none.
    assert_errno(xattr(&rig.mnt.join("none"), "user.a"), libc::ENODATA);
    assert_eq!(read(rig.mnt.join("f")).as_deref(), Some("F"));
}

/// `user::rwx,user:UID:r--,group::r--,mask::PERM,other::---`
fn acl(uid: u32, mask: u16) -> Vec<u8> {
    let entry = |tag: u16, perm: u16, id: u32| [&tag.to_le_bytes()[..], &perm.to_le_bytes(), &id.to_le_bytes()].concat();
    let none = u32::MAX;
    let entries = [entry(1, 7, none), entry(2, 4, uid), entry(4, 4, none), entry(16, mask, none), entry(32, 0, none)];
    [&2u32.to_le_bytes()[..], &entries.concat()].concat()
}

#[test]
fn access_control_lists() {
    if !fuse_available() {
        return;
    }
    const ACCESS: &str = "system.posix_acl_access";
    const DEFAULT: &str = "system.posix_acl_default";
    let mut rig = Rig::new(Setup { files: &[("online", b"1"), ("offline", b"2")], ..Setup::default() });
    let (share, mnt) = (rig.share.clone(), rig.mnt.clone());
    let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    set_xattr(&mnt.join("online"), ACCESS, &acl(1234, 6)).unwrap();
    assert_eq!(mode(mnt.join("online")), 0o760);
    fs::create_dir(mnt.join("dir")).unwrap();
    set_xattr(&mnt.join("dir"), DEFAULT, &acl(1234, 4)).unwrap();
    // New files get it from the directory.
    fs::write(mnt.join("dir/new"), "3").unwrap();
    rig.wait_synced();
    assert!(xattrs(&share.join("dir/new")).unwrap().contains_key(ACCESS));
    // Who may read a file must not change when it is written.
    fs::write(mnt.join("online"), "changed").unwrap();
    rig.wait_synced();
    assert_eq!(xattr(&share.join("online"), ACCESS).unwrap(), acl(1234, 6));
    wait_for("the mount shows the same", || tree(&mnt) == tree(&share));

    rig.go_offline();
    set_xattr(&mnt.join("offline"), ACCESS, &acl(4321, 2)).unwrap();
    assert_eq!(mode(mnt.join("offline")), 0o720);
    remove_xattr(&mnt.join("online"), ACCESS).unwrap();
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(xattr(&share.join("offline"), ACCESS).unwrap(), acl(4321, 2));
    assert_eq!(mode(share.join("offline")), 0o720);
    assert!(xattrs(&share.join("online")).unwrap().is_empty());
    wait_for("the mount shows the same", || tree(&mnt) == tree(&share));
}

/// A conflict copy is our version with all that belongs to it, and the
/// server's version gets nothing of that.
#[test]
fn conflict_copies_keep_their_attributes() {
    if !fuse_available() {
        return;
    }
    let ours = BTreeMap::from([("user.a".to_string(), b"1".to_vec()), ("user.ours".to_string(), b"2".to_vec())]);
    for policy in ["keep-both", "server-wins"] {
        let mut rig = Rig::new(Setup { policy, files: &[("both", b"base"), ("deleted", b"base")], ..Setup::default() });
        for name in ["both", "deleted"] {
            set_xattr(&rig.mnt.join(name), "user.a", b"1").unwrap();
        }
        rig.go_offline();
        for name in ["both", "deleted"] {
            fs::write(rig.mnt.join(name), "ours").unwrap();
            set_xattr(&rig.mnt.join(name), "user.ours", b"2").unwrap();
        }
        rig.server_write("both", "theirs", SystemTime::now());
        fs::remove_file(rig.share.join("deleted")).unwrap();
        assert_eq!(rig.reconnect(), 2);
        assert_eq!(xattrs(&rig.share.join("both")).unwrap().into_keys().collect::<Vec<_>>(), ["user.a"], "{policy}");
        let dir = PathBuf::from(rig.status().unwrap()["conflicts"]["dir"].as_str().unwrap());
        let (dir, count) = if policy == "keep-both" { (rig.share.clone(), 3) } else { (dir, 2) };
        let copies: Vec<_> = names(&dir).into_iter().filter(|n| n != "both").collect();
        assert_eq!(copies.len(), count - usize::from(policy == "keep-both"), "{policy}: {copies:?}");
        for copy in copies {
            assert_eq!(read(dir.join(&copy)).as_deref(), Some("ours"));
            assert_eq!(xattrs(&dir.join(&copy)).unwrap(), ours, "{policy}: {copy}");
        }
    }
}

/// The permission bits are a part of the ACL.
#[test]
fn acl_follows_an_offline_chmod() {
    if !fuse_available() {
        return;
    }
    const ACCESS: &str = "system.posix_acl_access";
    let mut rig = Rig::new(Setup { files: &[("f", b"F")], ..Setup::default() });
    let f = rig.mnt.join("f");
    set_xattr(&f, ACCESS, &acl(1234, 6)).unwrap();
    rig.go_offline();
    fs::set_permissions(&f, Permissions::from_mode(0o750)).unwrap();
    assert_eq!(xattr(&f, ACCESS).unwrap(), acl(1234, 5));
    assert_eq!(rig.reconnect(), 0);
    assert_eq!(xattr(&rig.share.join("f"), ACCESS).unwrap(), acl(1234, 5));
}

/// `ln -sfn`, e.g. to switch to another release.
#[test]
fn link_replaced_offline_is_never_missing() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("file", b"F")], ..Setup::default() });
    symlink("old", rig.mnt.join("current")).unwrap();
    rig.go_offline();
    for name in ["current", "file"] {
        script(&rig.mnt, &format!("ln -sfn new {name}"));
    }
    let share = rig.share.clone();
    let deleted = deleted_during(&share, || assert_eq!(rig.reconnect(), 0));
    assert_eq!(deleted, [""; 0]);
    let want = ["current", "file"].map(|n| (n.to_string(), "-> new".to_string()));
    assert_eq!(tree(&rig.share), BTreeMap::from(want.clone()));
    wait_for("the mount shows the same", || tree(&rig.mnt) == BTreeMap::from(want.clone()));
}

/// The link was changed on the server, too.
#[test]
fn link_replaced_on_both_sides_is_kept_twice() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    symlink("old", rig.mnt.join("current")).unwrap();
    rig.go_offline();
    script(&rig.mnt, "ln -sfn ours current");
    script(&rig.share, "ln -sfn theirs current");
    assert_eq!(rig.reconnect(), 1);
    let found = tree(&rig.share);
    assert_eq!(found["current"], "-> theirs");
    assert_eq!((found.len(), found.values().filter(|v| *v == "-> ours").count()), (2, 1), "{found:?}");
}

/// Create `x` with `create`, but lose the server's reply. Then do `work`
/// offline. Returns what the server has in the end.
fn lose_creation_reply(create: impl Fn(&Path) -> std::io::Result<()>, work: impl FnOnce(&Rig)) -> BTreeMap<String, String> {
    let rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    assert_eq!(names(&rig.mnt), [""; 0]);
    let proxy = rig.proxy.as_ref().unwrap();
    let target = rig.share.join("x");
    proxy.link.lock().unwrap().cut_before_reply = Some(Box::new(move || fs::symlink_metadata(&target).is_ok()));
    create(&rig.mnt.join("x")).unwrap();
    wait_for("the client is offline", || proxy.is_down() && !rig.online());
    work(&rig);
    proxy.restore();
    assert_eq!(rig.wait_synced(), 0);
    let found = tree(&rig.share);
    wait_for("the mount shows the same", || tree(&rig.mnt) == found);
    found
}

type Create = fn(&Path) -> std::io::Result<()>;
const CREATE: [(Create, &str); 3] = [
    (|p| symlink("ours", p), "-> ours"),
    (|p| fs::create_dir(p), "directory"),
    (|p| make_node(p, libc::S_IFIFO | 0o600), "600 fifo"),
];

/// The server has it, although we do not know.
#[test]
fn creation_with_lost_reply_can_be_undone() {
    if !fuse_available() {
        return;
    }
    for (create, what) in CREATE {
        let found = lose_creation_reply(create, |_| {});
        assert_eq!(found, BTreeMap::from([("x".into(), what.into())]));
        let found = lose_creation_reply(create, |rig| {
            let x = rig.mnt.join("x");
            if x.is_dir() && !x.is_symlink() { fs::remove_dir(x) } else { fs::remove_file(x) }.unwrap();
        });
        assert_eq!(found, BTreeMap::new(), "{what}: removed");
        let found = lose_creation_reply(create, |rig| fs::rename(rig.mnt.join("x"), rig.mnt.join("y")).unwrap());
        assert_eq!(found, BTreeMap::from([("y".into(), what.into())]), "renamed");
    }
}

/// What somebody else has put there meanwhile is not taken for ours.
#[test]
fn creation_with_lost_reply_and_replaced_is_not_undone() {
    if !fuse_available() {
        return;
    }
    let found = lose_creation_reply(|p| symlink("ours", p), |rig| {
        fs::remove_file(rig.mnt.join("x")).unwrap();
        script(&rig.share, "ln -sfn theirs x");
    });
    assert_eq!(found, BTreeMap::from([("x".into(), "-> theirs".into())]));
    let found = lose_creation_reply(|p| symlink("ours", p), |rig| {
        fs::rename(rig.mnt.join("x"), rig.mnt.join("y")).unwrap();
        script(&rig.share, "rm x; echo theirs > x");
    });
    assert_eq!(found, BTreeMap::from([("x".into(), "644 theirs\n".into()), ("y".into(), "-> ours".into())]));
}

/// Neither is an empty file: it need not be the one we have created.
#[test]
fn empty_file_of_somebody_else_is_not_ours() {
    if !fuse_available() {
        return;
    }
    let create: Create = |p| File::create(p).map(drop);
    let replace = |rig: &Rig| script(&rig.share, "rm x; touch x; chmod 600 x");
    let theirs = ("x".to_string(), "600 ".to_string());
    let found = lose_creation_reply(create, |rig| {
        replace(rig);
        fs::remove_file(rig.mnt.join("x")).unwrap();
    });
    assert_eq!(found, BTreeMap::from([theirs.clone()]), "removed");
    let found = lose_creation_reply(create, |rig| {
        replace(rig);
        fs::rename(rig.mnt.join("x"), rig.mnt.join("y")).unwrap();
    });
    assert_eq!(found, BTreeMap::from([theirs.clone(), ("y".into(), "644 ".into())]), "renamed");
}

/// Nor is it overwritten.
#[test]
fn empty_file_of_somebody_else_is_not_overwritten() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup { proxy: true, ..Setup::default() });
    assert_eq!(names(&rig.mnt), [""; 0]);
    let proxy = rig.proxy.as_ref().unwrap();
    let target = rig.share.join("x");
    proxy.link.lock().unwrap().cut_before_reply = Some(Box::new(move || target.exists()));
    fs::write(rig.mnt.join("x"), "ours").unwrap();
    wait_for("the client is offline", || proxy.is_down() && !rig.online());
    script(&rig.share, "rm x; touch x; chmod 600 x");
    proxy.restore();
    assert_eq!(rig.wait_synced(), 1);
    let found = tree(&rig.share);
    assert_eq!(found["x"], "600 ");
    assert_eq!((found.len(), found.values().filter(|v| *v == "644 ours").count()), (2, 1), "{found:?}");
}

/// And what is ours is recognized, also by its removal and new name.
#[test]
fn empty_file_with_lost_reply_is_ours() {
    if !fuse_available() {
        return;
    }
    let create: Create = |p| File::create(p).map(drop);
    let file = |name: &str, content: &str| BTreeMap::from([(name.to_string(), format!("644 {content}"))]);
    assert_eq!(lose_creation_reply(create, |_| {}), file("x", ""));
    assert_eq!(lose_creation_reply(create, |rig| fs::write(rig.mnt.join("x"), "new").unwrap()), file("x", "new"));
    assert_eq!(lose_creation_reply(create, |rig| fs::remove_file(rig.mnt.join("x")).unwrap()), BTreeMap::new());
    let found = lose_creation_reply(create, |rig| fs::rename(rig.mnt.join("x"), rig.mnt.join("y")).unwrap());
    assert_eq!(found, file("y", ""));
}

/// A rig with a file `big` that the client has not read.
fn rig_with_big_file(content: &[u8]) -> Rig {
    let rig = Rig::new(Setup { write_in_place: true, ..Setup::default() });
    fs::write(rig.share.join("big"), content).unwrap();
    wait_for("the file is listed", || rig.mnt.join("big").exists());
    rig
}

fn open_rw(path: &Path) -> File {
    File::options().read(true).write(true).open(path).unwrap()
}

#[test]
fn writing_fetches_only_what_is_touched() {
    if !fuse_available() {
        return;
    }
    let mut want = noise(8 * MIB + 100, 7);
    let rig = rig_with_big_file(&want);
    let f = open_rw(&rig.mnt.join("big"));
    let mut write = |at: usize, data: &[u8]| {
        f.write_all_at(data, at as u64).unwrap();
        want.resize(want.len().max(at + data.len()), 0);
        want[at..][..data.len()].copy_from_slice(data);
    };
    write(3 * MIB + 10, b"PATCH");
    write(5 * MIB - 2, b"OVER THE EDGE");
    write(8 * MIB + 100, b"TAIL");
    let down = rig.status().unwrap()["transfer"]["down"].as_u64().unwrap();
    assert!(down <= 5 * MIB as u64 / 4, "fetched {down} bytes for four changed blocks");
    let mut part = vec![0; MIB];
    f.read_exact_at(&mut part, 3 * MIB as u64).unwrap();
    assert!(part == want[3 * MIB..4 * MIB], "read by the writer");
    drop(f);
    assert_eq!(rig.wait_synced(), 0);
    assert!(fs::read(rig.share.join("big")).unwrap() == want, "on the server");
    let up = rig.status().unwrap()["transfer"]["up"].as_u64().unwrap();
    assert!(up <= 5 * MIB as u64 / 4, "sent {up} bytes");
    assert!(fs::read(rig.mnt.join("big")).unwrap() == want, "read after that");
}

/// What is not cached cannot be read or changed in part, all else can.
#[test]
fn connection_lost_while_writing_in_place() {
    if !fuse_available() {
        return;
    }
    let mut want = noise(4 * MIB, 8);
    let mut rig = rig_with_big_file(&want);
    let f = open_rw(&rig.mnt.join("big"));
    f.write_all_at(b"online", MIB as u64).unwrap();
    rig.go_offline();
    f.write_all_at(b"offline", MIB as u64 + 1000).unwrap();
    want[MIB..][..6].copy_from_slice(b"online");
    want[MIB + 1000..][..7].copy_from_slice(b"offline");
    assert_eq!(f.write_at(b"no", 2 * MIB as u64).unwrap_err().raw_os_error(), Some(libc::EIO));
    drop(f);
    assert_eq!(rig.reconnect(), 0);
    assert!(fs::read(rig.share.join("big")).unwrap() == want);
    rig.assert_converged();
}

/// Then our version cannot be completed any more: what we have of it is kept.
#[test]
fn conflict_of_a_file_written_in_place() {
    if !fuse_available() {
        return;
    }
    let mut rig = rig_with_big_file(&noise(4 * MIB, 9));
    let f = open_rw(&rig.mnt.join("big"));
    f.write_all_at(b"ours", MIB as u64).unwrap();
    rig.go_offline();
    drop(f);
    fs::write(rig.share.join("big"), "theirs").unwrap();
    rig.start_server();
    let mut status = Value::Null;
    wait_for("the queue is applied", || {
        status = rig.status().unwrap_or_default();
        status["online"] == true && status["queue"]["ops"] == 0
    });
    assert_eq!(status["conflicts"]["since_mount"], 1);
    assert!(status["last_error"].to_string().contains("incomplete"), "{status:#}");
    assert_eq!(names(&rig.share), ["big"]);
    wait_for("the mount shows their version", || read(rig.mnt.join("big")).as_deref() == Some("theirs"));
    let dir = PathBuf::from(status["conflicts"]["dir"].as_str().unwrap());
    let found = names(&dir);
    let [data, note] = found.as_slice() else { panic!("{found:?}") };
    let kept = fs::read(dir.join(data)).unwrap();
    assert_eq!((kept.len(), &kept[MIB..][..4]), (4 * MIB, b"ours".as_slice()));
    let block = format!("{}-{}", MIB, MIB + MIB / 4);
    assert!(read(dir.join(note)).unwrap().lines().any(|l| l == block), "{note} lacks {block}");
}

/// Whatever is done to files of which only parts are cached, with crashes of
/// the client and without a connection, comes out as on a local file system.
/// What needs the server fails without it, and then has changed nothing but what
/// the kernel reports as written.
#[test]
fn random_writes_in_place() {
    if !fuse_available() {
        return;
    }
    std::thread::scope(|s| {
        let first = std::env::var("ROSEFS_SEED").map_or(1, |s| s.parse().unwrap());
        for seed in first..first + 4 {
            s.spawn(move || random_writes(seed));
        }
    });
}

fn random_writes(seed: u64) {
    let mut rnd = random(seed);
    let size = 6 * MIB / 4 + [0, 5000][rnd(2)];
    let mut rig = Rig::new(Setup { write_in_place: seed % 4 != 0, ..Setup::default() });
    let plain = rig.root.join("plain");
    fs::create_dir(&plain).unwrap();
    for round in 0..5 {
        // New versions, nothing of which is cached.
        for name in ["a", "b"] {
            let content = noise(size, seed * 100 + round);
            fs::write(plain.join(name), &content).unwrap();
            fs::write(rig.share.join(name), &content).unwrap();
        }
        let same = |d: &Path| ["a", "b"].iter().all(|n| fs::metadata(d.join(n)).ok().map(|m| m.len()) == fs::metadata(plain.join(n)).ok().map(|m| m.len()));
        wait_for("the new versions are listed", || same(&rig.mnt));
        std::thread::sleep(Duration::from_millis(300));
        // Else the versions before could be used offline.
        for name in ["a", "b"] {
            let mut f = File::open(rig.mnt.join(name)).unwrap();
            f.read_exact(&mut [0; 10]).unwrap();
            // Saves the state: a crash may make the client forget what it has just listed.
            f.sync_all().unwrap();
        }
        let mut done = Vec::new();
        let mut open: Option<(File, File)> = None;
        let (offline_at, crash_at) = (rnd(50), rnd(50));
        for step in 0..25 {
            if step == offline_at {
                done.push("offline".to_string());
                rig.go_offline();
            }
            if step == crash_at {
                done.push("crash".to_string());
                rig.crash_client();
                open = None;
                rig.mount();
                if rig.server.is_some() {
                    wait_for("the client is online", || rig.online());
                }
            }
            let before = format!("{done:#?}");
            let context = |what: &str| format!("seed {seed} round {round}: {what} after {before}");
            let offline = rig.server.is_none();
            // Fails only without the server.
            let check = |result: std::io::Result<()>, what: &str| match result {
                Ok(()) => true,
                Err(e) => {
                    assert!(offline && e.raw_os_error() == Some(libc::EIO), "{}: {e}", context(what));
                    false
                }
            };
            let Some((there, here)) = &open else {
                let name = ["a", "b"][rnd(2)];
                let what = format!("open {name}");
                if !plain.join(name).exists() {
                    continue;
                }
                let truncate = rnd(12) == 0;
                let what = format!("{what}{}", if truncate { " truncated" } else { "" });
                let mut options = File::options();
                options.read(true).write(true).truncate(truncate);
                match options.open(rig.mnt.join(name)) {
                    Ok(f) => {
                        open = Some((options.open(plain.join(name)).unwrap(), f));
                        done.push(what);
                    }
                    Err(e) => drop(check(Err(e), &what)),
                }
                continue;
            };
            let len = there.metadata().unwrap().len() as usize;
            assert_eq!(here.metadata().unwrap().len() as usize, len, "{}", context("length"));
            // Often at the edge of a block.
            let edge = rnd(8) * MIB / 4;
            let at = if rnd(2) == 0 { edge } else { rnd(len + 5000) };
            let n = [10, 4096, 100_000][rnd(3)];
            match rnd(11) {
                0..=3 => {
                    let what = format!("write {n} at {at}");
                    let data = noise(n, seed * 1000 + step as u64);
                    // The kernel sends it in pieces, some of which may succeed.
                    let mut written = 0;
                    let result = loop {
                        match here.write_at(&data[written..], (at + written) as u64) {
                            Ok(n) => written += n,
                            Err(e) => break Err(e),
                        }
                        if written == n {
                            break Ok(());
                        }
                    };
                    check(result, &what);
                    if written > 0 {
                        there.write_all_at(&data[..written], at as u64).unwrap();
                        done.push(format!("{what}, {written} written"));
                    }
                }
                4 => {
                    let what = format!("length {at}");
                    if check(here.set_len(at as u64), &what) {
                        there.set_len(at as u64).unwrap();
                        done.push(what);
                    }
                }
                5..=7 => {
                    let n = n.min(len.saturating_sub(at));
                    let (mut a, mut b) = (vec![0; n], vec![0; n]);
                    there.read_exact_at(&mut a, at as u64).unwrap();
                    let what = format!("read {n} at {at}");
                    // For a moment the kernel may still have what could not be written.
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while check(here.read_exact_at(&mut b, at as u64), &what) && a != b {
                        assert!(offline && Instant::now() < deadline, "{}", context(&what));
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                8 => {
                    here.sync_all().unwrap();
                    done.push("fsync".into());
                }
                9 => {
                    open = None;
                    done.push("close".into());
                }
                _ => {
                    let (from, to) = if rnd(2) == 0 { ("a", "b") } else { ("b", "a") };
                    // Not while it is open: the handles would have to be followed.
                    open = None;
                    if plain.join(from).exists() {
                        done.push(format!("rename {from} {to}"));
                        fs::rename(rig.mnt.join(from), rig.mnt.join(to)).unwrap_or_else(|e| panic!("{}: {e}", context("rename")));
                        fs::rename(plain.join(from), plain.join(to)).unwrap();
                    }
                }
            }
        }
        drop(open);
        if rig.server.is_none() {
            rig.start_server();
        }
        let mut last = Value::Null;
        wait_for("queued changes are applied", || {
            last = rig.status().unwrap_or_default();
            // The end of `close` is not waited for.
            last["online"] == true && last["queue"]["ops"] == 0 && last["cache"]["open_files"] == 0
        });
        for d in [&rig.share, &rig.mnt] {
            assert_eq!(names(d), names(&plain), "seed {seed} round {round}: {done:#?}");
            for name in names(&plain) {
                let same = fs::read(d.join(&name)).unwrap() == fs::read(plain.join(&name)).unwrap();
                assert!(same, "seed {seed} round {round}: {name} differs in {d:?} after {done:#?}");
            }
        }
        assert_eq!(last["conflicts"]["since_mount"], 0, "seed {seed} round {round}: {done:#?}");
    }
}

/// The saved state need not know yet that the file is cached.
#[test]
fn change_right_after_fetching_survives_a_client_crash() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    fs::write(rig.share.join("doc"), "server").unwrap();
    wait_for("the file is listed", || rig.mnt.join("doc").exists());
    let f = open_rw(&rig.mnt.join("doc"));
    f.write_all_at(b"client's", 0).unwrap();
    rig.crash_client();
    drop(f);
    rig.mount();
    rig.wait_synced();
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("client's"));
}

/// Opening it with `O_TRUNC` discards what is known of the old content.
#[test]
fn overwritten_file_survives_a_client_crash() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("doc", b"the server's version")], ..Setup::default() });
    let mut f = File::create(rig.mnt.join("doc")).unwrap();
    f.write_all(b"ours").unwrap();
    rig.crash_client();
    drop(f);
    rig.mount();
    assert_eq!(rig.wait_synced(), 0);
    assert_eq!(read(rig.share.join("doc")).as_deref(), Some("ours"));
}

/// `close` does not wait until the change is queued: by then the file may have
/// another name, also because its directory was renamed.
#[test]
fn renamed_while_its_change_is_being_queued() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    for i in 0..10 {
        fs::create_dir(rig.mnt.join(format!("d{i}"))).unwrap();
        fs::write(rig.mnt.join(format!("d{i}/doc")), "old").unwrap();
        fs::write(rig.mnt.join(format!("f{i}")), "old").unwrap();
    }
    rig.wait_synced();
    for i in 0..10 {
        for (file, from, to) in [(format!("f{i}"), format!("f{i}"), format!("g{i}")), (format!("d{i}/doc"), format!("d{i}"), format!("e{i}"))] {
            // Nothing is written: then only the end of `close` queues it.
            drop(File::create(rig.mnt.join(file)).unwrap());
            fs::rename(rig.mnt.join(from), rig.mnt.join(to)).unwrap();
        }
    }
    wait_for("the files are closed", || rig.status().is_some_and(|s| s["cache"]["open_files"] == 0));
    assert_eq!(rig.wait_synced(), 0);
    for i in 0..10 {
        for file in [format!("g{i}"), format!("e{i}/doc")] {
            assert_eq!(read(rig.share.join(&file)).as_deref(), Some(""), "{file}");
        }
    }
    rig.assert_converged();
}

/// The kernel keeps what it could not write in its page cache.
#[test]
fn failed_write_is_not_read_back() {
    if !fuse_available() {
        return;
    }
    let content = noise(4 * MIB, 10);
    let mut rig = rig_with_big_file(&content);
    let f = open_rw(&rig.mnt.join("big"));
    // The first block is here then, the second is not.
    f.write_all_at(b"x", 0).unwrap();
    rig.go_offline();
    let at = (MIB / 4 - 8192) as u64;
    let written = f.write_at(&[7; 5 * 4096], at);
    assert_eq!(written.unwrap_err().raw_os_error(), Some(libc::EIO));
    let mut page = [0; 4096];
    wait_for("the old content is read", || {
        f.read_exact_at(&mut page, at).unwrap();
        page == content[at as usize..][..4096]
    });
}

/// Then the size on the server is not that of the file here.
#[test]
fn opened_again_while_its_change_is_being_queued() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup::default());
    let paths: Vec<_> = (0..10).map(|i| rig.mnt.join(format!("f{i}"))).collect();
    paths.iter().for_each(|p| fs::write(p, "content").unwrap());
    rig.wait_synced();
    rig.go_offline();
    // Without a lease.
    let files: Vec<_> = paths.iter().map(|p| File::create(p).unwrap()).collect();
    rig.start_server();
    wait_for("the client is online", || rig.online());
    for (p, f) in paths.iter().zip(files) {
        drop(f);
        let f = File::options().read(true).write(true).open(p).unwrap_or_else(|e| panic!("{p:?}: {e}"));
        assert_eq!(f.metadata().unwrap().len(), 0, "{p:?}");
    }
    wait_for("the files are closed", || rig.status().is_some_and(|s| s["cache"]["open_files"] == 0));
    assert_eq!(rig.wait_synced(), 0);
    for i in 0..10 {
        assert_eq!(read(rig.share.join(format!("f{i}"))).as_deref(), Some(""), "{i}");
    }
}

/// Whoever closes the file last may be faster than the one before.
#[test]
fn closed_twice_at_the_same_time() {
    if !fuse_available() {
        return;
    }
    let rig = Rig::new(Setup::default());
    for i in 0..20 {
        let (a, b) = (rig.mnt.join(format!("a{i}")), rig.mnt.join(format!("b{i}")));
        let mut f = File::create(&a).unwrap();
        f.write_all(b"new").unwrap();
        let other = f.try_clone().unwrap();
        let first = std::thread::spawn(move || drop(other));
        std::thread::sleep(Duration::from_millis(1));
        drop(f);
        // Fails if the upload is not queued.
        fs::hard_link(a, b).unwrap_or_else(|e| panic!("{i}: {e}"));
        first.join().unwrap();
    }
}

/// Programs like `tar` and `rsync -H` recognize the names of a file by its
/// inode number.
#[test]
fn names_of_a_file_have_the_same_inode_number() {
    if !fuse_available() {
        return;
    }
    let mut rig = Rig::new(Setup { files: &[("a", b"one"), ("c", b"two"), ("e", b"one")], ..Setup::default() });
    // Else it takes a while until the client notices that `a` has a second name.
    rig.go_offline();
    fs::create_dir(rig.share.join("d")).unwrap();
    fs::hard_link(rig.share.join("a"), rig.share.join("d/b")).unwrap();
    fs::hard_link(rig.share.join("c"), rig.share.join("d/c")).unwrap();
    rig.reconnect();
    let mnt = rig.mnt.clone();
    let inode = |name: &str| fs::metadata(mnt.join(name)).unwrap().ino();
    wait_for("the links are listed", || {
        ["a", "c", "d/b", "d/c"].iter().all(|n| fs::metadata(mnt.join(n)).is_ok_and(|m| m.nlink() == 2))
    });
    let check = || {
        assert_eq!((inode("a"), inode("c")), (inode("d/b"), inode("d/c")));
        let different: BTreeSet<u64> = ["a", "c", "d", "e"].map(inode).into();
        assert_eq!(different.len(), 4);
    };
    check();
    // However it is asked for, also while the file is open.
    let f = open_rw(&mnt.join("a"));
    assert_eq!(f.metadata().unwrap().ino(), inode("d/b"));
    check();
    let listed = |dir: &str, name: &str| {
        let mut entries = fs::read_dir(mnt.join(dir)).unwrap().map(Result::unwrap);
        entries.find(|e| e.file_name() == name).unwrap().ino()
    };
    assert_eq!((listed("", "a"), listed("d", "b")), (inode("a"), inode("a")));
    // From the first change on it is a file of its own.
    f.write_all_at(b"ONE", 0).unwrap();
    assert_ne!(f.metadata().unwrap().ino(), inode("d/b"));
    assert_ne!(inode("a"), inode("d/b"));
    drop(f);
    wait_for("the file is closed", || rig.status().is_some_and(|s| s["cache"]["open_files"] == 0));
    rig.wait_synced();
    assert_ne!(inode("a"), inode("d/b"));

    let copy = rig.root.join("copy");
    fs::create_dir(&copy).unwrap();
    run(Command::new("sh").arg("-c").arg("tar -C \"$0\" -cf - . | tar -C \"$1\" -xf -").arg(&mnt).arg(&copy));
    let copied = |name: &str| fs::metadata(copy.join(name)).unwrap();
    assert_eq!(copied("c").ino(), copied("d/c").ino());
    assert_eq!((copied("a").nlink(), copied("d/b").nlink(), copied("e").nlink()), (1, 1, 1));
    assert_eq!((read(copy.join("a")).as_deref(), read(copy.join("d/b")).as_deref()), (Some("ONE"), Some("one")));

    rig.go_offline();
    assert_eq!(inode("c"), inode("d/c"));
}
