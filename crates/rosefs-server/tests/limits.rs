//! What clients can take from the server: a real `rosefsd` and clients that
//! ask for too much, are silent or do not read.

use std::{
    fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU8, Ordering},
    time::{Duration, Instant},
};

use rosefs_proto::{
    Auth, Challenge, ClientFrame, ErrorKind, Hello, Request, Response, ServerFrame, ServerHello, Timestamp, UploadMode, auth,
    frame::{Codec, FLAG_PAD, FLAG_ZSTD, decode, encode, read_body, read_frame, write_frame},
    preamble::{self, Versions},
};

struct Server {
    dir: tempfile::TempDir,
    address: SocketAddr,
    token: String,
    process: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        if std::thread::panicking() {
            let log = self.log();
            eprintln!("log of the server:\n{}", log.chars().take(10_000).collect::<String>());
        }
    }
}

#[track_caller]
fn wait_for(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

impl Server {
    /// `max_files`: how many files the daemon may have open.
    fn start(encryption: &str, max_files: u64, settings: &str) -> Server {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().display();
        fs::create_dir(dir.path().join("share")).unwrap();
        // Of its own, or another test could take the port before the server does.
        static NEXT: AtomicU8 = AtomicU8::new(1);
        let pid = std::process::id();
        let ip = [127, 1 + ((pid >> 8) % 254) as u8, pid as u8, NEXT.fetch_add(1, Ordering::Relaxed)];
        let address = TcpListener::bind(SocketAddr::from((ip, 0))).unwrap().local_addr().unwrap();
        fs::write(
            dir.path().join("server.toml"),
            format!(
                "[server]\nlisten = [\"{address}\"]\ntokens_file = \"{d}/tokens.toml\"\nencryption = \"{encryption}\"\n{settings}\n\
                 [tls]\ncert = \"{d}/s.crt\"\nkey = \"{d}/s.key\"\nnext_cert = \"{d}/n.crt\"\nnext_key = \"{d}/n.key\"\n\
                 [share.docs]\npath = \"{d}/share\"\n"
            ),
        )
        .unwrap();
        let command = |args: &[&str]| {
            let mut c = Command::new(env!("CARGO_BIN_EXE_rosefsd"));
            c.arg("-c").arg(dir.path().join("server.toml")).args(args);
            c
        };
        let out = command(&["token", "add", "--name", "t", "--share", "docs=rw"]).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let token = String::from_utf8(out.stdout).unwrap().trim().to_string();
        if encryption == "tls" {
            assert!(command(&["tls", "generate"]).stderr(Stdio::null()).status().unwrap().success());
        }
        let mut serve = command(&["serve"]);
        serve.stderr(fs::File::create(dir.path().join("log")).unwrap());
        // SAFETY: only an async-signal-safe system call.
        unsafe {
            serve.pre_exec(move || {
                let limit = libc::rlimit { rlim_cur: max_files, rlim_max: max_files };
                match libc::setrlimit(libc::RLIMIT_NOFILE, &limit) {
                    0 => Ok(()),
                    _ => Err(io::Error::last_os_error()),
                }
            })
        };
        let server = Server { process: serve.spawn().unwrap(), address, token, dir };
        wait_for("the server listens", Duration::from_secs(10), || TcpStream::connect(address).is_ok());
        server
    }

    fn admin(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rosefsd"));
        c.arg("-c").arg(self.dir.path().join("server.toml")).args(args).stdout(Stdio::null()).stderr(Stdio::null());
        c
    }

    fn tokens(&self) -> PathBuf {
        self.dir.path().join("tokens.toml")
    }

    fn share(&self) -> PathBuf {
        self.dir.path().join("share")
    }

    fn open_files(&self) -> usize {
        fs::read_dir(format!("/proc/{}/fd", self.process.id())).unwrap().count()
    }

    /// Most memory it has ever used, in MiB.
    fn peak_memory(&self) -> u64 {
        let status = fs::read_to_string(format!("/proc/{}/status", self.process.id())).unwrap();
        let line = status.lines().find(|l| l.starts_with("VmHWM")).unwrap();
        line.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.path().join("log")).unwrap()
    }

    fn login(&self) -> io::Result<Client> {
        Client::login(self.connect("127.0.0.1"), &self.token)
    }

    /// Connect from the given local address.
    fn connect(&self, from: &str) -> TcpStream {
        let rt = tokio::runtime::Builder::new_current_thread().enable_io().build().unwrap();
        let s = rt.block_on(async {
            let socket = tokio::net::TcpSocket::new_v4().unwrap();
            socket.bind(SocketAddr::new(from.parse().unwrap(), 0)).unwrap();
            socket.connect(self.address).await.unwrap().into_std().unwrap()
        });
        s.set_nonblocking(false).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        s
    }
}

/// A logged in client (`encryption = "none"`).
struct Client {
    stream: TcpStream,
    next_id: u64,
}

fn hello() -> Hello {
    Hello {
        share: "docs".into(),
        client_id: "id".into(),
        client_name: "test".into(),
        software: String::new(),
        compression: false,
        features: vec![],
        nonce: auth::nonce(),
        encryption: None,
    }
}

/// Send the preamble and `hello` (a frame) and read the answer.
fn greet(s: &mut TcpStream, hello: &[u8], transcript: &mut auth::Transcript) -> io::Result<Challenge> {
    let ours = preamble::encode_client(Versions::OURS);
    s.write_all(&ours)?;
    let mut theirs = [0; preamble::SERVER_LEN];
    s.read_exact(&mut theirs)?;
    s.write_all(hello)?;
    let challenge = read_body(s)?;
    for part in [&ours[..], &theirs, &hello[4..], &challenge, &[]] {
        transcript.add(part);
    }
    decode(&challenge)
}

impl Client {
    fn login(stream: TcpStream, token: &str) -> io::Result<Client> {
        Self::login_with(stream, token, hello())
    }

    fn login_with(mut stream: TcpStream, token: &str, hello: Hello) -> io::Result<Client> {
        let mut transcript = auth::Transcript::new();
        greet(&mut stream, &encode(&hello, Codec::PLAIN)?, &mut transcript)?;
        let proof = auth::client_proof(token, &transcript.finish());
        write_frame(&mut stream, &Auth::Token { proof }, Codec::PLAIN)?;
        match read_frame(&mut stream)? {
            ServerHello::Welcome(_) => Ok(Client { stream, next_id: 1 }),
            ServerHello::Rejected { kind, message } => Err(io::Error::other(format!("{kind:?}: {message}"))),
        }
    }

    fn send(&mut self, req: Request) -> io::Result<()> {
        let id = self.next_id;
        self.next_id += 1;
        write_frame(&mut self.stream, &ClientFrame { id, req }, Codec::PLAIN)
    }

    fn call(&mut self, req: Request) -> io::Result<Response> {
        self.send(req)?;
        match read_frame(&mut self.stream)? {
            ServerFrame::Response { resp, .. } => Ok(resp),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn begin_upload(&mut self, path: String) -> Response {
        self.call(Request::BeginUpload { path, base: None, lease: None, perm: 0o644, mode: UploadMode::Full }).unwrap()
    }
}

fn is_busy(r: &Response) -> bool {
    matches!(r, Response::Error { kind: ErrorKind::Busy, .. })
}

/// Nothing sent before the login may take much memory: neither a few
/// compressed bytes that become a huge message nor a large one.
#[test]
fn oversized_hello_is_refused() {
    let server = Server::start("none", 1024, "");
    let bomb = Hello { features: vec![String::new(); 4 << 20], ..hello() };
    let bomb = encode(&bomb, Codec { compress: true, pad: false }).unwrap();
    assert!(bomb.len() < 2000, "{}", bomb.len());
    let long = encode(&Hello { client_name: "x".repeat(1 << 20), ..hello() }, Codec::PLAIN).unwrap();
    for frame in [bomb, long] {
        let answer = greet(&mut server.connect("127.0.0.1"), &frame, &mut auth::Transcript::new());
        assert!(answer.is_err(), "{answer:?}");
    }
    assert!(server.peak_memory() < 50, "{} MiB", server.peak_memory());
    // As long as anything sensible.
    let normal = Hello { client_name: "x".repeat(255), software: "y".repeat(255), ..hello() };
    greet(&mut server.connect("127.0.0.1"), &encode(&normal, Codec::PLAIN).unwrap(), &mut auth::Transcript::new()).unwrap();
    server.login().unwrap();
}

#[test]
fn silent_connection_is_closed_with_tls() {
    let server = Server::start("tls", 1024, "");
    let mut s = server.connect("127.0.0.1");
    let result = s.read(&mut [0; 16]);
    assert!(matches!(result, Ok(0)), "still open after 20 s: {result:?}");
}

/// Whoever opens connections without logging in may keep neither other
/// machines out nor, once these are gone, itself.
#[test]
fn connections_without_login_are_limited() {
    let server = Server::start("none", 256, "");
    let idle: Vec<_> = (0..300).map(|_| server.connect("127.0.0.1")).collect();
    let other = server.connect("127.0.0.2");
    other.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut other = Client::login(other, &server.token).unwrap();
    assert!(matches!(other.call(Request::Stat { path: String::new() }).unwrap(), Response::Attr(_)));
    assert!(server.open_files() < 200, "{}", server.open_files());
    drop(idle);
    wait_for("the same machine can log in again", Duration::from_secs(5), || server.login().is_ok());
}

#[test]
fn sessions_are_limited() {
    let server = Server::start("none", 1024, "max_connections = 3");
    let mut sessions: Vec<_> = (0..3).map(|_| server.login().unwrap()).collect();
    let refused = server.login().err().expect("a fourth session").to_string();
    assert!(refused.contains("Busy"), "{refused}");
    sessions.pop();
    wait_for("there is room for another session", Duration::from_secs(5), || server.login().is_ok());
}

/// Answers nobody reads must neither fill the memory nor last forever.
#[test]
fn client_that_does_not_read_is_dropped() {
    let server = Server::start("none", 1024, "lease_timeout_secs = 5\nmax_in_flight = 64");
    fs::write(server.share().join("big"), vec![7; 4 << 20]).unwrap();
    let before = server.open_files();
    let mut client = server.login().unwrap();
    client.begin_upload("unfinished".into());
    let read = |c: &mut Client| c.send(Request::Read { path: "big".into(), offset: 0, len: 4 << 20, expect: None });
    for _ in 0..190 {
        read(&mut client).unwrap();
    }
    std::thread::sleep(Duration::from_secs(2));
    assert!(server.peak_memory() < 150, "{} MiB", server.peak_memory());
    wait_for("the session is over", Duration::from_secs(15), || server.open_files() <= before);
    let left = fs::read_dir(server.share()).unwrap().count();
    assert_eq!(left, 1, "the temp file of the upload is removed");
}

/// A client may be slow, as long as it reads at all.
#[test]
fn slowly_reading_client_is_served() {
    let server = Server::start("none", 1024, "lease_timeout_secs = 5");
    fs::write(server.share().join("big"), vec![7; 4 << 20]).unwrap();
    let mut client = server.login().unwrap();
    const N: u64 = 12;
    for _ in 0..N {
        client.send(Request::Read { path: "big".into(), offset: 0, len: 4 << 20, expect: None }).unwrap();
    }
    let start = Instant::now();
    let mut buf = vec![0; 256 << 10];
    let mut left = N * (4 << 20);
    while left > 0 {
        let n = client.stream.read(&mut buf).expect("the server closed the connection");
        assert_ne!(n, 0, "closed after {:?} with {left} bytes left", start.elapsed());
        left = left.saturating_sub(n as u64);
        // Slower than the lease timeout for a single answer.
        std::thread::sleep(Duration::from_secs_f64(n as f64 / 5e6));
        if left % 8 == 0 {
            client.send(Request::Ping).unwrap();
        }
    }
    assert!(start.elapsed() > Duration::from_secs(8), "{:?}", start.elapsed());
}

/// Unfinished uploads and leases keep files open on the server. What one
/// client holds must not keep others from working.
#[test]
fn uploads_and_leases_are_limited() {
    let server = Server::start("none", 1024, "");
    for i in 0..1100 {
        fs::write(server.share().join(format!("f{i}")), "").unwrap();
    }
    let check = |greedy: &mut Client| {
        let mut victim = server.login().expect("another client can log in");
        let r = victim.call(Request::Stat { path: "f1".into() }).unwrap();
        assert!(matches!(r, Response::Attr(_)), "{r:?}");
        let r = greedy.call(Request::Stat { path: "f1".into() }).unwrap();
        assert!(matches!(r, Response::Attr(_)), "{r:?}");
    };

    let mut greedy = server.login().unwrap();
    let mut ids = Vec::new();
    let refused = (0..600).map(|i| greedy.begin_upload(format!("up{i}"))).find(|r| match r {
        Response::Upload(id) => {
            ids.push(*id);
            false
        }
        _ => true,
    });
    assert!(refused.as_ref().is_some_and(is_busy), "{refused:?}");
    assert!(ids.len() >= 32, "{}", ids.len());
    check(&mut greedy);
    // An upload that ends makes room for another one.
    greedy.call(Request::AbortUpload { upload: ids[0] }).unwrap();
    let r = greedy.begin_upload("again".into());
    assert!(matches!(r, Response::Upload(_)), "{r:?}");
    drop(greedy);

    let mut greedy = server.login().unwrap();
    let mut leases = Vec::new();
    let refused = (0..1100).map(|i| greedy.call(Request::AcquireLease { path: format!("f{i}") }).unwrap()).find(|r| match r {
        Response::Lease { lease, .. } => {
            leases.push(*lease);
            false
        }
        _ => true,
    });
    assert!(refused.as_ref().is_some_and(is_busy), "{refused:?}");
    check(&mut greedy);
    greedy.call(Request::ReleaseLease { lease: leases[0] }).unwrap();
    let r = greedy.call(Request::AcquireLease { path: "f0".into() }).unwrap();
    assert!(matches!(r, Response::Lease { .. }), "{r:?}");
}

/// Whether the server ends the session within a few seconds.
fn is_ended(client: &mut Client) -> bool {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if client.send(Request::Ping).is_err() || read_frame::<_, ServerFrame>(&mut client.stream).is_err() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

/// Withdrawing access takes effect on clients that are connected, too.
#[test]
fn withdrawn_access_ends_sessions() {
    std::thread::scope(|s| {
        for change in ["revoked", "expired", "read-only", "other share"] {
            s.spawn(move || {
                let server = Server::start("none", 1024, "");
                let mut client = server.login().unwrap();
                let edit = |from: &str, to: &str| {
                    let text = fs::read_to_string(server.tokens()).unwrap();
                    assert!(text.contains(from), "{text}");
                    fs::write(server.tokens(), text.replace(from, to)).unwrap();
                };
                match change {
                    "revoked" => assert!(server.admin(&["token", "revoke", "t"]).status().unwrap().success()),
                    "expired" => edit("created_at", "expires_at = 1000\ncreated_at"),
                    "read-only" => edit("\"rw\"", "\"ro\""),
                    _ => edit("docs", "music"),
                }
                assert!(is_ended(&mut client), "{change}: still served");
                assert_eq!(server.login().is_ok(), change == "read-only", "{change}");
            });
        }
    });
}

/// Another token's changes do not disturb anybody.
#[test]
fn sessions_survive_changes_of_other_tokens() {
    let server = Server::start("none", 1024, "");
    let mut client = server.login().unwrap();
    assert!(server.admin(&["token", "add", "--name", "other", "--share", "docs=ro"]).status().unwrap().success());
    assert!(server.admin(&["token", "revoke", "other"]).status().unwrap().success());
    assert!(!is_ended(&mut client));
}

/// Nobody knows what a damaged file was meant to say: it may have withdrawn
/// the token that is used now.
#[test]
fn damaged_token_file_admits_nobody() {
    let server = Server::start("none", 1024, "");
    let good = fs::read(server.tokens()).unwrap();
    let mut client = server.login().unwrap();
    fs::write(server.tokens(), "[[token]\nname = ").unwrap();
    let refused = server.login().err().expect("refused").to_string();
    assert!(refused.contains("Busy"), "{refused}");
    // Who is already there may stay until the mistake is corrected.
    assert!(!is_ended(&mut client));
    fs::write(server.tokens(), good).unwrap();
    server.login().unwrap();
}

/// Many editors empty the file before they write it.
#[test]
fn sessions_survive_a_token_file_being_written() {
    let server = Server::start("none", 1024, "");
    let good = fs::read(server.tokens()).unwrap();
    let mut client = server.login().unwrap();
    // The server looks 2 s after the login.
    std::thread::sleep(Duration::from_millis(1500));
    fs::write(server.tokens(), "").unwrap();
    std::thread::sleep(Duration::from_secs(1));
    fs::write(server.tokens(), good).unwrap();
    assert!(!is_ended(&mut client));
}

/// None of several commands at the same time undoes what another one did.
#[test]
fn token_commands_do_not_undo_each_other() {
    let server = Server::start("none", 1024, "");
    let names: Vec<_> = (0..24).map(|i| format!("token{i}")).collect();
    let running: Vec<_> = names.iter().map(|n| server.admin(&["token", "add", "--name", n, "--share", "docs=ro"]).spawn().unwrap()).collect();
    for mut c in running {
        assert!(c.wait().unwrap().success());
    }
    let text = fs::read_to_string(server.tokens()).unwrap();
    let missing: Vec<_> = names.iter().filter(|n| !text.contains(&format!("\"{n}\""))).collect();
    assert!(missing.is_empty(), "{missing:?}");
}

/// What a client says about itself is written to the log, even before it has
/// logged in. It must neither fill it nor add lines that look like ours.
#[test]
fn log_cannot_be_forged_or_flooded() {
    let server = Server::start("none", 1024, "");
    let text = format!("x\n2026-12-03 INFO forged\r\u{1b}[31m\u{202e}{}", "y".repeat(5000));
    for (token, share) in [("rfs_wrong", "docs"), ("rfs_wrong", text.as_str()), (&server.token, text.as_str()), (&server.token, "docs")] {
        let hello = Hello { share: share.into(), client_name: text.clone(), software: text.clone(), ..hello() };
        let login = Client::login_with(server.connect("127.0.0.1"), token, hello);
        assert_eq!(login.is_ok(), token == server.token && share == "docs");
    }
    wait_for("the session is over", Duration::from_secs(5), || server.log().contains("client disconnected"));
    let log = server.log();
    assert!(log.contains("forged"), "{log}");
    assert!(!log.lines().any(|l| l.starts_with("2026-12-03 INFO forged")), "{log}");
    assert!(!log.contains(['\u{1b}', '\r', '\u{202e}']), "{log:?}");
    assert!(log.lines().all(|l| l.len() < 2000), "{log}");
}

/// Many changes of files with long paths are not worth listing one by one, and
/// may be more than fits into a frame.
#[test]
fn many_long_changed_paths_are_an_overflow() {
    let server = Server::start("none", 1024, "");
    let dir = (0..15).fold(server.share(), |d, _| d.join("d".repeat(240)));
    fs::create_dir_all(&dir).unwrap();
    let hello = Hello { features: vec![rosefs_proto::features::NOTIFY.into()], ..hello() };
    let mut client = Client::login_with(server.connect("127.0.0.1"), &server.token, hello).unwrap();
    // The new directories.
    std::thread::sleep(Duration::from_secs(1));
    for i in 0..3000 {
        fs::write(dir.join(format!("f{i}")), "").unwrap();
    }
    loop {
        let body = read_body(&mut client.stream).unwrap();
        assert!(body.len() < 2 << 20, "{} bytes", body.len());
        if matches!(decode(&body).unwrap(), ServerFrame::Notify(rosefs_proto::Notification::Overflow)) {
            break;
        }
    }
}

/// The time of a file is part of its version: who sets it writes the file.
#[test]
fn time_of_a_file_in_use_is_not_changed_by_others() {
    let server = Server::start("none", 1024, "");
    fs::create_dir(server.share().join("d")).unwrap();
    fs::write(server.share().join("d/f"), "x").unwrap();
    let (mut a, mut b) = (server.login().unwrap(), server.login().unwrap());
    let r = a.call(Request::AcquireLease { path: "d/f".into() }).unwrap();
    assert!(matches!(r, Response::Lease { .. }), "{r:?}");
    let set = |path: &str, perm, mtime: Option<i64>| Request::SetAttr {
        path: path.into(),
        perm,
        atime: None,
        mtime: mtime.map(|secs| Timestamp { secs, nanos: 0 }),
        expect: None,
    };
    let r = b.call(set("d/f", Some(0o600), Some(1))).unwrap();
    assert!(matches!(r, Response::Error { kind: ErrorKind::Locked, .. }), "{r:?}");
    // Neither changes the version of the file.
    for req in [set("d/f", Some(0o600), None), set("d", None, Some(1))] {
        let r = b.call(req).unwrap();
        assert!(matches!(r, Response::Attr(_)), "{r:?}");
    }
    // Who holds the lease may.
    let r = a.call(set("d/f", None, Some(5))).unwrap();
    assert!(matches!(&r, Response::Attr(a) if a.mtime.secs == 5), "{r:?}");
}

/// Some numbers of nanoseconds even have a special meaning for the kernel.
#[test]
fn invalid_times_are_refused() {
    let server = Server::start("none", 1024, "");
    fs::write(server.share().join("f"), "x").unwrap();
    let mut client = server.login().unwrap();
    let invalid = |r: Response| assert!(matches!(r, Response::Error { kind: ErrorKind::InvalidArgument, .. }), "{r:?}");
    for (secs, nanos) in [(i64::MAX, 4_000_000_000), (0, 1_000_000_000), (0, libc::UTIME_NOW as u32), (0, libc::UTIME_OMIT as u32)] {
        let time = Some(Timestamp { secs, nanos });
        for (atime, mtime) in [(time, None), (None, time)] {
            invalid(client.call(Request::SetAttr { path: "f".into(), perm: None, atime, mtime, expect: None }).unwrap());
        }
        let begin = Request::BeginUpload { path: "new".into(), base: None, lease: None, perm: 0o644, mode: UploadMode::Full };
        let Response::Upload(upload) = client.call(begin).unwrap() else { panic!("no upload") };
        invalid(client.call(Request::CommitUpload { upload, size: 0, mtime: time, force: false }).unwrap());
    }
    let left: Vec<_> = fs::read_dir(server.share()).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(left, ["f"]);
}

/// `rosefsd ssh-session` as SSH starts it, and a connection to it.
fn ssh_session(server: &Server) -> (Child, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ours = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    ours.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let theirs = std::os::fd::OwnedFd::from(listener.accept().unwrap().0);
    let process = server
        .admin(&["ssh-session"])
        .stdin(theirs.try_clone().unwrap())
        .stdout(theirs)
        .env("HOME", server.dir.path().join("home"))
        .spawn()
        .unwrap();
    (process, ours)
}

fn ssh_login(server: &Server, share: &str) -> io::Result<(Child, Client)> {
    let (mut process, stream) = ssh_session(server);
    let hello = Hello { share: share.into(), compression: true, ..hello() };
    match Client::login_with(stream, auth::SSH_TOKEN, hello) {
        Ok(c) => Ok((process, c)),
        Err(e) => {
            // It does not wait for anything any more.
            process.wait().unwrap();
            Err(e)
        }
    }
}

/// That somebody can log in to the machine does not mean that RoseFS is meant
/// to be used that way.
#[test]
fn ssh_must_be_enabled() {
    let server = Server::start("none", 1024, "");
    let e = ssh_login(&server, "docs").err().unwrap().to_string();
    assert!(e.contains("ssh = true"), "{e}");
    // Neither does it work by accident.
    let config = server.dir.path().join("server.toml");
    fs::write(&config, "[server\nssh = true").unwrap();
    let e = ssh_login(&server, "docs").err().unwrap().to_string();
    assert!(e.contains("server.toml"), "{e}");
    fs::remove_file(&config).unwrap();
    let e = ssh_login(&server, "docs").err().unwrap().to_string();
    assert!(e.contains("ssh = true"), "{e}");
    // The well-known token is good for nothing else.
    assert!(Client::login(server.connect("127.0.0.1"), auth::SSH_TOKEN).is_err());
}

#[test]
fn ssh_session_serves_the_users_files() {
    let server = Server::start("tls", 1024, "ssh = true");
    let d = server.dir.path();
    fs::create_dir_all(d.join("home/photos")).unwrap();
    fs::create_dir(d.join("home/docs")).unwrap();
    fs::write(d.join("home/photos/p"), "").unwrap();
    for i in 0..100 {
        fs::write(server.share().join(format!("a rather long file name {i}")), "").unwrap();
    }
    let config = d.join("server.toml");
    let text = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{text}[share.fixed]\npath = \"{}/share\"\nread_only = true\n", d.display())).unwrap();
    let names = |c: &mut Client| match c.call(Request::ReadDir { path: String::new(), cursor: None, limit: 1000 }).unwrap() {
        Response::Entries { entries, .. } => entries.into_iter().map(|e| e.name).collect::<Vec<_>>(),
        other => panic!("{other:?}"),
    };

    // The configured one, not the directory of that name in the home directory.
    let (mut process, mut client) = ssh_login(&server, "docs").unwrap();
    client.send(Request::ReadDir { path: String::new(), cursor: None, limit: 1000 }).unwrap();
    // SSH hides the content, but not the length.
    let frame = read_body(&mut client.stream).unwrap();
    assert_eq!(frame[0], FLAG_ZSTD | FLAG_PAD);
    assert_eq!(names(&mut client).len(), 100);
    assert!(matches!(client.begin_upload("new".into()), Response::Upload(_)));
    drop(client);
    wait_for("it ends with the connection", Duration::from_secs(5), || process.try_wait().unwrap().is_some());
    assert_eq!(fs::read_dir(server.share()).unwrap().count(), 100, "the unfinished upload is removed");

    let (_p, mut fixed) = ssh_login(&server, "fixed").unwrap();
    let r = fixed.call(Request::Mkdir { path: "d".into(), perm: 0o755 }).unwrap();
    assert!(matches!(r, Response::Error { kind: ErrorKind::ReadOnly, .. }), "{r:?}");

    let (_p, mut photos) = ssh_login(&server, "photos").unwrap();
    assert_eq!(names(&mut photos), ["p"]);
    let e = ssh_login(&server, "nothing").err().unwrap().to_string();
    assert!(e.contains("nothing"), "{e}");
}

/// Every SSH client has a server process of its own.
#[test]
fn single_writer_across_processes() {
    let server = Server::start("none", 1024, "ssh = true");
    fs::create_dir_all(server.share().join("a/b")).unwrap();
    fs::write(server.share().join("a/b/f"), "x").unwrap();
    let mut daemon = server.login().unwrap();
    let (_p, mut ssh) = ssh_login(&server, "docs").unwrap();
    let locked = |r: &Response| matches!(r, Response::Error { kind: ErrorKind::Locked, .. });
    let acquire = || Request::AcquireLease { path: "a/b/f".into() };
    let rename = |from: &str, to: &str| Request::Rename { from: from.into(), to: to.into(), noreplace: true, replace: None };

    for daemon_writes in [true, false] {
        let (writer, other) = if daemon_writes { (&mut daemon, &mut ssh) } else { (&mut ssh, &mut daemon) };
        let Response::Lease { lease, .. } = writer.call(acquire()).unwrap() else { panic!("no lease") };
        for req in [acquire(), rename("a/b/f", "g"), rename("a", "c"), rename("a/b", "c"), Request::Unlink { path: "a/b/f".into(), base: None }] {
            let r = other.call(req.clone()).unwrap();
            assert!(locked(&r), "{req:?}: {r:?}");
        }
        // Not a neighbour, and not the writer itself.
        assert!(matches!(other.call(Request::Mkdir { path: "n".into(), perm: 0o755 }).unwrap(), Response::Attr(_)));
        assert!(matches!(other.call(rename("n", "m")).unwrap(), Response::Attr(_)));
        assert!(matches!(writer.call(rename("a", "c")).unwrap(), Response::Attr(_)));
        assert!(matches!(writer.call(rename("c", "a")).unwrap(), Response::Attr(_)));
        assert!(matches!(writer.call(Request::ReleaseLease { lease }).unwrap(), Response::Ok));
        assert!(matches!(other.call(rename("a", "c")).unwrap(), Response::Attr(_)));
        assert!(matches!(other.call(rename("c", "a")).unwrap(), Response::Attr(_)));
        fs::remove_dir(server.share().join("m")).unwrap();
    }
}

fn chmod(path: impl AsRef<std::path::Path>, mode: u32) {
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
}

fn set_perm(path: &str, perm: u16) -> Request {
    Request::SetAttr { path: path.into(), perm: Some(perm), atime: None, mtime: None, expect: None }
}

/// Mode bits do not matter to root, but to a server that runs as somebody else.
#[test]
fn modes_without_rights_for_the_owner() {
    // SAFETY: always safe.
    if unsafe { libc::geteuid() } == 0 {
        return eprintln!("SKIPPED: root may do everything");
    }
    let server = Server::start("none", 1024, "ssh = true");
    let mut client = server.login().unwrap();
    let (_p, mut other) = ssh_login(&server, "docs").unwrap();
    let denied = |r: &Response| matches!(r, Response::Error { kind: ErrorKind::PermissionDenied, .. });
    let locked = |r: &Response| matches!(r, Response::Error { kind: ErrorKind::Locked, .. });
    let acquire = |path: &str| Request::AcquireLease { path: path.into() };

    // Who creates a file may write it, whatever its mode is.
    for (name, perm) in [("r", 0o444), ("none", 0)] {
        let r = client.call(Request::Create { path: name.into(), perm, exclusive: true, mtime: None }).unwrap();
        let Response::Attr(attr) = r else { panic!("{r:?}") };
        let r = client.call(acquire(name)).unwrap();
        let Response::Lease { lease, .. } = r else { panic!("{perm:o}: {r:?}") };
        let begin =
            Request::BeginUpload { path: name.into(), base: Some(attr.version), lease: Some(lease), perm, mode: UploadMode::Full };
        let r = client.call(begin).unwrap();
        let Response::Upload(upload) = r else { panic!("{r:?}") };
        let r = client.call(Request::CommitUpload { upload, size: 3, mtime: None, force: false }).unwrap();
        assert!(matches!(&r, Response::Attr(a) if a.size == 3 && a.perm == perm), "{r:?}");
        // Its own lease does not stand in the way of a session.
        let time = Some(Timestamp { secs: 5, nanos: 0 });
        let r = client.call(Request::SetAttr { path: name.into(), perm: None, atime: None, mtime: time, expect: None }).unwrap();
        assert!(matches!(r, Response::Attr(_)), "{r:?}");
        if perm != 0 {
            let r = other.call(Request::Unlink { path: name.into(), base: None }).unwrap();
            assert!(locked(&r), "{r:?}");
        }
        assert!(matches!(client.call(Request::ReleaseLease { lease }).unwrap(), Response::Ok));
        // But only who creates it.
        let r = client.call(acquire(name)).unwrap();
        assert!(denied(&r), "{r:?}");
    }

    // The mode can be corrected again.
    for perm in [0, 0o644] {
        let r = client.call(set_perm("none", perm)).unwrap();
        assert!(matches!(&r, Response::Attr(a) if a.perm == perm), "{r:?}");
    }
    let r = client.call(Request::Mkdir { path: "d".into(), perm: 0 }).unwrap();
    assert!(matches!(&r, Response::Attr(a) if a.perm == 0), "{r:?}");
    assert!(matches!(client.call(set_perm("d", 0o755)).unwrap(), Response::Attr(_)));

    // Uploads replace the file. Better to say at once that this will not work.
    fs::write(server.share().join("d/w"), "x").unwrap();
    chmod(server.share().join("d"), 0o555);
    let r = client.call(acquire("d/w")).unwrap();
    chmod(server.share().join("d"), 0o755);
    assert!(denied(&r), "{r:?}");
}

/// Links are never followed, not even to change a mode.
#[test]
fn mode_of_a_link_target_is_not_changed() {
    let server = Server::start("none", 1024, "");
    let target = server.dir.path().join("target");
    fs::write(&target, "").unwrap();
    chmod(&target, 0o600);
    std::os::unix::fs::symlink(&target, server.share().join("l")).unwrap();
    let r = server.login().unwrap().call(set_perm("l", 0o777)).unwrap();
    assert!(matches!(r, Response::Error { kind: ErrorKind::InvalidArgument, .. }), "{r:?}");
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&target).unwrap().permissions()) & 0o777, 0o600);
}

/// An upload replaces the file. The lock must not get lost with the old one.
#[test]
fn lease_outlives_uploads() {
    let server = Server::start("none", 1024, "ssh = true");
    fs::write(server.share().join("f"), "x").unwrap();
    let mut writer = server.login().unwrap();
    let acquire = || Request::AcquireLease { path: "f".into() };
    let Response::Lease { lease, attr } = writer.call(acquire()).unwrap() else { panic!("no lease") };
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        let others: Vec<_> = (0..2)
            .map(|_| {
                s.spawn(|| {
                    let (_p, mut other) = ssh_login(&server, "docs").unwrap();
                    while !done.load(Ordering::Relaxed) {
                        let r = other.call(acquire()).unwrap();
                        assert!(matches!(r, Response::Error { kind: ErrorKind::Locked, .. }), "a second writer: {r:?}");
                    }
                })
            })
            .collect();
        let mut base = Some(attr.version);
        let end = Instant::now() + Duration::from_secs(4);
        while Instant::now() < end && !others.iter().any(|t| t.is_finished()) {
            let begin = Request::BeginUpload { path: "f".into(), base, lease: Some(lease), perm: 0o644, mode: UploadMode::Full };
            let Response::Upload(upload) = writer.call(begin).unwrap() else { panic!("no upload") };
            let r = writer.call(Request::CommitUpload { upload, size: 1, mtime: None, force: false }).unwrap();
            let Response::Attr(attr) = r else { panic!("{r:?}") };
            base = Some(attr.version);
        }
        done.store(true, Ordering::Relaxed);
    });
    // Nothing is locked for longer than the lease.
    assert!(matches!(writer.call(Request::ReleaseLease { lease }).unwrap(), Response::Ok));
    assert!(matches!(server.login().unwrap().call(acquire()).unwrap(), Response::Lease { .. }));
}

/// A few bytes on the wire must not become much memory, nor must errors.
#[test]
fn huge_requests_are_refused() {
    let server = Server::start("none", 1024, "max_in_flight = 64");
    fs::write(server.share().join("big"), vec![7; 4 << 20]).unwrap();
    let mut client = server.login().unwrap();
    let r = client.call(Request::Stat { path: format!("{}/..", "\x01".repeat(60_000)) }).unwrap();
    assert!(matches!(&r, Response::Error { kind: ErrorKind::InvalidPath, message } if message.len() < 2000), "{r:?}");
    let send = |c: &mut Client, req| {
        c.next_id += 1;
        write_frame(&mut c.stream, &ClientFrame { id: c.next_id, req }, Codec { compress: true, pad: false })
    };
    // Answers that are not taken keep others waiting.
    for _ in 0..8 {
        send(&mut client, Request::Read { path: "big".into(), offset: 0, len: 4 << 20, expect: None }).unwrap();
    }
    for i in 0..40 {
        let path = format!("{}/..", "\x01".repeat(8 << 20));
        let req = if i % 2 == 0 { Request::Stat { path } } else { Request::Read { path, offset: 0, len: 4 << 20, expect: None } };
        send(&mut client, req).unwrap();
    }
    std::thread::sleep(Duration::from_secs(2));
    assert!(server.peak_memory() < 150, "{} MiB", server.peak_memory());
}

/// Keys and settings of the user are not for a key that may only use RoseFS.
#[test]
fn ssh_does_not_offer_hidden_directories() {
    let server = Server::start("none", 1024, "ssh = true");
    fs::create_dir_all(server.dir.path().join("home/.ssh")).unwrap();
    let e = ssh_login(&server, ".ssh").err().unwrap().to_string();
    assert!(e.contains(".ssh"), "{e}");
}

/// Like `slowly_reading_client_is_served`: standard output is no socket for the server.
#[test]
fn slowly_reading_ssh_client_is_served() {
    let server = Server::start("none", 1024, "ssh = true\nlease_timeout_secs = 5");
    fs::write(server.share().join("big"), vec![7; 4 << 20]).unwrap();
    let mut process = server.admin(&["ssh-session"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let (mut to, mut from) = (process.stdin.take().unwrap(), process.stdout.take().unwrap());
    // A pipe, as SSH uses it, holds little.
    let mut transcript = auth::Transcript::new();
    let ours = preamble::encode_client(Versions::OURS);
    let mut theirs = [0; preamble::SERVER_LEN];
    to.write_all(&ours).unwrap();
    from.read_exact(&mut theirs).unwrap();
    let hello = encode(&hello(), Codec::PLAIN).unwrap();
    to.write_all(&hello).unwrap();
    let challenge = read_body(&mut from).unwrap();
    for part in [&ours[..], &theirs, &hello[4..], &challenge, &[]] {
        transcript.add(part);
    }
    let proof = auth::client_proof(auth::SSH_TOKEN, &transcript.finish());
    write_frame(&mut to, &Auth::Token { proof }, Codec::PLAIN).unwrap();
    let ServerHello::Welcome(_) = read_frame(&mut from).unwrap() else { panic!("refused") };
    let req = Request::Read { path: "big".into(), offset: 0, len: 4 << 20, expect: None };
    write_frame(&mut to, &ClientFrame { id: 1, req }, Codec::PLAIN).unwrap();
    let mut buf = vec![0; 32 << 10];
    let (mut left, start) = (4 << 20, Instant::now());
    while left > 0 {
        let n = from.read(&mut buf).unwrap();
        assert_ne!(n, 0, "closed after {:?} with {left} bytes left", start.elapsed());
        left -= n.min(left);
        write_frame(&mut to, &ClientFrame { id: 2, req: Request::Ping }, Codec::PLAIN).unwrap();
        // Two megabytes take longer than the lease timeout.
        std::thread::sleep(Duration::from_secs_f64(n as f64 / 3.3e5));
    }
    assert!(start.elapsed() > Duration::from_secs(10), "{:?}", start.elapsed());
    drop(to);
    process.wait().unwrap();
}
