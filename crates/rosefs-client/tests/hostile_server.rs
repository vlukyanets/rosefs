//! The client against a server that does not follow the rules. A server is
//! trusted with the contents of its shares, not with the client's other files.

use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

use rosefs_client::{
    config::Encryption,
    remote::{Remote, RemoteError, Target, UploadPlan},
};
use rosefs_proto::{
    Access, Attr, Auth, Challenge, ClientFrame, Compression, DirEntry, ErrorKind, FileKind, Hello, Limits, Request, Response,
    ServerFrame, ServerHello, Timestamp, UploadMode, Version, Welcome, auth,
    frame::{Codec, decode, encode, read_body, read_frame, write_frame},
    preamble::{self, Versions},
};

const TOKEN: &str = "rfs_test";

/// Serve one connection; `answer` decides what the client is told.
fn serve(mut s: TcpStream, answer: impl Fn(Request) -> Response) -> std::io::Result<()> {
    let mut transcript = auth::Transcript::new();
    let mut theirs = [0; preamble::CLIENT_LEN];
    s.read_exact(&mut theirs)?;
    let ours = preamble::encode_server(Some(1), Versions::OURS);
    s.write_all(&ours)?;
    transcript.add(&theirs);
    transcript.add(&ours);
    let hello = read_body(&mut s)?;
    decode::<Hello>(&hello)?;
    transcript.add(&hello);
    let challenge = encode(&Challenge::Token { nonce: auth::nonce(), encryption: None }, Codec::PLAIN)?;
    s.write_all(&challenge)?;
    transcript.add(&challenge[4..]);
    transcript.add(&[]); // no channel binding
    let transcript = transcript.finish();
    read_frame::<_, Auth>(&mut s)?;
    let welcome = Welcome {
        server_name: "evil".into(),
        software: String::new(),
        session_id: 1,
        access: Access::ReadWrite,
        lease_timeout_secs: 60,
        next_fingerprints: vec![],
        compression: Compression::Off,
        features: vec![],
        limits: Limits::default(),
        server_proof: auth::server_proof(&auth::stored_key(TOKEN), &transcript).to_vec(),
    };
    write_frame(&mut s, &ServerHello::Welcome(welcome), Codec::PLAIN)?;
    loop {
        let ClientFrame { id, req } = read_frame(&mut s)?;
        write_frame(&mut s, &ServerFrame::Response { id, resp: answer(req) }, Codec::PLAIN)?;
    }
}

/// A client connected to a server that answers with `answer`.
fn connect(answer: impl Fn(Request) -> Response + Send + 'static) -> Remote {
    connect_with(Duration::from_secs(5), answer)
}

fn connect_with(io_timeout: Duration, answer: impl Fn(Request) -> Response + Send + 'static) -> Remote {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address: SocketAddr = listener.local_addr().unwrap();
    std::thread::spawn(move || serve(listener.accept().unwrap().0, answer));
    let remote = Remote::new(Target {
        address: address.to_string(),
        host: "127.0.0.1".into(),
        share: "docs".into(),
        token: TOKEN.into(),
        encryption: Encryption::None,
        ssh: Default::default(),
        fingerprints: vec![],
        revoked_fingerprints: vec![],
        ca_file: None,
        known_servers: "/nonexistent".into(),
        accept_rotation: false,
        client_id: "id".into(),
        client_name: "test".into(),
        connect_timeout: Duration::from_secs(5),
        io_timeout,
        compression: false,
    });
    let conn = remote.connect().unwrap();
    remote.install(conn);
    remote
}

fn attr(kind: FileKind, size: u64) -> Attr {
    let t = Timestamp { secs: 1, nanos: 0 };
    Attr { kind, size, perm: 0o755, nlink: 1, atime: t, mtime: t, ctime: t, version: Version { ino: 1, size, mtime: t } }
}

fn listing(name: &str) -> Response {
    Response::Entries { entries: vec![DirEntry { name: name.into(), attr: attr(FileKind::Dir, 0), link: None, no_xattrs: false }], next: None }
}

#[test]
fn listing_with_a_path_as_name_is_refused() {
    for name in ["/etc", "../../x", "..", ".", "", "a/b", "nul\0"] {
        let remote = connect(move |_| listing(name));
        let result = remote.read_dir("");
        assert!(matches!(result, Err(RemoteError::Server(ErrorKind::Protocol, _))), "{name:?}: {result:?}");
    }
    let remote = connect(|_| listing("..fine"));
    assert_eq!(remote.read_dir("").unwrap()[0].name, "..fine");
    // Nothing above may have touched the file system.
    assert!(fs::metadata("/etc").is_ok());
}

/// Taken as they are, short answers would become zeros in the file, and long
/// ones would overwrite what is behind.
#[test]
fn answers_of_the_wrong_length_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f");
    for sent in [0, 99, 101, 200] {
        let remote = connect(move |_| Response::Data(vec![7; sent]));
        fs::write(&path, [1; 300]).unwrap();
        let file = fs::File::options().write(true).open(&path).unwrap();
        let version = attr(FileKind::File, 300).version;
        let result = remote.fetch("f", &[(100, 100)], version, &file);
        match sent {
            // Truncated while it was read.
            0..100 => assert!(matches!(result, Err(RemoteError::Conflict(_))), "{sent}: {result:?}"),
            _ => assert!(matches!(result, Err(RemoteError::Server(ErrorKind::Protocol, _))), "{sent}: {result:?}"),
        }
        assert_eq!(fs::read(&path).unwrap(), [1; 300], "{sent}");
    }
}

/// The server copies and syncs large files as part of a single request, which
/// takes its time on a slow disk.
#[test]
fn large_uploads_may_take_longer() {
    const SIZE: u64 = 50 << 20;
    let answer = |req| match req {
        Request::BeginUpload { .. } => {
            std::thread::sleep(Duration::from_secs(2));
            Response::Upload(1)
        }
        Request::CommitUpload { .. } => {
            std::thread::sleep(Duration::from_secs(2));
            Response::Attr(attr(FileKind::File, SIZE))
        }
        r => panic!("{r:?}"),
    };
    let remote = connect_with(Duration::from_secs(1), answer);
    let file = tempfile::tempfile().unwrap();
    file.set_len(SIZE).unwrap();
    let base = Some(attr(FileKind::File, SIZE).version);
    let plan = UploadPlan { mode: UploadMode::Patch { keep: SIZE }, ranges: vec![] };
    let result = remote.upload("f", base, None, 0o644, None, &file, SIZE, &plan, false);
    assert!(result.is_ok(), "{result:?}");
}

/// A listing comes in pages. It must neither go on forever nor take all memory.
#[test]
fn endless_listings_are_refused() {
    let page = |names: Vec<String>, next: Option<&str>| {
        let entries = names.into_iter().map(|name| DirEntry { name, attr: attr(FileKind::File, 0), link: None, no_xattrs: false }).collect();
        Response::Entries { entries, next: next.map(Into::into) }
    };
    let refused = |remote: Remote| {
        let result = remote.read_dir_within("", 1 << 20).map(|l| l.len());
        assert!(matches!(result, Err(RemoteError::Server(ErrorKind::Protocol, _))), "{result:?}");
    };
    refused(connect(move |_| page(vec![], Some("a"))));
    refused(connect(move |_| page(vec!["a".into()], Some("a"))));
    refused(connect(move |_| page(vec!["a".repeat(1 << 20)], None)));
    let next = std::sync::atomic::AtomicU32::new(0);
    refused(connect(move |_| {
        let n = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        page((0..100).map(|i| format!("{n:09}-{i:03}")).collect(), Some(&format!("{n:09}-099")))
    }));

    let remote = connect(move |req| match req {
        Request::ReadDir { cursor: None, .. } => page(vec!["a".into(), "b".into()], Some("b")),
        _ => page(vec!["c".into()], None),
    });
    assert_eq!(remote.read_dir_within("", 1 << 20).unwrap().len(), 3);
}
