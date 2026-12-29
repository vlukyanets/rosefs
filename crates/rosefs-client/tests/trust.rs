//! `rosefs trust`: the list of trusted and revoked certificates.

use std::{fs, path::Path, process::Command};

fn trust(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rosefs"));
    c.arg("trust").args(args).arg("--config").arg(dir.join("client.toml"));
    c
}

fn configured(server: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let known = dir.path().join("known_servers.toml");
    fs::write(dir.path().join("client.toml"), format!("[defaults]\nknown_servers = {known:?}\n{server}")).unwrap();
    dir
}

/// A running client adds announced certificates to the list at any time. That
/// must not undo a revocation, nor may two commands undo each other.
#[test]
fn simultaneous_changes_are_all_kept() {
    let dir = configured("");
    let prints: Vec<_> = (0..24).map(|i| format!("sha256:{i:064x}")).collect();
    let running: Vec<_> = prints.iter().map(|f| trust(dir.path(), &["revoke", "nas", f]).spawn().unwrap()).collect();
    for mut c in running {
        assert!(c.wait().unwrap().success());
    }
    let list = fs::read_to_string(dir.path().join("known_servers.toml")).unwrap();
    let missing: Vec<_> = prints.iter().filter(|f| !list.contains(*f)).collect();
    assert!(missing.is_empty(), "{missing:?}");
}
