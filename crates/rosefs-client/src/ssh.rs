//! `encryption = "ssh"`: the system's `ssh` starts `rosefsd ssh-session` on the
//! server, whose standard input and output are the connection. So everything
//! that is set up for SSH (`ssh_config`, `known_hosts`, jump hosts, agents)
//! applies, and access to the files is that of the SSH user.

use std::{
    ffi::OsString,
    io,
    os::unix::ffi::{OsStrExt, OsStringExt},
    pin::Pin,
    process::Stdio,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    process::{Child, ChildStdin, ChildStdout, Command},
    task::JoinHandle,
};

use crate::{
    config::SshOptions,
    remote::{ConnectError, Target},
};

/// What serves us. The SSH server passes it to the user's shell.
const COMMAND: [&str; 2] = ["rosefsd", "ssh-session"];
/// Longest part of what `ssh` prints that is kept.
const MAX_MESSAGES: usize = 16 << 10;

/// The connection. `ssh` ends when this is dropped; if we are killed it ends
/// because its standard input does.
pub struct Ssh {
    stdin: ChildStdin,
    stdout: ChildStdout,
    _process: Child,
}

impl AsyncRead for Ssh {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for Ssh {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// What `ssh` prints on its standard error.
pub struct Messages {
    text: Arc<Mutex<Vec<u8>>>,
    end: JoinHandle<()>,
}

impl Messages {
    /// Why connecting to `t` failed with `e`, if `ssh` knows more about it.
    pub async fn explain(self, t: &Target, e: io::Error) -> ConnectError {
        // `ssh` prints before it ends, but the process of a jump host may
        // keep the pipe open for longer.
        let _ = tokio::time::timeout(Duration::from_secs(1), self.end).await;
        let text = String::from_utf8_lossy(&self.text.lock().unwrap()).into_owned();
        explain(&text, &t.host, e)
    }
}

/// Start `ssh`. Whether it gets anywhere shows when the stream is used.
pub async fn connect(t: &Target) -> io::Result<(Ssh, Messages)> {
    let configured = Configured::ask(t).await;
    let mut process = Command::new("ssh")
        .args(arguments(&t.host, &t.ssh, t.connect_timeout, &configured))
        // Do not keep any mount busy.
        .current_dir("/")
        // Ctrl-C is for us: the last uploads still need the connection.
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => io::Error::new(e.kind(), "the program `ssh` was not found (install the OpenSSH client)"),
            _ => io::Error::new(e.kind(), format!("starting ssh: {e}")),
        })?;
    let pipes = (process.stdin.take(), process.stdout.take(), process.stderr.take());
    let (Some(stdin), Some(stdout), Some(mut stderr)) = pipes else {
        return Err(io::Error::other("ssh was started without pipes"));
    };
    let text = Arc::<Mutex<Vec<u8>>>::default();
    let kept = text.clone();
    let end = tokio::spawn(async move {
        let mut buf = [0; 1024];
        while let Ok(n @ 1..) = stderr.read(&mut buf).await {
            tracing::debug!("ssh: {}", printable(&String::from_utf8_lossy(&buf[..n])));
            let mut kept = kept.lock().unwrap();
            let room = MAX_MESSAGES - kept.len();
            kept.extend_from_slice(&buf[..n.min(room)]);
        }
    });
    Ok((Ssh { stdin, stdout, _process: process }, Messages { text, end }))
}

/// Settings of `ssh_config` for the server on which ours depend.
#[derive(Default)]
struct Configured {
    /// Only known host keys are accepted.
    strict: bool,
    /// Options, not known to every version of `ssh`, that keep it from being
    /// the stream of a connection.
    unusable: Vec<&'static str>,
}

impl Configured {
    /// Ask `ssh`. If it does not answer, connecting tells why.
    async fn ask(t: &Target) -> Self {
        let mut ssh = Command::new("ssh");
        ssh.arg("-G").args(destination(&t.host, &t.ssh)).current_dir("/").process_group(0);
        ssh.stdin(Stdio::null()).stderr(Stdio::null()).kill_on_drop(true);
        match tokio::time::timeout(t.connect_timeout, ssh.output()).await {
            Ok(Ok(out)) => Self::parse(&String::from_utf8_lossy(&out.stdout)),
            _ => Self::default(),
        }
    }

    /// `text`: what `ssh -G` prints.
    fn parse(text: &str) -> Self {
        let mut found = Self::default();
        for line in text.lines() {
            match line {
                "stricthostkeychecking yes" | "stricthostkeychecking true" => found.strict = true,
                "sessiontype none" | "sessiontype subsystem" => found.unusable.push("SessionType=default"),
                "stdinnull yes" => found.unusable.push("StdinNull=no"),
                "forkafterauthentication yes" => found.unusable.push("ForkAfterAuthentication=no"),
                _ => {}
            }
        }
        found
    }
}

fn arguments(host: &str, options: &SshOptions, connect_timeout: Duration, configured: &Configured) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["-T".into()];
    let mut set = |option: String| args.extend(["-o".into(), option.into()]);
    // There is nobody to answer questions.
    set("BatchMode=yes".into());
    if !configured.strict {
        // As `ssh` would ask at the first connection: a changed key is refused.
        set("StrictHostKeyChecking=accept-new".into());
    }
    configured.unusable.iter().for_each(|option| set(option.to_string()));
    set(format!("ConnectTimeout={}", connect_timeout.as_secs().max(1)));
    // End by itself if the server is gone and we are, too.
    set("ServerAliveInterval=15".into());
    // Neither share a connection that has other rights nor offer ours to others.
    set("ControlMaster=no".into());
    set("ControlPath=none".into());
    set("ForwardAgent=no".into());
    set("ForwardX11=no".into());
    // Meant for the user's own sessions.
    set("ClearAllForwardings=yes".into());
    set("RemoteCommand=none".into());
    set("LogLevel=ERROR".into());
    if options.key.is_some() {
        // Offering others first may end in "too many authentication failures".
        set("IdentitiesOnly=yes".into());
    }
    if let Some(key) = &options.key {
        // Not `-i`: that looks for a file with the %-sequences not replaced.
        let mut option = b"IdentityFile=\"".to_vec();
        for &b in key.as_os_str().as_bytes() {
            match b {
                b'%' => option.push(b'%'),
                b'"' | b'\\' => option.push(b'\\'),
                _ => {}
            }
            option.push(b);
        }
        option.push(b'"');
        args.extend(["-o".into(), OsString::from_vec(option)]);
    }
    args.extend(destination(host, options));
    args.extend(COMMAND.map(OsString::from));
    args
}

fn destination(host: &str, options: &SshOptions) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    if let Some(user) = &options.user {
        args.extend(["-l".into(), user.into()]);
    }
    if let Some(port) = options.port {
        args.extend(["-p".into(), port.to_string().into()]);
    }
    args.extend(["--".into(), host.into()]);
    args
}

fn printable(s: &str) -> String {
    s.trim_end().chars().filter(|&c| c == '\n' || !c.is_control()).collect()
}

/// `text`: what `ssh` printed when connecting to `host` failed with `e`.
fn explain(text: &str, host: &str, e: io::Error) -> ConnectError {
    let text = printable(text);
    let last = text.lines().last().unwrap_or("");
    if text.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") {
        return ConnectError::SshHostKey(format!(
            "the SSH host key of {host} has changed: somebody may be intercepting the connection. If the server really has a \
             new key, remove the old one with `ssh-keygen -R` as the user who mounts (with systemd: root)"
        ));
    }
    if text.contains("Host key verification failed") {
        let detail = text.lines().next().unwrap_or("");
        return ConnectError::SshHostKey(format!("the SSH host key of {host} is not accepted: {detail}"));
    }
    if text.contains("Permission denied") || text.contains("Too many authentication failures") {
        return ConnectError::SshLogin(format!("SSH login refused: {last}"));
    }
    let missing = |l: &str| l.contains("rosefsd") && (l.contains("not found") || l.to_lowercase().contains("unknown command"));
    let message = if text.lines().any(missing) {
        format!("rosefsd is not installed on {host}, or not in the PATH of the SSH user ({last})")
    } else if text.contains("unrecognized subcommand") {
        format!("rosefsd on {host} is too old for connections through SSH")
    } else if !last.is_empty() {
        format!("ssh: {last}")
    } else if e.kind() == io::ErrorKind::InvalidData {
        format!("{e} (does the shell of the SSH user print something at the start?)")
    } else {
        return e.into();
    };
    io::Error::new(e.kind(), message).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(host: &str, options: SshOptions) -> String {
        let words = arguments(host, &options, Duration::from_secs(5), &Configured::default());
        words.iter().map(|w| w.to_str().unwrap()).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn arguments_of_ssh() {
        let all = words("nas", SshOptions { user: Some("me".into()), key: Some("/etc/100%/key".into()), port: Some(2222) });
        assert!(all.ends_with(" -- nas rosefsd ssh-session"), "{all}");
        for part in [
            "-T",
            "-o BatchMode=yes",
            "-o StrictHostKeyChecking=accept-new",
            "-o ConnectTimeout=5",
            // Of the user's configuration.
            "-o ClearAllForwardings=yes",
            "-o RemoteCommand=none",
            "-l me",
            "-p 2222",
            // `ssh` replaces %-sequences in the name.
            "-o IdentityFile=\"/etc/100%%/key\"",
            "-o IdentitiesOnly=yes",
        ] {
            assert!(all.contains(&format!("{part} ")), "{part} is not in {all}");
        }
        // What is not set is left to the configuration of ssh.
        let few = words("nas", SshOptions::default());
        for part in [" -l ", " -p ", "IdentityFile", "IdentitiesOnly"] {
            assert!(!few.contains(part), "{few}");
        }
    }

    #[test]
    fn configuration_of_ssh_is_respected() {
        let with = |text: &str| {
            let configured = Configured::parse(text);
            let words = arguments("nas", &SshOptions::default(), Duration::from_secs(5), &configured);
            words.iter().map(|w| w.to_str().unwrap()).collect::<Vec<_>>().join(" ")
        };
        assert!(!with("user me\nstricthostkeychecking true\n").contains("StrictHostKeyChecking"));
        assert!(with("stricthostkeychecking ask\n").contains("StrictHostKeyChecking=accept-new"));
        // Older versions of `ssh` do not know these: only set if they are needed.
        assert!(!with("sessiontype default\nstdinnull no\n").contains("SessionType"));
        let all = with("sessiontype none\nstdinnull yes\nforkafterauthentication yes\n");
        for option in ["SessionType=default", "StdinNull=no", "ForkAfterAuthentication=no"] {
            assert!(all.contains(&format!("-o {option} ")), "{all}");
        }
    }

    /// Messages of OpenSSH 10.6 with `LogLevel=ERROR`, and of shells.
    #[test]
    fn failures_are_explained() {
        let explain = |text: &str| explain(text, "nas", io::Error::new(io::ErrorKind::UnexpectedEof, "closed"));
        let changed = "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\n\
                       IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\r\n\
                       Host key for [nas]:22922 has changed and you have requested strict checking.\r\n\
                       Host key verification failed.\r\n";
        match explain(changed) {
            ConnectError::SshHostKey(m) => assert!(m.contains("has changed") && m.contains("ssh-keygen -R"), "{m}"),
            e => panic!("{e:?}"),
        }
        let revoked = "Host key for nas is revoked.\r\nHost key verification failed.\r\n";
        match explain(revoked) {
            ConnectError::SshHostKey(m) => assert!(m.contains("is revoked"), "{m}"),
            e => panic!("{e:?}"),
        }
        match explain("me@nas: Permission denied (publickey).\r\n") {
            ConnectError::SshLogin(m) => assert!(m.contains("me@nas: Permission denied (publickey)."), "{m}"),
            e => panic!("{e:?}"),
        }
        let network = |text: &str| match explain(text) {
            ConnectError::Network(e) => e.to_string(),
            e => panic!("{e:?}"),
        };
        for missing in [
            "bash: line 1: rosefsd: command not found\n",
            "zsh:1: command not found: rosefsd\n",
            "sh: 1: rosefsd: not found\n",
            "fish: Unknown command: rosefsd\n",
        ] {
            let m = network(missing);
            assert!(m.contains("not installed"), "{m}");
        }
        // Of an older version.
        let m = network("error: unrecognized subcommand 'ssh-session'\n\nUsage: rosefsd [OPTIONS] [COMMAND]\n");
        assert!(m.contains("too old"), "{m}");
        let m = network("ssh: connect to host nas port 22: Connection \u{1b}[2Jrefused\r\n");
        assert!(m.contains("Connection [2Jrefused"), "{m:?}");
        assert_eq!(network(""), "closed");
        // Something else than rosefsd has answered.
        let e = super::explain("", "nas", io::Error::new(io::ErrorKind::InvalidData, "not a RoseFS server"));
        assert!(e.to_string().contains("shell"), "{e}");
    }
}
