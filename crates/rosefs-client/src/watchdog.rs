//! A small companion process that aborts the FUSE connection when the client
//! dies.
//!
//! Normally the kernel does that itself once `/dev/fuse` is closed. But a
//! thread that invalidates kernel caches may be waiting inside the kernel,
//! uninterruptibly, for a directory or page locked by some program's request.
//! If the client is killed then (SIGKILL, out of memory), that thread keeps
//! `/dev/fuse` open, the request is never answered, the lock is never released:
//! the mount and everyone using it hang forever. Only somebody else can
//! resolve this, by writing to the connection's `abort` file.
//!
//! The kernel tells us with the parent death signal, sent when the client's
//! main thread ends. Waiting for the process or the end of a pipe would not
//! work: the stuck thread delays both.

use std::{
    ffi::{CString, OsStr},
    fs::{self, OpenOptions},
    io::{self, Write},
    os::{fd::FromRawFd, unix::process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
};

/// `argv[0]` that makes `main` call [`run`].
pub const ARGV0: &str = "rosefs-watchdog";

const DEATH_SIGNAL: libc::c_int = libc::SIGUSR1;

/// Ends the companion process when dropped.
pub struct Watchdog(Child);

impl Watchdog {
    /// Watch the calling thread, which must be the main thread and stay alive
    /// as long as the FUSE `connection` (see `mount::connection_id`).
    pub fn start(connection: &str) -> io::Result<Watchdog> {
        // Opened now, not when needed: the number may be reused by another
        // mount, the open file refers to this connection only.
        let abort = OpenOptions::new().write(true).open(format!("/sys/fs/fuse/connections/{connection}/abort"))?;
        let parent = std::process::id();
        let mut cmd = Command::new("/proc/self/exe");
        cmd.arg0(ARGV0).current_dir("/").stdin(Stdio::from(abort)).stdout(Stdio::null());
        // SAFETY: only async-signal-safe calls in the forked child.
        unsafe {
            cmd.pre_exec(move || {
                // Nothing but SIGKILL ends it early, in particular not a
                // signal meant for the client that reaches the whole group.
                let mut all: libc::sigset_t = std::mem::zeroed();
                libc::sigfillset(&mut all);
                libc::signal(DEATH_SIGNAL, libc::SIG_DFL);
                if libc::sigprocmask(libc::SIG_SETMASK, &all, std::ptr::null_mut()) != 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, DEATH_SIGNAL) != 0
                {
                    return Err(io::Error::last_os_error());
                }
                // It may have died before that.
                if libc::getppid() as u32 != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        cmd.spawn().map(Watchdog)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Main function of the companion process.
pub fn run() -> std::process::ExitCode {
    // The client's files must not be kept open, above all not /dev/fuse.
    let fds: Vec<i32> = fs::read_dir("/proc/self/fd")
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    let name = CString::new(ARGV0).unwrap();
    // SAFETY: nothing in this process uses these descriptors.
    unsafe {
        for fd in fds.into_iter().filter(|fd| *fd > 2) {
            libc::close(fd);
        }
        libc::prctl(libc::PR_SET_NAME, name.as_ptr());
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, DEATH_SIGNAL);
        let mut signal = 0;
        if libc::sigwait(&set, &mut signal) != 0 {
            return std::process::ExitCode::FAILURE;
        }
    }
    // SAFETY: descriptor 0 is the abort file, used here only.
    let aborted = unsafe { fs::File::from_raw_fd(0) }.write_all(b"1");
    let _ = writeln!(io::stderr(), "rosefs: the client died, FUSE connection aborted ({aborted:?})");
    std::process::ExitCode::SUCCESS
}

/// Whether this process was started as the companion.
pub fn is_watchdog(argv0: &OsStr) -> bool {
    Path::new(argv0) == Path::new(ARGV0)
}
