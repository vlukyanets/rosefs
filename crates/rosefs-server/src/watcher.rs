//! Share change notifications: a recursive inotify watch per share, whose
//! events are debounced and broadcast to the sessions of that share (see
//! [`rosefs_proto::Notification`]). Changes by *any* actor are reported:
//! remote clients, local programs on the server, other services.
//!
//! Watches are added on directories opened through [`Share::locate`] and
//! registered via their `/proc/self/fd/N` magic link, so a symlink swapped
//! into the tree can never make the watcher observe (and leak names from) a
//! directory outside the share. A directory moved out of the share loses its
//! watches; one moved in is walked and watched.

use std::{
    collections::{BTreeSet, HashMap},
    ffi::OsStr,
    io,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    sync::Arc,
    time::{Duration, Instant},
};

use inotify::{EventMask, Inotify, WatchDescriptor, WatchMask};
use rosefs_proto::{FileKind, Notification, TMP_PREFIX, path};
use tokio::sync::broadcast;

use crate::share::Share;

/// Events are collected this long before being sent, so a burst of writes
/// becomes one notification.
const DEBOUNCE: Duration = Duration::from_millis(100);
/// More distinct paths than this in one batch are sent as `Overflow`.
const MAX_BATCH: usize = 4096;
/// And so are more bytes of paths than this: a frame must hold them.
const MAX_BATCH_BYTES: usize = 1 << 20;

/// Start watching `share`; returns the channel sessions subscribe to.
pub fn spawn(share: Arc<Share>) -> io::Result<broadcast::Sender<Notification>> {
    let mut w = Watcher::new(share)?;
    let (tx, _) = broadcast::channel(256);
    w.add_tree("");
    let sender = tx.clone();
    std::thread::Builder::new()
        .name(format!("watch-{}", w.share.name))
        .spawn(move || w.run(&sender))?;
    Ok(tx)
}

/// `spawn` without waiting for the walk through the share, during which
/// changes are missed: `Overflow` follows it.
pub fn spawn_in_background(share: Arc<Share>) -> io::Result<broadcast::Sender<Notification>> {
    let mut w = Watcher::new(share)?;
    let (tx, _) = broadcast::channel(256);
    let sender = tx.clone();
    std::thread::spawn(move || {
        w.add_tree("");
        let _ = sender.send(Notification::Overflow);
        w.run(&sender);
    });
    Ok(tx)
}

struct Watcher {
    share: Arc<Share>,
    inotify: Inotify,
    paths: HashMap<WatchDescriptor, String>,
    by_path: HashMap<String, WatchDescriptor>,
    /// The inotify watch limit was hit (warned once).
    full: bool,
}

fn mask() -> WatchMask {
    WatchMask::CREATE
        | WatchMask::DELETE
        | WatchMask::MODIFY
        | WatchMask::CLOSE_WRITE
        | WatchMask::ATTRIB
        | WatchMask::MOVED_FROM
        | WatchMask::MOVED_TO
        | WatchMask::ONLYDIR
        | WatchMask::EXCL_UNLINK
}

impl Watcher {
    fn new(share: Arc<Share>) -> io::Result<Watcher> {
        Ok(Watcher { share, inotify: Inotify::init()?, paths: HashMap::new(), by_path: HashMap::new(), full: false })
    }

    /// Events were lost, maybe also those of new or renamed directories.
    fn start_again(&mut self) {
        // The names known so far may belong to other directories by now.
        match Inotify::init() {
            Ok(new) => {
                self.inotify = new;
                self.paths.clear();
                self.by_path.clear();
            }
            Err(e) => tracing::warn!(share = %self.share.name, "cannot renew the watches: {e}"),
        }
        self.add_tree("");
    }

    fn run(mut self, tx: &broadcast::Sender<Notification>) {
        let mut buf = vec![0u8; 64 * 1024];
        let mut pending = BTreeSet::new();
        let mut overflow = false;
        let mut deadline: Option<Instant> = None;
        loop {
            let timeout = match deadline {
                Some(d) => d.saturating_duration_since(Instant::now()).as_millis() as libc::c_int,
                None => -1,
            };
            let mut pfd = libc::pollfd { fd: self.inotify.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            // SAFETY: one valid pollfd.
            let r = unsafe { libc::poll(&mut pfd, 1, timeout) };
            if r < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                tracing::error!(share = %self.share.name, "inotify poll failed: {}", io::Error::last_os_error());
                return;
            }
            if r > 0 {
                loop {
                    let events: Vec<(WatchDescriptor, EventMask, Option<String>)> = match self.inotify.read_events(&mut buf) {
                        Ok(evs) => evs.map(|e| (e.wd, e.mask, e.name.map(name_string))).collect(),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            tracing::error!(share = %self.share.name, "inotify read failed: {e}");
                            return;
                        }
                    };
                    for (wd, mask, name) in events {
                        if mask.contains(EventMask::Q_OVERFLOW) {
                            overflow = true;
                            continue;
                        }
                        if let Some(p) = self.handle(wd, mask, name) {
                            pending.insert(p);
                        }
                    }
                }
                if deadline.is_none() && (overflow || !pending.is_empty()) {
                    deadline = Some(Instant::now() + DEBOUNCE);
                }
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                deadline = None;
                if overflow || pending.len() > MAX_BATCH || pending.iter().map(String::len).sum::<usize>() > MAX_BATCH_BYTES {
                    self.start_again();
                    let _ = tx.send(Notification::Overflow);
                } else if !pending.is_empty() {
                    let _ = tx.send(Notification::Changed { paths: std::mem::take(&mut pending).into_iter().collect() });
                }
                pending.clear();
                overflow = false;
            }
        }
    }

    /// Apply one event to the watch set; returns the changed path to report.
    fn handle(&mut self, wd: WatchDescriptor, mask: EventMask, name: Option<String>) -> Option<String> {
        if mask.contains(EventMask::IGNORED) {
            if let Some(p) = self.paths.remove(&wd) {
                if self.by_path.get(&p) == Some(&wd) {
                    self.by_path.remove(&p);
                }
            }
            return None;
        }
        let dir = self.paths.get(&wd)?.clone();
        let name = name?;
        if name.starts_with(TMP_PREFIX) || !path::valid_name(&name) {
            return None;
        }
        let rel = path::join(&dir, &name);
        if mask.contains(EventMask::ISDIR) {
            if mask.intersects(EventMask::MOVED_FROM | EventMask::DELETE) {
                self.remove_tree(&rel);
            } else if mask.intersects(EventMask::CREATE | EventMask::MOVED_TO) {
                self.add_tree(&rel);
            }
        }
        Some(rel)
    }

    fn add_watch(&mut self, rel: &str) -> bool {
        let Ok(loc) = self.share.locate(rel) else { return false };
        let Ok(dir) = loc.open(libc::O_PATH | libc::O_DIRECTORY, 0) else { return false };
        // The magic link resolves to exactly the directory opened above.
        match self.inotify.watches().add(format!("/proc/self/fd/{}", dir.as_raw_fd()), mask()) {
            Ok(wd) => {
                if let Some(old) = self.by_path.insert(rel.to_string(), wd.clone()) {
                    // Which may have another name by now.
                    if old != wd && self.paths.get(&old).is_some_and(|p| p == rel) {
                        self.paths.remove(&old);
                    }
                }
                self.paths.insert(wd, rel.to_string());
                true
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOSPC) => {
                if !self.full {
                    self.full = true;
                    tracing::warn!(
                        share = %self.share.name,
                        "inotify watch limit reached; changes in some directories will only be seen after \
                         the clients' metadata TTL (raise fs.inotify.max_user_watches)"
                    );
                }
                false
            }
            Err(e) => {
                tracing::debug!(share = %self.share.name, dir = %rel, "cannot watch: {e}");
                false
            }
        }
    }

    /// Watch `rel` and every directory below it (paths are re-mapped if it
    /// was already watched, e.g. after a rename inside the share).
    fn add_tree(&mut self, rel: &str) {
        let mut stack = vec![rel.to_string()];
        while let Some(dir) = stack.pop() {
            if !self.add_watch(&dir) {
                continue;
            }
            if let Ok(entries) = self.share.read_dir(&dir) {
                stack.extend(entries.into_iter().filter(|e| e.attr.kind == FileKind::Dir).map(|e| path::join(&dir, &e.name)));
            }
        }
    }

    fn remove_tree(&mut self, rel: &str) {
        let gone: Vec<String> = self.by_path.keys().filter(|p| path::is_within(p, rel)).cloned().collect();
        for p in gone {
            if let Some(wd) = self.by_path.remove(&p) {
                self.paths.remove(&wd);
                let _ = self.inotify.watches().remove(wd);
            }
        }
    }
}

fn name_string(n: &OsStr) -> String {
    path::escape(n.as_bytes()).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recv(rx: &mut broadcast::Receiver<Notification>) -> Notification {
        let start = Instant::now();
        loop {
            match rx.try_recv() {
                Ok(n) => return n,
                Err(broadcast::error::TryRecvError::Empty) if start.elapsed() < Duration::from_secs(5) => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(e) => panic!("no notification: {e}"),
            }
        }
    }

    fn changed(rx: &mut broadcast::Receiver<Notification>) -> Vec<String> {
        match recv(rx) {
            Notification::Changed { paths } => paths,
            Notification::Overflow => panic!("overflow"),
        }
    }

    #[test]
    fn reports_changes_recursively() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let share = Arc::new(Share::new("t", dir.path(), false).unwrap());
        let tx = spawn(share).unwrap();
        let mut rx = tx.subscribe();

        std::fs::write(dir.path().join("a.txt"), b"x").unwrap();
        assert_eq!(changed(&mut rx), vec!["a.txt"]);

        std::fs::create_dir(dir.path().join("sub")).unwrap();
        assert_eq!(changed(&mut rx), vec!["sub"]);
        std::fs::write(dir.path().join("sub/b.txt"), b"y").unwrap();
        assert_eq!(changed(&mut rx), vec!["sub/b.txt"]);

        // Renamed directories keep being watched under their new name.
        std::fs::rename(dir.path().join("sub"), dir.path().join("moved")).unwrap();
        let mut p = changed(&mut rx);
        p.sort();
        assert_eq!(p, vec!["moved", "sub"]);
        std::fs::write(dir.path().join("moved/c.txt"), b"z").unwrap();
        assert_eq!(changed(&mut rx), vec!["moved/c.txt"]);

        // Moved out of the share: no longer watched.
        std::fs::rename(dir.path().join("moved"), outside.path().join("gone")).unwrap();
        assert_eq!(changed(&mut rx), vec!["moved"]);
        std::fs::write(outside.path().join("gone/secret"), b"s").unwrap();
        // Temp upload names are hidden.
        std::fs::write(dir.path().join(format!("{TMP_PREFIX}1.2")), b"t").unwrap();
        std::fs::write(dir.path().join("last"), b"l").unwrap();
        assert_eq!(changed(&mut rx), vec!["last"]);
    }

    /// Events that got lost may have been renames.
    #[test]
    fn renames_missed_by_an_overflow() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("a")).unwrap();
        let share = Arc::new(Share::new("t", dir.path(), false).unwrap());
        let mut w = Watcher::new(share).unwrap();
        w.add_tree("");
        std::fs::rename(dir.path().join("a"), dir.path().join("b")).unwrap();
        w.start_again();
        let (tx, mut rx) = broadcast::channel(16);
        std::thread::spawn(move || w.run(&tx));
        std::fs::create_dir(dir.path().join("a")).unwrap();
        assert_eq!(changed(&mut rx), vec!["a"]);
        std::fs::write(dir.path().join("b/f"), b"x").unwrap();
        assert_eq!(changed(&mut rx), vec!["b/f"]);
    }
}
