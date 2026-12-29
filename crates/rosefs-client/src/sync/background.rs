//! The connection, notifications of the server, and the threads that look after
//! them.

use std::{fs::File, io, thread::JoinHandle, sync::{Arc, atomic::Ordering, mpsc}, time::{Duration, Instant}};

use rosefs_proto::Notification;

use crate::remote::ConnectError;
use super::{Shared, queue::process_queue};

/// Sync the fetched content of `path`, so that it may be saved as cached.
pub fn sync_content(shared: &Shared, path: &str) -> io::Result<()> {
    let (synced, file) = {
        let cache = shared.cache();
        let Some(synced) = cache.start_sync(path) else { return Ok(()) };
        (synced, File::open(cache.data_path(path))?)
    };
    file.sync_all()?;
    shared.cache().finish_sync(path, &file, synced);
    Ok(())
}

/// Sync everything fetched since the last time and save the state. What is
/// left at the `deadline` has to be fetched again after a restart.
pub fn sync_fetched(shared: &Shared, deadline: Option<Instant>) -> io::Result<()> {
    let paths = shared.cache().unsynced();
    for path in paths {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        if let Err(e) = sync_content(shared, &path) {
            tracing::warn!(path, "syncing cached data: {e}");
        }
    }
    shared.save()
}

/// Try to connect. Queued changes are applied by the uploader afterwards;
/// until then the paths they touch are served from the cache. Gives up after
/// `limit`.
pub fn try_connect(shared: &Shared, limit: Duration) -> Result<(), ConnectError> {
    let conn = shared.remote.connect_within(limit)?;
    if shared.shutdown.load(Ordering::SeqCst) {
        return Err(ConnectError::Network(io::Error::new(io::ErrorKind::Interrupted, "shutting down")));
    }
    let access = conn.welcome.access;
    let server = conn.welcome.server_name.clone();
    let notifications = conn.welcome.notifications();
    let compression = conn.welcome.compression;
    shared.remote.install(conn);
    {
        let mut cache = shared.cache();
        cache.set_access(access);
        // We may have missed changes (and notifications) while disconnected.
        cache.invalidate_all();
        let queued = cache.journal().len();
        if queued > 0 {
            tracing::info!(ops = queued, "uploading queued changes");
        }
    }
    if let Some(inv) = shared.invalidator.get() {
        inv.all();
    }
    shared.kick();
    tracing::info!(server, ?access, notifications, %compression, "connected to {}", shared.remote.target.address);
    Ok(())
}

fn handle_notification(shared: &Shared, n: Notification) {
    match n {
        Notification::Changed { paths } => {
            {
                let mut cache = shared.cache();
                paths.iter().for_each(|p| cache.note_notified(p));
            }
            tracing::trace!(?paths, "changed on the server");
            if let Some(inv) = shared.invalidator.get() {
                inv.changed(&paths);
            }
        }
        Notification::Overflow => {
            tracing::debug!("server change notifications overflowed; revalidating everything");
            shared.cache().invalidate_all();
            if let Some(inv) = shared.invalidator.get() {
                inv.all();
            }
        }
    }
}

/// How often fetched data is synced and saved. If the client is killed or the
/// power fails, what was fetched since then is fetched again.
const SYNC_INTERVAL: Duration = Duration::from_secs(5);

/// How often other unimportant changes are saved.
const SAVE_INTERVAL: Duration = Duration::from_secs(30);

/// Least time between logins that the SSH server refuses. OpenSSH blocks a
/// machine, for everybody on it, if more fail than one in 5 s.
const SSH_LOGIN_PAUSE: Duration = Duration::from_secs(30);

pub struct Background {
    threads: Vec<JoinHandle<()>>,
}

impl Background {
    pub fn join(self) {
        for t in self.threads {
            let _ = t.join();
        }
    }
}

/// How long to wait before the next attempt to connect after `e`.
fn reconnect_pause(shared: &Shared, e: &ConnectError) -> Duration {
    match e {
        ConnectError::SshLogin(_) => shared.reconnect.max(SSH_LOGIN_PAUSE),
        _ => shared.reconnect,
    }
}

/// Start the reconnect/keep-alive, uploader and notification threads. `failed`:
/// why the first attempt to connect has.
pub fn spawn_background(
    shared: Arc<Shared>,
    notifications: mpsc::Receiver<Notification>,
    failed: Option<ConnectError>,
) -> Background {
    let start = |name: &str, run: Box<dyn FnOnce(&Shared) + Send>| {
        let shared = shared.clone();
        std::thread::Builder::new().name(name.into()).spawn(move || run(&shared)).expect("starting a thread")
    };
    // Not joined: it may be waiting for a server that does not answer. After the
    // shutdown it changes nothing any more (see `try_connect`).
    start("rosefs-conn", Box::new(|s| keep_connected(s, failed)));
    let threads = vec![
        // On its own: a sync may take longer than a lease lasts without pings.
        start("rosefs-save", Box::new(save_regularly)),
        start("rosefs-upload", Box::new(upload_queued)),
        start("rosefs-notify", Box::new(|s| receive_notifications(s, notifications))),
    ];
    Background { threads }
}

/// Connect again whenever the connection is lost, and send pings while it is not.
fn keep_connected(s: &Shared, failed: Option<ConnectError>) {
    let mut last_ping = Instant::now();
    let mut last_err = String::new();
    let mut pause = failed.map_or(s.reconnect, |e| reconnect_pause(s, &e));
    while !s.shutdown.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(250));
        let online = s.remote.is_online();
        if !online && last_ping.elapsed() >= pause {
            last_ping = Instant::now();
            match try_connect(s, Duration::MAX) {
                Ok(()) => {
                    last_err.clear();
                    pause = s.reconnect;
                }
                Err(e) => {
                    pause = reconnect_pause(s, &e);
                    let msg = e.to_string();
                    if msg != last_err {
                        log_failed_reconnect(&e, &msg);
                        last_err = msg;
                    }
                }
            }
        } else if online && last_ping.elapsed() >= s.remote.ping_interval().min(s.reconnect * 4) {
            last_ping = Instant::now();
            let _ = s.remote.ping();
        }
    }
    s.queue_cv.notify_all();
}

fn log_failed_reconnect(e: &ConnectError, msg: &str) {
    match e {
        ConnectError::Rejected(..) | ConnectError::Impostor | ConnectError::SshHostKey(_) | ConnectError::SshLogin(_) => {
            tracing::error!("cannot reconnect: {msg}")
        }
        ConnectError::Network(_) => tracing::info!("server unreachable: {msg}"),
    }
}

/// Sync fetched data and save what is not important enough to be saved at once.
fn save_regularly(s: &Shared) {
    let (mut last_sync, mut last_save) = (Instant::now(), Instant::now());
    while !s.shutdown.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(250));
        if last_sync.elapsed() < SYNC_INTERVAL {
            continue;
        }
        if last_save.elapsed() >= SAVE_INTERVAL || !s.cache().unsynced().is_empty() {
            if let Err(e) = sync_fetched(s, None) {
                tracing::error!("saving cache state: {e}");
            }
            last_save = Instant::now();
        }
        last_sync = Instant::now();
    }
}

/// Upload whatever is queued.
fn upload_queued(s: &Shared) {
    while !s.shutdown.load(Ordering::SeqCst) {
        let paused = s.retry_at.lock().unwrap().is_some_and(|t| Instant::now() < t);
        let has_work = !s.cache().journal().is_empty();
        if has_work && !paused && s.remote.is_online() {
            if !process_queue(s) && !s.cache().journal().is_empty() {
                // Only postponed ops left (e.g. locked by another writer).
                *s.retry_at.lock().unwrap() = Some(Instant::now() + Duration::from_secs(2));
            }
            continue;
        }
        let cache = s.cache();
        let (cache, wait) = s.queue_cv.wait_timeout(cache, Duration::from_millis(500)).unwrap();
        let unsynced = cache.pending_sync().is_some();
        drop(cache);
        if wait.timed_out() && unsynced {
            if let Err(e) = s.save() {
                tracing::error!("saving cache state: {e}");
            }
        }
    }
}

fn receive_notifications(s: &Shared, notifications: mpsc::Receiver<Notification>) {
    while !s.shutdown.load(Ordering::SeqCst) {
        match notifications.recv_timeout(Duration::from_millis(500)) {
            Ok(n) => handle_notification(s, n),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}
