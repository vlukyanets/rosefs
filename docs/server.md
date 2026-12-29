# Server (rosefsd)

How `rosefsd` serves shares: access to files, the single writer, atomic uploads and limits.

## Access to files

- **Share isolation (security-critical, see `share.rs` docs)**: never pass a path string to the kernel.
  `Share::locate` walks from the share-root fd component by component with
  `openat(O_PATH|O_DIRECTORY|O_NOFOLLOW)`; operations use `*at()` calls on the parent fd with no-follow
  semantics. `..`/`.` are rejected by `normalize`. The server never follows symlinks (clients resolve them).
- This also removes check-then-use races.
- Keep the escape tests in `share.rs` passing; any new fs operation must go through `Loc`.
- **Version** (`ino`, `size`, `mtime`) identifies file content; ctime is excluded on purpose so rename/chmod
  do not invalidate caches or cause false conflicts.
- **Mode bits** from clients lose setuid/setgid (`client_mode`; rosefsd usually runs as root); a directory
  keeps the setgid bit the server's administrator set.
- **Special files** are never opened: a FIFO would block the thread, a device could do anything. Clients may
  create FIFOs and sockets, not devices, as the server usually runs as root.
- **Hard links** (`Share::link`) are made between two `Loc`s, so they cannot leave the share. Renaming one name of
  a file to another does nothing in Linux; `Share::rename` then removes the source, as clients expect.
- **Extended attributes** (`xattr.rs`): only what `is_shared_xattr` allows, `user.*` and the ACLs. `security.*`
  (capabilities!) and `trusted.*` must stay out of a client's reach. They are read together with the `ctime`
  they belong to, and `DirEntry::no_xattrs` saves a client from asking for each file.
- **Reads** may carry `expect: Version`; the server checks it on the same fd it reads from, so blocks of
  different versions are never mixed in a client cache.

## Single writer: leases

- **Leases** (`leases.rs`): exclusive per file and session, held together with `flock` + OFD lock on the
  server file, released on disconnect or after `lease_timeout_secs` without pings.
- A session may remove a file it holds the lease on: its own lock is told from a local program's by
  `LeaseManager::holds_lock` (same session, path and inode); the lease ends with the file.
- A commit replaces the file, so it locks the new one before the rename and gives that lock to the lease
  (`replace_lock`): there is no moment without a lock.
- Acquiring fails if the directory does not let us replace files (`check_replaceable`), not only the commit,
  when the program has long been told that all is well. That includes sticky directories (like `/tmp`), where
  only the owner of the file or of the directory, or a process with `CAP_FOWNER`, may do that.
- Who creates a file with a mode like 0444 may still write it: `Session::created` keeps it open for the lease.
- A rename that may replace its target follows the same rules for the target (`EBUSY` if in use). The client
  answers a rename of *unsent* content over a file itself: it succeeds, the upload waits until the file is
  free.

## Uploads

- **Uploads are atomic**: temp file next to the target, `CommitUpload` sets the final size, checks the base
  version (optimistic concurrency), then `rename`, then syncs the directory: the client forgets its change
  once answered.
- The new file gets the extended attributes and the ACL of the one it replaces, at the last moment
  (`xattr::copy` under `Share::changing`), then its mode. If that fails the content still counts.
- Other changes of names (remove, rename, mkdir) are not synced, it would cost 6-9 ms each: a power loss of
  the server may undo the last ones, contents are not lost.
- Conflicts return `Response::Conflict`. `UploadMode::Patch{keep}` (delta upload) starts the temp file as a
  copy of the first `keep` bytes of the current file (`copy_file_range`), only if it is the base version.
- Temp names are unique per process and upload (`upload_tmp_name`: sessions share directories) and the files
  are `flock`ed while in use; `remove_stale_uploads` deletes a crashed daemon's at startup.
- Everything that depends on a file's current version (commit, `Rename::replace`, `Unlink::base`,
  `SetAttr::expect`) checks and changes it under `Share::changing`, which is never held while syncing: a
  commit therefore checks twice. A local program on the server can still get in between.
- Before it replaces the target a commit looks the directory up again: one that was moved (maybe out of the
  share) since the upload began is `Stale`. Dropping an `UploadFile` removes its temp file.

## What a client may take

- **What a client can take from the server** (`limits.rs`; numbers there and in `session.rs`):
  - Before the login: frames of at most `MAX_HANDSHAKE_FRAME` (16 KiB) and never compressed, 10 s each for the
    TLS and the RoseFS handshake, a limited number of such connections in all and per machine (IPv6: per /64).
    What is over the limit is closed at once.
  - Open files: the daemon raises its soft limit to the hard one and divides it: connections (also
    `max_connections`), leases, uploads and a rest for running requests. Leases and uploads are counted
    separately because leases of closed files end only after an upload. Refusals are `Busy`: the client waits
    up to 5 s to open a file (then `EBUSY`), leaves queued changes in the queue, and mounts offline.
  - Answers: at most `MAX_UNSENT` bytes per connection are prepared (`answer_size`; a new request with large
    answers belongs in there). A client that takes no byte for `lease_timeout_secs` is dropped
    (`write_steadily`); a slow one is not. When reading or writing ends, the other side is ended too.
  - What clients say about themselves goes through `printable` before it is logged or shown to others.
  - Copying the base of a patch upload keeps holes and ends with the session (`copy_prefix`).
  - A request without file contents has at most `MAX_REQUEST` (256 KiB), a path `path::MAX_PATH_LEN` (64 KiB).
  - Every open of a client's path needs `O_NONBLOCK` and a check of the file type: a FIFO blocks a thread
    forever.

## Tokens

- **Tokens change while the server runs** (`tokens.rs`): every session looks every 2 s whether its token still
  grants exactly the access it was given (`still_grants`), else it ends; the client reconnects and gets what
  is right now. It looks twice, 1 s apart: editors empty a file before they write it. While `tokens.toml` is
  unreadable nobody can log in (`Busy`: clients wait), sessions go on. `rosefsd token` holds a `flock` on the
  directory while it changes the file, whose owner and mode are kept.

## Change notifications

- **Change notifications** (`watcher.rs`): one recursive inotify watch set per share, added via
  `/proc/self/fd/N` of dirs opened through `Share::locate` (never a path walk), 100 ms debounce, broadcast to
  the share's sessions; queue overflow / >4096 paths / >1 MiB of paths → `Notification::Overflow`.
- After a queue overflow all watches are set anew (`start_again`): events of new or renamed directories may be
  lost.
- An answer that does not fit into a frame becomes an error (`encode_frame`), it does not end the session.
- Changes by every actor are reported, including local programs on the server.

## Listening and the systemd unit

- **Listening** on `0.0.0.0:P` and `[::]:P` together needs `IPV6_V6ONLY` (`bind_all` in the server's
  `listen.rs`); `[::]` alone still accepts IPv4.
- **rosefsd.service** is sandboxed: new system calls, capabilities or socket types may need to be allowed
  there. Test changes in a VM as root (files of other owners, setgid directories, ports below 1024).
  `RestrictSUIDSGID=` would break chmod of setgid directories, `ProcSubset=pid` reading the host name.
