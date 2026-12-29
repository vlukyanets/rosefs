# Architecture

Three crates: `rosefs-proto` (what both sides must agree on), `rosefs-server` (`rosefsd`) and `rosefs-client`
(`rosefs`, also `mount.rosefs`). The client has a cache on disk and a queue of changes that it sends when it can.

| Topic | Document |
|---|---|
| Messages, login, encryption, TLS trust, SSH | [protocol.md](protocol.md) |
| Shares, leases, uploads, limits | [server.md](server.md) |
| FUSE requests, locks, mounting, watchdog | [client.md](client.md) |
| Upload queue, offline changes, conflicts | [offline.md](offline.md) |
| `state.bin`, `state.log`, crash safety | [cache.md](cache.md) |
| Test suites, manual and VM tests | [testing.md](testing.md) |
| Releases, AUR package | [releasing.md](releasing.md) |
| What does not work | [known-gaps.md](known-gaps.md) |

## Settings that shape everything

- **Token auth** (except through SSH): per-token, per-share access (`ro`/`rw`, `*` wildcard). The server stores only
  SHA-256 hashes (`tokens.toml`) and reloads the file when it changes. Tokens never cross the
  wire, not even without TLS: SCRAM-like challenge-response (`rosefs-proto/src/auth.rs`).
- **Single writer**: at most one actor writes a file at a time. An actor is a remote client
  or a local program (on the server *or* on a client). Violations return `EBUSY`.
- **Offline mode**: block cache, offline journal, replay on reconnect, conflict resolution. `write_fetch_limit` decides
  which files are fetched completely before they are changed.
- **TOML** configuration everywhere.
- **systemd** integration via `Type=rosefs` mount units and the `mount.rosefs` helper.
- **Transport** chosen by `encryption = "tls" | "token" | "none"`: TLS (certificates, pinned),
  token encryption (X25519 + AEAD keyed by the token, no certificates; `rosefs-proto/src/seal.rs`)
  or plain TCP. Client and server must be configured alike; a mismatch is refused.
  Clients may also use `encryption = "ssh"` if the server has `ssh = true`: the system's `ssh` starts
  `rosefsd ssh-session` there, no token, no other port, no preparation (`dist/ssh/README.md`).
  zstd compression is a separate, independent setting: the client asks (`compression = true`),
  the server decides per share what is compressed (`all` (default) | `metadata` | `off`).

## Modules

```
crates/rosefs-proto   wire protocol: version preamble (preamble.rs), token challenge-response (auth.rs),
                      token encryption (seal.rs), messages (msg.rs), framing + zstd (frame.rs),
                      path rules, names that are not UTF-8 (path.rs);
                      tests/wire-v1.txt = recorded v1 encoding
crates/rosefs-server  rosefsd
  main.rs    command line; listen.rs: the daemon's listeners; state.rs: what all connections share (`ServerState`)
  login.rs   from the first byte to a logged in client; session.rs: its connection (reading, answering, limits)
  requests.rs  what a logged in client may do (`Session::dispatch`): checks access and leases, then calls the share
  share.rs   file operations on a share; xattr.rs: extended attributes; leases.rs: single writer; locks.rs: flock + OFD locks (`FileLock`)
  config.rs, tokens.rs, tls.rs
  limits.rs  open files, connections; watcher.rs: recursive inotify -> change notifications
  ssh.rs     `rosefsd ssh-session`: serves one client over stdin/stdout, as the SSH user
crates/rosefs-client  lib + `rosefs` binary (also acts as mount.rosefs via argv[0])
  config.rs  client.toml + rosefs:// URL + mount options -> MountSpec
  remote/    mod.rs typed requests, connection.rs login + multiplexed connection (tokio), tls.rs `TrustVerifier`,
             transfer.rs file contents, error.rs
  ssh.rs     `encryption = "ssh"`: runs `ssh` as the stream of a connection, explains its errors
  flow.rs    how much file data is under way at once (follows the speed of the link)
  trust.rs   known_servers.toml: trusted / revoked certificate fingerprints per host:port
  blocks.rs  256 KiB block bitmaps (present / dirty blocks)
  cache/     on-disk cache. mod.rs entries and listings, entry.rs `Entry`, journal.rs the queue, sent.rs uploads with
             unknown outcome, persist.rs state.bin and what may be saved, data.rs sparse data/ mirror + conflicts/,
             written.rs written blocks of incomplete files, evict.rs
  lock.rs    lock of the cache directory: one client per cache, hand-over to the next one
  bin_format.rs  encoding of state.bin and state.log: that of bincode 1, byte for byte
  statelog.rs  state.log: changes since state.bin was written, append-only
  sync/      mod.rs `Shared` (what all threads share), queue.rs the uploader, objects.rs new symlinks, FIFOs, sockets,
             upload.rs delta write-back, conflict.rs policies, attributes.rs times, background.rs threads: reconnect/ping, saving, notifications; locks.rs
  fs/        fuser Filesystem. mod.rs requests, names.rs listing/creating/renaming/removing, content.rs opening, reading,
             writing, attributes.rs, xattrs.rs, handles.rs open files, inodes.rs, invalidate.rs kernel caches, pool.rs threads
  control.rs control socket: `rosefs status | sync | cache clear`
  mount.rs   foreground mount, daemonizing mount helper
  watchdog.rs  companion process: aborts the FUSE connection if the client dies
dist/config  example server.toml / client.toml (parsed by unit tests — keep them valid)
dist/systemd rosefsd.service, example .mount / .automount units
dist/ssh     how to use RoseFS through SSH
dist/docker  entrypoint + compose for the container image (Dockerfile at the root): exports /share read-only
```
