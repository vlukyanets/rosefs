# RoseFS

Remote filesystem for Linux/systemd that feels like a Windows network share: `rosefsd` exports directories
("shares"), clients mount them through FUSE (`rosefs`, `mount.rosefs`), also from systemd `.mount` and `.automount`
units. Clients keep working offline and send their changes later.

Rust (edition 2024), Cargo workspace: `crates/rosefs-proto` (wire protocol), `crates/rosefs-server`,
`crates/rosefs-client`. Example configuration, units and container files are in `dist/`.

## Commands

```sh
cargo build
cargo test                                               # everything, no root needed
cargo test -p rosefs-client --test offline -- NAME       # one end-to-end test (real rosefsd + FUSE)
cargo clippy --workspace --all-targets                   # must stay free of warnings
```

- Set `ROSEFS_REQUIRE_FUSE=1` when you test: without `/dev/fuse` and `fusermount3` the end-to-end tests are skipped,
  and still show as `ok`.
- After changing the queue, renames or removals, run `random_offline_changes_are_replayed` and
  `random_changes_survive_lost_replies` with several `ROSEFS_SEED=N`; after changing opening, writing or recovery
  `random_writes_in_place`.
- Stop a test server with `pkill -x rosefsd`. `pkill -f` also kills the calling shell.

## Read before you change

These documents say why the code is as it is. Most of it was learned from bugs that are hard to see in the code.

| Before you change | Read |
|---|---|
| Messages, login, encryption, compression, TLS trust, SSH | [docs/protocol.md](docs/protocol.md) |
| File access on the server, leases, uploads, limits, tokens, `rosefsd.service` | [docs/server.md](docs/server.md) |
| FUSE requests, locks, open files, transfers, mounting, watchdog | [docs/client.md](docs/client.md) |
| Upload queue, listings, renames and removals, conflicts | [docs/offline.md](docs/offline.md) |
| `state.bin`, `state.log`, data files, eviction, cache lock | [docs/cache.md](docs/cache.md) |
| Tests, or anything that needs a VM | [docs/testing.md](docs/testing.md) |
| Workflows, release archives, the AUR package | [docs/releasing.md](docs/releasing.md) |

[docs/architecture.md](docs/architecture.md) lists the modules and explains the settings;
[docs/known-gaps.md](docs/known-gaps.md) what does not work. Check it before you report or fix a "bug".

## Rules that must hold

**Data**
- Changes made on a client are never lost: not because of what the server says, not in a crash. What cannot be uploaded
  goes to `conflicts/` in the cache.
- One writer per file at a time, whether a client or a local program, on either side. Everybody else gets `EBUSY`.
- Uploads replace the target atomically, and only if it still is the version they are based on.

**Security**
- The server never passes a client's path to the kernel: every file operation goes through `Share::locate` and `Loc`.
- Tokens never go over the wire, whatever the transport. The server stores only their hashes.
- Whatever the other side sends may be hostile: limit sizes, check names and times, do not panic.
- `encryption = "ssh"` needs `ssh = true` on the server. That SSH works there is not enough.

**Compatibility**
- Protocol v1 only grows: never rename, remove or retype fields or variants. New fields get `#[serde(default)]`, new
  requests a feature. `tests/wire-v1.txt` is append-only.
- Bump `STATE_FORMAT` when `State`, `Entry` or `Delta` change, and keep reading the older formats.
- Record every change of `State` in `Cache::unsaved`, else it is lost at a restart.

**Locks in the client**
- Order: `RangeLocks` → `PathLocks` → `Inner::naming` → `Shared::cache`. No network request while holding the last two.

## Conventions

- Code, comments, docs and commit messages are in English.
- `anyhow` in binaries, typed errors (`FsError`, `RemoteError`) in library code.
- Configuration is TOML. Keep `dist/config/*.toml` in step with the config structs; tests parse them.
- Put the reasons for a design decision into the document for that topic, in the same change. Add to this file only
  what matters in every session, and keep it below 150 lines.
