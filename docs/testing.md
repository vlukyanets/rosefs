# Testing

`cargo test` runs everything; none of it needs root.

## Suites

- `crates/rosefs-client/tests/offline.rs` runs a real `rosefsd` and a FUSE mount: offline changes, replay on
  reconnect, every conflict policy, remount/crash with a queue, connection loss during an upload (TCP proxy),
  delta uploads, two clients, TLS trust and rotation, SSH (with an `sshd` of its own), mounting as root (user
  namespace). Without `/dev/fuse` + `fusermount3` these tests are skipped (they still show as `ok`);
  `ROSEFS_REQUIRE_FUSE=1` makes them fail instead.
- `random_offline_changes_are_replayed` compares the server with a local directory after random changes, also of
  FIFOs, extended attributes and a name that is not UTF-8. Try others with `ROSEFS_SEED=N` after changing
  anything about the journal, renames or removals.
- `random_changes_survive_lost_replies` does the same while the connection breaks at a random reply: what the
  server has done, but could not confirm, must neither be done twice nor conflict with itself.
- `random_writes_in_place` compares a mount with a local directory after random writes to files that are only partly
  cached, with crashes and without connection. Every fourth seed fetches whole files. After `close`, wait until
  the status says `open_files` 0 before you compare: RELEASE comes later.
- `crates/rosefs-server/tests/limits.rs` runs a real `rosefsd` against clients that ask for too much, are
  silent or do not read (no FUSE needed). It also covers withdrawn tokens, the log, and several server processes.
- `crates/rosefs-client/tests/trust.rs` tests that changes of `known_servers.toml` do not undo each other.
- `crates/rosefs-client/tests/hostile_server.rs` tests the client against a scripted server that breaks the
  rules.
- `wire_format_v1` (`rosefs-proto`) compares the encoding with `tests/wire-v1.txt`, see
  [protocol.md](protocol.md).

A single end-to-end test:

```sh
cargo test -p rosefs-client --test offline -- --exact random_offline_changes_are_replayed
```

CI (`.github/workflows/ci.yml`) runs all of it on a virtual machine of GitHub. To run the tests in a container, it needs

- `--init`, else processes that have ended stay as zombies;
- `/sys/fs/fuse/connections` of the host: without it the watchdog cannot abort a connection, and a killed client leaves
  tests hanging that nobody can kill;
- `mount --make-rshared /` first: a test that runs its server in a mount namespace of its own otherwise keeps the
  mounts of the others alive, and `unresponsive_server_does_not_delay_the_exit` fails.

## By hand

This works as an ordinary user if `/dev/fuse` and `fusermount3` exist. Keep `XDG_RUNTIME_DIR` short: paths of Unix
sockets are limited to 108 bytes. With a `server.toml` that exports a temporary directory, and a `client.toml`:

```sh
target/debug/rosefsd -c server.toml tls generate
target/debug/rosefsd -c server.toml token add --name me --share docs=rw   # prints the token
target/debug/rosefsd -c server.toml &
ln -s target/debug/rosefs mount.rosefs
./mount.rosefs rosefs://HOST/SHARE /mnt/x -o config=client.toml
target/debug/rosefs status
fusermount3 -u /mnt/x
pkill -x rosefsd      # never `pkill -f`: it matches the calling shell
```

## systemd units, in a VM

The units need root, automount units even the real one, which a container does not have. A VM works without privileges:

1. Export a Debian container with systemd, the debug binaries and `dist/`; make an ext4 image of it with `mke2fs -d`.
2. Boot it with the kernel of the host:

   ```sh
   qemu-system-x86_64 -accel kvm -nographic -kernel /boot/vmlinuz-… -drive file=disk.img,format=raw,if=virtio \
     -append "root=/dev/vda rw console=ttyS0"
   ```

Killing qemu is a power failure for the guest.

In a container `/` is a private mount, so rosefsd's own mount namespace keeps an unmounted share alive: run
`mount --make-rshared /` first, as systemd does on a real system.

## Power failures

Behaviour after a power loss was tested by killing VMs at random moments (client and server, ext4 and btrfs;
the other side runs on the host and knows what was acknowledged), which loses the guest's page cache, but not
what a disk without a working flush would lose. These tests are not part of the repository; the tests here
only simulate it (killing the client and destroying unsynced data).
