# Known gaps

What RoseFS does not do, or not well. Update this list when you close or find a gap.

## Not supported

- uid/gid are fixed per mount. ACLs therefore hold the *server's* numeric ids, whatever these mean on the client;
  the server enforces them only as far as they apply to the user `rosefsd` runs as.
- Extended attributes other than `user.*` and ACLs (`security.*`, `trusted.*`): `EOPNOTSUPP`.
- Device nodes are shown (as 0,0), but clients can neither create nor use them.
- FIFOs and sockets connect programs on the same machine only, as on NFS.
- Data at rest (server share, client cache) is not encrypted by design — only the transport.
- inotify needs one watch per server directory (`fs.inotify.max_user_watches`); beyond the limit those
  directories fall back to the metadata TTL.

## Behaviour that may surprise

- Hard links: writing to one name gives it a file of its own, the other names keep the old content (uploads
  replace files atomically).
- A second name that a file gets on the server is noticed for the first one after up to 30 s. Until then they have
  different inode numbers, and `tar` and `rsync -H` copy them as separate files. On the other hand, copies of a file in
  snapshots of the file system (same inode number and times) look like names of one file if it has several.
- `ls -l` asks the client for the extended attributes of each file (about 10 µs), as the kernel does not cache
  them. Before Linux 5.12 (no `FUSE_HANDLE_KILLPRIV_V2`) so does every `write` call.
- Opening a file for writing fetches all of it first if no more than `write_fetch_limit` (16 MiB) is missing. Larger
  files are changed in place, so a conflict leaves only the changed parts of our version, in `conflicts/` of the
  cache, whatever the conflict policy says. `write_fetch_limit = 0` avoids that.
- A write that failed may be read back for a moment.
- Closing a changed file waits for two disk syncs in turn (about 12 ms): data, then journal. Renaming an
  unsent file over another takes about 20 ms.
- Upload errors are no longer reported by `close()`; see `rosefs status` (last error).
- Truncating by name (`truncate(2)`, N > 0) drops the cached copy if the file is open, not cached completely
  or not the server's version.
- Blocks of a removed or replaced file that were not fetched before are gone for its open readers (`ESTALE`).

## Offline

- No hard links are created offline, or of files with queued changes: `EPERM`, as on file systems without them.
- Extended attributes that were never asked for are unknown offline (`EOPNOTSUPP`), unless the listing said that
  there are none. That includes directories just created online: they may have inherited an ACL.
- Versions kept in `conflicts/` have no ACLs, only `user.*`: the numeric ids are those of the server.
- What an older server does not know is lost if it was queued offline: FIFOs, sockets, extended attributes.
  Files whose names it refuses go to `conflicts/`.
- Offline, replacing something of the server by a new directory, FIFO or socket is replayed as removal +
  creation: the name is missing on the server for a moment. The same goes for new symlinks and all renames over
  something if the server does not know `Rename::replace`.
- Looking up an unknown name in a never listed directory says `ENOENT` offline.
- Symlink targets longer than 1024 bytes, or all if the server is older than `DirEntry::link`, are only known
  offline if they were read before.
- If the connection to an older server (without `Create::mtime`) breaks before it confirms the creation of a file,
  the empty file stays there and counts as somebody else's: there is a needless conflict copy.

## Crashes and power failures

- If the client *and* its watchdog are killed (e.g. SIGKILL to the whole cgroup) or fusectl is not mounted, a
  mount can still hang until `umount -f` (see [Watchdog](client.md#watchdog)).
- What was fetched in the last seconds (`SYNC_INTERVAL`) before the client is killed or the power fails is not
  available offline afterwards: it is fetched again.

How this was tested: see [testing.md](testing.md#power-failures).
