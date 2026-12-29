# Client (rosefs)

How the client serves FUSE requests, and how it mounts and unmounts. The upload queue is described in
[offline.md](offline.md), the files on disk in [cache.md](cache.md).

## Files and consistency

- **Client model**: close-to-open consistency, block cache (256 KiB blocks in a sparse data file,
  `Entry::present`). `open` revalidates; reads fetch missing blocks on demand (read-ahead for sequential
  reads).
- Opening for writing completes the file first (except `O_TRUNC`) if no more than `write_fetch_limit` is missing.
  Written blocks are tracked (`Entry::dirty_blocks`, `keep_limit` after truncation) for delta uploads.
- **Writing in place**: of larger files only the blocks are fetched that a write changes in part, and the one at
  the edge if the size changes (`write_blocks`, `resize_in_place`). Such a file stays incomplete
  (`Entry::is_incomplete`) until its upload is done, even if all blocks are here by then: what was fetched is not
  synced. Offline, what would need a missing block is `EIO` and changes nothing. Small files are still fetched
  completely, as only then there can be a complete conflict copy (see [offline.md](offline.md#conflicts)).
- Writes read ahead only if the two blocks before were written, too: the kernel splits a write at the first page
  boundary, so any large one looks sequential.
- **A failed write stays in the kernel's page cache** (seen with Linux 7.3), and readers would get it. So the pages
  are invalidated (`forget_failed_write`), after the reply, as they are locked until then: for a moment they can
  still be read.
- Close only *queues* the upload (`JournalOp::Put`); fsync syncs the local copy. FLUSH queues only after real
  writes (it fires on every close of a dup'd fd). Who closes the file while another FLUSH is queueing its changes
  waits for that (`Handle::queueing`), else `close` would return before they are in the queue.
- Truncation alone is queued by RELEASE, for which `close` does not wait. Until then the entry is dirty, but not in the
  queue: a rename on the server may overtake it (`Cache::follow_rename` corrects the name of the upload), and the
  size that comes with a new lease is not that of the file here.
- FUSE RELEASE is async, so lease acquisition retries `Locked` briefly; the lease of a closed file is kept
  (`held_leases`) until its queued upload is done.
- **Opening a file is not one step**: between asking the server and using the data file another file may have
  been renamed to the path. `Cache::open_content`, `start_empty` and `set_empty` therefore check for unsent
  content under the cache lock, and fail with `ESTALE` (the kernel looks the name up again and repeats the
  open). `Shared::start_opening` keeps eviction away until the handle is registered.
- **The kernel appends and ends reading at the size it knows**: `Inodes::may_open` answers `ESTALE` if the
  file has another size by now, after the cache got the new attributes. The kernel tries again only once, so a
  reading thread is let in the second time; writers never. Not once per second and file: a file that another client
  changes more often was read only up to its old size.
- **O_TRUNC** is passed to `open` (`FUSE_ATOMIC_O_TRUNC`), so overwriting fetches nothing and works offline
  for files that are not cached; the base is then the version last seen. The data file is truncated in place:
  other open handles see the new content.
- **chmod of a file with unsent changes** goes with its upload; `Entry::own_perm` (not stored) keeps what the
  server says meanwhile from undoing it. Without a chmod here the server's permissions count, else a
  colleague's would be undone.
- **Setting an mtime** makes a new version, so for files it follows the single-writer rule (`Locked`); chmod
  does not. The client only takes its cached content for that if the server had the cached version before
  (`sync::set_attr`: a `Stat`, then `SetAttr::expect`, which older servers ignore); else
  `Entry::disown_content`, even if the versions look alike afterwards.
- **Truncating by name** keeps the cached copy if that is the server's version: `Stat`, then
  `Truncate::expect`, as for an mtime. Not while the file is open here, as nothing counts as cached meanwhile.
- **Extended attributes** (`fs/xattrs.rs`) of a file are known completely or not at all: `Entry::xattrs`, valid as
  long as the file has the `ctime` they were read at, or while a queued change or the lack of a connection keeps us
  from asking. Unknown is `EOPNOTSUPP`, never "none": `cp -a` would lose them silently. Others than those shared
  are refused inline. `FUSE_HANDLE_KILLPRIV_V2` (`fuser` 0.15 has no name for it) keeps the kernel from asking for
  `security.capability` before every write; in return we have to remove setuid, setgid and capabilities from
  written files, which each upload does (`client_mode`, `xattr::copy`).
- `chmod` changes the ACL and an ACL the mode, on the server by its kernel. Offline we do the same to what we show
  (`acl_after_chmod`, `acl_perm`).
- ACLs pass through as bytes (no `FUSE_POSIX_ACL`): only the server knows the ids in them.
- **Hard links** are made on the server only. `link` waits for the upload of the file, else the new name would
  have the old content. `EPERM` where it is not possible, since programs then do without (`git`, package managers).
- **All names of a file show the same inode number** (`Entry::shared_inode`), by which `tar` and `rsync -H` recognize
  them. For the kernel they are different inodes, as each has a path, a lease and a local copy of its own. `fuser` has
  one field for both numbers in replies to LOOKUP, so these are valid for no time at all if a file has several names
  (`entry_ttl`): the kernel then asks for the attributes, and that reply may hold another number. It is a hash of the
  server's inode number, size, mtime and ctime, as a share may span file systems: if two files looked like one,
  `tar` would lose the content of the second. That is also why a file changed here gets its own number at once.
- **File size limit** (`MAX_FILE_SIZE`, 16 TiB): block bitmaps grow with the offset. Writing, truncating and
  opening beyond that is `EFBIG`, whatever the server's or the cache's file system can hold.
- **Open files**: every file open in the mount is open in the client; `raise_open_files` raises the soft limit
  to the hard one.
- **Inodes** are kept only for what the kernel has looked up, as it tells us to forget only those. Other names
  in a listing get a number that is used once (`Inodes::listed`).

## Threads and locks

- **Client concurrency**: FUSE requests run on a worker pool (`threads`, more while all of them wait: `Pool`);
  files with own changes are opened for reading without waiting for their upload (`open_local_copy`); `write`,
  `forget` and `readdir` (from the opendir snapshot) are answered inline.
- Lock order: `RangeLocks` (ops on overlapping paths exclude each other; never nested) → `PathLocks` (per-file
  content: open, block fetch, truncate, upload) → `Shared::cache` and the small maps next to it (held briefly,
  never across network calls).
- `Inner::naming` (before `Shared::cache`) keeps paths and the accounting of open files consistent: RELEASE
  may arrive during a rename.
- Handles of a removed or replaced file are `detached`: the inode loses its path (which may be a new file by
  now), fstat, ftruncate etc. use the handle's local file (`detached_attr`), `Handle::kept` tells which blocks
  it has, and nothing is uploaded any more.
- `Inner::moving` (after `RangeLocks`, held during renames and removals but not uploads) lets `fstat` of an
  open file wait until it is clear whose name it is.
- A program that has closed its file no longer counts as the writer, but RELEASE is still to come:
  `check_sharing` waits for handles that are `closing`.
- `Shared::failing` and the cache are never locked together.
- An answer that is older than a change notification is used, but not for long (`Cache::check_answer`).
- Answers to `Stat`/`ReadDir` are dropped and asked again if we changed the path meanwhile
  (`Cache::changed_since`): a late one would bring back a removed file or hide a new one.
- Kernel caches are invalidated from the notification thread via fuser's `Notifier`
  (`sync::KernelInvalidator`); with notifications the metadata TTL is ≥ 30 s.
- **Cost per request must not grow with the cache or the queue** more than by a cheap scan: the journal's
  paths are indexed (`Cache::journal_paths`, a `PathSet`; every change of the journal has to keep it up to
  date) and the cached bytes counted along the way (`Cache::usage`, via `Unsaved::resized`); `random_changes`
  compares both with a count from scratch.

## Transfers

- **Transfers** (`flow.rs`, `Remote::transfer`): all transfers of a client share one amount of data under way
  per direction. It grows while answers take less than 1/30 of `io_timeout` and is halved when they take more
  than 1/6, so that neither data nor small requests queued behind it reach the timeout on a slow link.
- Never wait for room while having pieces under way (deadlock).
- An upload stays on the connection it was started on.
- Starting a patch upload and committing get more time for large files (`call_with_work`). `fetch` takes only
  answers of exactly the length asked for.

## Mounting and unmounting

- **mount.rosefs** re-execs itself (`ROSEFS_FOREGROUND=1`, `arg0` kept) and exits 0 once
  `/proc/self/mountinfo` shows `fuse.rosefs`; exit code 32 on failure (mount(8) convention).
- The client calls `setsid` only *after* mounting: with an automount unit only systemd's process group may
  touch the autofs mount point before that, anybody else (we too) would wait for the mount.
- mount(8) looks for the helper in `/sbin` only, and does not pass on `encryption=`: as a mount option it is
  `transport=`.
- **Mounting does not wait for a server that hangs**: the first attempt to connect gets `2 * connect_timeout`
  (`first_attempt`), then the mount goes on offline. `spawn_and_wait` must allow for more than that.
- **fuser 0.15 quirks**: as root it calls mount(2) itself and drops `MountOption::Subtype` (hence
  `CUSTOM("subtype=rosefs")`, else the type is plain `fuse` and we do not find our mount). Dropping a
  `Session` that was unmounted by somebody else unmounts once more, which could hit a new mount at the same
  place, so `run_foreground` forgets such a session.
- **Control socket**: `/run/rosefs/<hash(mountpoint)>.sock` (root) or `$XDG_RUNTIME_DIR/rosefs/…` (users), dir
  0700, peer checked with `SO_PEERCRED`; JSON lines.

## Watchdog

- **Watchdog** (`watchdog.rs`): the notification thread may wait in the kernel, unkillably, for a directory or
  page locked by a program's request. Killed then, the client would keep `/dev/fuse` open and the mount would
  hang forever.
- A child process (`argv[0]` = `rosefs-watchdog`) holds the connection's fusectl `abort` file, opened at mount
  time, and writes to it on the parent death signal.
- That fires when the client's *main thread* ends, so `run_foreground` must run there; pipes, pidfds or `wait`
  would be delayed by the stuck thread. It blocks all other signals and is killed when the client exits
  regularly.

## A server that cannot be trusted

- **The server is not trusted with the client's other files**: names in listings are checked in
  `Remote::read_dir` (else the listing fails with `Protocol`), and `Cache::data_path` never leaves `data/`.
