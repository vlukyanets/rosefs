# Cache on disk

What the client keeps in its cache directory, and why a crash or a power failure does not harm it.

## The directory

- **Cache directory per share** (`cache_dir_name`): `HOST-PORT-SHARE`; if that is ambiguous (characters
  replaced by `_`, share starting with `<digits>-`) or too long, a hash is appended. Earlier versions did not
  do that and could mix shares, so such a `former_cache_dir` is never taken over: with unsent changes in it
  the mount is refused with instructions (`check_former_cache`). The file `share` in a cache names its owner.
- **Cache lock** (`lock.rs`): `run_foreground` holds a `flock` on `lock` in the cache directory until it
  returns. After an unmount the client goes on uploading (up to `io_timeout`) although the mount unit has
  stopped; the next client waits for the lock (10 s) and holds `lock.next` meanwhile, which makes the old one
  stop and leave the queue in the journal. A signal after the unmount (shutdown) does the same.
- A cache that is in use by a live mount is refused: mounting a share twice needs a second `cache_dir`.
- Nothing at exit may wait for the server: the connection is cut and the `rosefs-conn` thread is not joined.
- **Cache limit**: `cache_max_size` per mount (0 = unlimited), `eviction_policy` lru|lfu|fifo|largest-first,
  evict down to `cache_low_watermark`. Only clean contents are evicted (metadata stays); dirty, local-only,
  journaled and open files never are. Eviction runs on open (after download) and release. The cache dir is
  forced to mode 0700.

## Saved state

- **state.bin** is `(STATE_FORMAT, State)`; bump `STATE_FORMAT` when `State`/`Entry`/`Delta` change.
  Unreadable state is renamed to `state.bin.unreadable-*`, never deleted (it holds the journal).
- **state.log** (`statelog.rs`): `Cache::save` appends a `Delta` and syncs it instead of rewriting
  `state.bin`.
- Every change of `State` must be recorded in `Cache::unsaved`, or it is lost at a restart
  (`random_changes_are_saved` compares disk and memory).
- The header holds the hash of the `state.bin` it extends, so a log left over from before a checkpoint is
  ignored.
- The log ends at the first damaged record (a copy is kept as `state.log.damaged-*`); after a failed append
  `state.bin` is rewritten.
- It is merged into `state.bin` when larger than that (at least 1 MiB), on open and on unmount. Refresh times
  alone are not saved.
- `Cache::append` writes without syncing (survives SIGKILL, not a power loss); `Shared::save` syncs outside
  the cache lock, one sync serves all who wait.
- Only appended: the creation of a file (closing it syncs) and "upload done" (synced when the uploader is
  idle; if forgotten, the upload is repeated and recognized by `own_upload`).
- `Cache::unclaimed`: a claim counts as withdrawn only when that is synced. `tests/state-v3.bin` is a recorded
  `state.bin`.
- Formats 3 to 6 are still read: later ones appended fields to `State` and `Delta` (`missing_in_format`) or variants
  to `JournalOp` and `FileKind`: variants are saved by number, so new ones go last.
- Format 7 added `Entry::xattrs`. A field inside of repeated structs cannot be completed at the end of the file, so
  it is marked `#[serde(with = "added_in_7")]` and `bin_format::deserialize_as(format, ..)` skips it in older ones.
  Do the same for the next such field.

## Order of writes

- **Saved state never claims more than the disk holds**: fetched blocks are used at once, but saved as present
  only when synced (`Entry::on_disk`, not stored; `retain_on_disk` masks entries in `delta` and `save_all`).
  The `rosefs-save` thread syncs them every 5 s, unmounting does too.
- Before a data file is replaced the saved claim on its old content is withdrawn (`Cache::disclaim` in
  `replace_data_file`, `empty_data_file`).
- A file cut or extended by name on the server gets the same done to its cached copy (`Cache::start_resize`,
  `finish_resize`), which is disclaimed until that is synced.
- **Removing a file with unsent changes** (`Cache::remove_and_save`): its data is deleted only after the removal
  is saved, else a power loss between could leave neither. If saving fails the data stays, except on a full
  disk, where nothing could ever be saved again. `recover` deletes what is left of a removed file;
  `create_data_dir` makes room for a directory.
- Opening for writing syncs what was fetched: dirty files are never masked.
- Renames in `data/` are synced before the state (needed on btrfs), those of clean files in the background
  like fetched data.
- At startup clean content whose data file is missing or has the wrong size is dropped.
- Before the first change of a clean file through a handle its entry is saved as dirty (`before_change`), else
  the changed copy would be taken for the server's version after a crash. `fsync` saves the state as well.
  If the saved state does not know the content yet (it was just fetched), it is appended, else the change would be
  forgotten.
- **Files written in place** have holes, so after a crash we must know which blocks were written. The state says so
  after a close or `fsync`; until then they are noted in `writing/<inode of the data file>` (`cache/written.rs`), a few
  bytes per block and not synced. Notes are valid for the same boot only. A block that is here is noted before it is
  overwritten, else changed data would pass for the server's; one that is not is noted after, else a hole would pass for
  ours. Asking the file system for holes (`SEEK_DATA`) would be wrong with compression or without support for holes.
  `recover_incomplete` keeps only the blocks that were written, the others are fetched again.
- An empty note says that the file was opened with `O_TRUNC`: its data file is not the server's any more. The state must
  not say so before the new content is synced, else a power loss would replace the good file by an empty one.
- **Renames in the cache** (`Cache::move_data`): files and state cannot change in one step, so if unsent data
  or a target with cached content is involved, `State::moving` is saved first (one more sync) and what is
  replaced is kept as `replaced` in the cache directory until the result is saved. `recover` undoes an
  unfinished one.
