# Offline mode and the upload queue

Every change of file contents goes through the queue, online too. The first rule: changes made here are never
lost.

## Never lose local changes

- **Local changes are never dropped because of what the server says** (`Entry::is_local`: dirty, local-only or
  `writing`, i.e. open for writing here). Such a file keeps its data file, its attributes and its name, and so
  do the directories above it (`has_local_changes`), even if the server has replaced or removed them, also by
  another kind of object. The upload then finds the conflict; if there is no place for it, the data goes to
  `conflicts/` (`Cache::preserve`). If even that fails the upload stays queued.

## The queue

- **Journal = upload queue** (`cache::JournalOp`), applied in order by the uploader thread whenever online.
  `Put` reads data at apply time with the entry's current `content` as base.
- A path touched by a queued op is served from the cache only (`Cache::journal_touches`), and namespace ops on
  it are queued instead of sent (`Inner::local_only`).
- Renames of local-only subtrees move their ops to the end; otherwise a `Rename` is appended and pending
  `Put`s, new symlinks, FIFOs and sockets move after it, with the `SetAttr`s and `SetXattr`s that follow them.
- Renaming a file with unsent content over a server file (editors saving via a temp file) is one upload to the
  target plus the removal of the temp name (`Cache::replace_file`), never a rename on the server, so the
  target is never missing or empty. For the server the target stays the same file with its extended attributes:
  the difference to those of the temp file is queued as `SetXattr`s, if both are known.
- Ops before the last removal of a name belong to a former entry (`current_ops_start`).
- Removing a server entry drops only queued data ops below it (`drop_data_ops_within`, renames are kept);
  removing a local-only subtree drops its ops (`drop_ops_within`).
- Ops failing with `Locked` or `Busy` stay queued, and so do later ones with overlapping paths, transitively
  (`next_ops`); unappliable `Put`s are moved to `conflicts/`.
- What may pass (`NoSpace`, `Io`, `Stale`: `may_pass`) is tried again with growing pauses (`Shared::failing`,
  up to 5 min); after `NoSpace` other uploads wait for the next pass, removals do not.
- The server must therefore answer hopeless requests with another kind than `Io` (e.g. `ENAMETOOLONG` →
  `InvalidArgument`).
- Unmount waits up to `io_timeout` for the queue; the rest is uploaded at the next mount.
- File data is synced to disk before the journal entry that uploads it (`queue_handle`).
- Queued removals carry the version last seen (`Entry::removal_base`), never "any version".
- Removing, or renaming a local-only, file with an unconfirmed upload also queues `JournalOp::unlink_own` (an
  `Unlink` whose base has inode 0): it removes what we sent ourselves, recognized by size and mtime. At
  startup every queued `Put` counts as possibly sent.
- A replayed `SetAttr` with an mtime makes a new version: the entry, whatever its name is after the queued
  renames, and the base of a later queued removal follow it (`sync::apply_time`, `Cache::follow`).
- A file created offline has no op until it is closed: ask `Entry::local_only`, not only the journal.
- Renaming an unchanged file over a server file queues `Unlink` + `Rename` next to each other; the uploader
  applies such a pair (`is_replacement`) as one `Rename{noreplace, replace: base}`, which the server does
  atomically if the target still is that version, and postpones both together if it is locked. `Exists`
  (changed target, or an older server that ignores `replace`) means: apply the two one by one.
- `Unlink` + `Symlink` (`ln -sfn`) is such a pair, too (`replace_by_symlink`): the link is created under the name of
  a conflict copy, which is remembered, and renamed over the target.
- The same goes for `Rmdir` + `Rename` of a directory over an empty one. Its version is asked for just before;
  the kernel refuses to replace a directory that is not empty, then both are kept.
- **Symlinks created offline** (`JournalOp::Symlink`, `sync/objects.rs`) are local-only entries without data.
  Something else at that name on the server is a conflict, the same link is not. `client-wins` creates it under
  the conflict name and renames that over the other one, so the name is never missing; a directory is never
  replaced. What cannot be created goes to `conflicts/` as a symlink.
- **FIFOs and sockets created offline** (`JournalOp::MakeNode`) have no content to lose: whatever the server has at
  that name stays, and counts as a conflict unless it is the same kind.
- **Extended attributes** (`JournalOp::SetXattr`, one per attribute): the last writer wins, as for `chmod`. For a
  new file that is still open its `Put` is queued first, else the server would not have the file yet.
- **Hard links are not queued**: until the replay either name may have become another version.
- **A creation whose reply was lost** may have happened. For uploads that is `State::sent`, also for the empty file
  that `create` makes: the client chooses its mtime (`Create::mtime`), so that an empty file which somebody else has
  put there is never taken for ours, overwritten or removed. The server sets it for new files only. For directories,
  symlinks, FIFOs and sockets it is `Cache::unconfirmed`, not saved: after a restart all queued ones count as
  unconfirmed. Such an op stays in the queue when the object is removed or renamed, followed by an `Unlink` for a
  version still to be found out; it creates nothing any more, but looks whether the server has our object and tells
  the `Unlink` its version (`settle_removal`). Directories are created again and removed. A `chmod` of a file whose
  upload may have happened is an op of its own.
- **Reading a file that a queued change involves** and that is not cached: online it is fetched by the name the
  server has for it (`Inner::ask_by_server_name`, `Cache::server_path`). The rename may be applied at any
  moment, also before it leaves the queue, so `NotFound` and `Conflict` are asked again; `expect` keeps the
  blocks of another file out. This waits for no lock: the uploader may hold it for the length of an upload.
- **Directories that exist only here** usually vanish from the queue when they are removed or renamed, but not
  if queued ops need them (`is_needed_by_queue`: something of the server was moved into or out of them, or
  they were created below a renamed directory). Then the server will have them, and removing or renaming them
  is an op, too.

## Listings

- **Listings are complete or fail** (`refresh_listing`): a directory that was never listed is `EIO` offline,
  for `rmdir` and renames over it, too. Online with queued changes in it, the server's listing is merged with
  them (`server_path`, `queued_children`, `merge_listing`). A listing with names the server lacks is never
  fresh.
- Listings bring the targets of symlinks (`DirEntry::link`), so that these work offline without having been
  read.

## Conflicts

- **Conflict policies**: `keep-both` (default, `name (conflict from HOST DATE).ext` on the server),
  `server-wins` (local copy to cache `conflicts/`), `client-wins`, `newest-wins`.
- Our version is more than its content: a conflict copy gets our extended attributes, and queued changes of
  attributes are dropped (`drop_attribute_ops`), else they would change the other version.
- **A file written in place** (see [client.md](client.md#files-and-consistency)) is always sent as a patch, however much
  was changed. If its base version is gone from the server, nobody can complete it. Then the server's version stays,
  whatever the policy, and ours goes to `conflicts/` with holes, next to a note which parts are valid
  (`*.incomplete.txt`, `give_up_incomplete`); `rosefs status` shows that as the last error.
- Not a conflict: the server holds what we sent ourselves in an upload whose commit reply was lost (same size
  and mtime as the local copy or as an entry of `State::sent`, see `own_upload`). The same applies to conflict
  copies, which keep their name across retries (`State::copies`).
- **Uploads with unknown outcome** (`State::sent`: size and mtime by server name) and names of unfinished
  conflict copies (`State::copies`) are part of the saved state, synced before the local copy may change
  (`note_outcome`, `Cache::note_queued_as_sent` at startup) resp. before the copy is sent. Forgetting them is
  not synced.
