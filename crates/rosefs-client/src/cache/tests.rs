use std::sync::Arc;

use crate::{bin_format, blocks::{BLOCK_SIZE, BlockSet}, statelog::{self, StateLog}};
use super::*;
use super::persist::{MIN_LOG_LIMIT, missing_in_format};
use super::written::WriteNotes;

fn file_attr(size: u64) -> Attr {
    synthetic_attr(FileKind::File, 0o644, size)
}

/// What `save` has to preserve. When metadata was last refreshed may be
/// older on disk.
fn persistent(state: &State) -> State {
    let mut s = state.clone();
    for e in s.entries.values_mut() {
        e.refreshed_ms = 0;
        e.listed_ms = 0;
        e.retain_on_disk();
    }
    s
}

/// What is counted along the way is what a count from scratch gives.
fn assert_counted(c: &mut Cache, what: &str) {
    let mut paths = PathSet::default();
    c.state.journal.iter().flat_map(JournalOp::paths).for_each(|p| paths.insert(p));
    assert_eq!(c.journal_paths, paths, "{what}");
    for path in ["", "a", "d", "d/a", "d/e", "d/e/a", "f/a", "z"] {
        let touched = c.state.journal.iter().flat_map(JournalOp::paths).any(|p| is_within(p, path) || is_within(path, p));
        assert_eq!(c.journal_touches(path), touched, "{what}: {path}");
    }
    let bytes: u64 = c.state.entries.iter().map(|(p, e)| c.entry_bytes(p, e)).sum();
    assert_eq!(c.cached_bytes(), bytes, "{what}");
}

fn assert_saved(c: &Cache, what: &str) {
    let (disk, mem) = (persistent(&Cache::load(&c.dir).unwrap()), persistent(&c.state));
    for (p, e) in &mem.entries {
        assert_eq!(disk.entries.get(p), Some(e), "{what}: {p}");
    }
    assert_eq!(disk, mem, "{what}");
}

fn files(dir: &Path, prefix: &str) -> usize {
    fs::read_dir(dir).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_str().unwrap().starts_with(prefix)).count()
}

/// Every change is found again after a restart, whatever the order.
#[test]
fn random_changes_are_saved() {
    std::thread::scope(|s| {
        for seed in 1..=8 {
            s.spawn(move || random_changes(seed));
        }
    });
}

fn random_changes(seed: u64) {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    let snapshot = fs::read(dir.path().join("state.bin")).unwrap();
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let mut rnd = |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 20) % n
    };
    const PATHS: [&str; 9] = ["a", "b", "d", "d/a", "d/b", "d/e", "d/e/a", "f", "f/a"];
    for step in 0..400 {
        let p = PATHS[rnd(9) as usize];
        let q = PATHS[rnd(9) as usize];
        let op = rnd(29);
        let dir_like = ["d", "d/e", "f"].contains(&p);
        match op {
            0 | 1 if dir_like => c.insert(p, Entry::empty_dir(synthetic_attr(FileKind::Dir, 0o755, 0))),
            0 | 1 => c.insert(p, Entry::new(file_attr(step))),
            2 => c.remove_tree(p),
            3 if !is_within(p, q) && !is_within(q, p) => c.rename_tree(p, q).unwrap(),
            4 => c.update_attr(p, file_attr(step)),
            5 | 6 => {
                let names = ["a", "b", "e", "z"].iter().filter(|_| rnd(2) == 0);
                let entries = names.map(|n| DirEntry { name: n.to_string(), attr: file_attr(step), link: None, no_xattrs: false }).collect();
                c.set_listing(if op == 5 { "" } else { "d" }, entries);
            }
            7 => c.push_op(JournalOp::Put { path: p.into() }),
            8 => c.push_op(JournalOp::Unlink { path: p.into(), base: None }),
            9 => {
                if let Some(op) = c.journal().get(rnd(4) as usize).cloned() {
                    c.remove_op(&op);
                }
            }
            10 => drop(c.journal_rename(p, q, rnd(2) == 0)),
            11 => c.drop_ops_within(p),
            12 => c.drop_data_ops_within(p),
            13 => c.record_access(p),
            14 => {
                fs::create_dir_all(c.data_path(p).parent().unwrap()).unwrap();
                if let Some(e) = c.get_mut(p) {
                    let v = e.attr.version;
                    e.set_synced(v);
                }
            }
            20 => c.record_cached(p),
            21 => {
                if let Some(e) = c.get_mut(p).filter(|e| !e.dirty) {
                    e.content = Some(e.attr.version);
                    e.has_data = false;
                    e.on_disk = Some(BlockSet::new());
                    e.present.insert(0);
                }
            }
            15 => drop(c.clear_clean(&HashSet::from([q.to_string()]))),
            16 => c.set_access(if rnd(2) == 0 { Access::ReadOnly } else { Access::ReadWrite }),
            17 => c.set_empty_dir(p),
            18 => c.rebase_ops(p, q),
            19 => c.invalidate_all(),
            22 => c.note_sent(p, (rnd(3), Timestamp::default())),
            23 => c.forget_sent(p),
            24 => drop(c.take_sent(p)),
            25 if !is_within(p, q) && !is_within(q, p) => c.move_sent(p, q),
            26 => c.set_copy_name(p, (rnd(3) > 0).then(|| q.to_string())),
            27 => c.note_queued_as_sent(),
            28 => c.push_op(JournalOp::Symlink { path: p.into(), target: q.into() }),
            _ => {}
        }
        if rnd(3) == 0 {
            c.save().unwrap();
            assert_saved(&c, &format!("seed {seed} step {step} op {op} {p} {q}"));
            assert_counted(&mut c, &format!("seed {seed} step {step} op {op} {p} {q}"));
        }
    }
    // All of that went to the log.
    assert_eq!(fs::read(dir.path().join("state.bin")).unwrap(), snapshot);
    c.checkpoint().unwrap();
    assert_saved(&c, "after a checkpoint");
    assert_eq!(files(dir.path(), "state.log"), 0);
}

/// A file of three blocks, fetched but not synced.
fn fetched_file(c: &mut Cache, path: &str) {
    let mut e = Entry::new(file_attr(3 * BLOCK_SIZE));
    e.content = Some(e.attr.version);
    e.note_unsynced();
    e.has_data = true;
    c.insert(path, e);
    fs::File::create(c.data_path(path)).unwrap().set_len(3 * BLOCK_SIZE).unwrap();
}

fn sync(c: &mut Cache, path: &str, meanwhile: impl FnOnce(&mut Cache)) {
    let file = fs::File::open(c.data_path(path)).unwrap();
    let synced = c.start_sync(path).unwrap();
    meanwhile(c);
    c.finish_sync(path, &file, synced);
}

/// (complete, blocks) of `path` after a restart.
fn saved_content(c: &mut Cache, path: &str) -> (bool, u64) {
    c.save().unwrap();
    let from_log = Cache::load(&c.dir).unwrap();
    c.unsaved.all = true;
    c.save().unwrap();
    let state = Cache::load(&c.dir).unwrap();
    assert_eq!(state.entries[path], from_log.entries[path]);
    let e = &state.entries[path];
    assert_eq!(e.content.is_some(), e.has_any_data());
    (e.has_data, e.present.count())
}

#[test]
fn only_synced_content_is_saved() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    fetched_file(&mut c, "f");
    assert_eq!(saved_content(&mut c, "f"), (false, 0));
    assert!(c.get("f").unwrap().has_data, "still usable now");
    sync(&mut c, "f", |_| {});
    assert!(c.unsynced().is_empty());
    assert_eq!(saved_content(&mut c, "f"), (true, 0));

    // Partial content, the last block arrives during the sync.
    fetched_file(&mut c, "p");
    let e = c.get_mut("p").unwrap();
    e.has_data = false;
    e.present.insert_range(0..2);
    sync(&mut c, "p", |c| c.get_mut("p").unwrap().present.insert(2));
    assert_eq!(saved_content(&mut c, "p"), (false, 2));
    assert_eq!(c.unsynced(), ["p"]);
    sync(&mut c, "p", |_| {});
    assert_eq!(saved_content(&mut c, "p"), (false, 3));

    // Fetching more later does not disclaim what is there.
    let e = c.get_mut("p").unwrap();
    e.present.truncate(1);
    e.note_unsynced();
    e.has_data = true;
    assert_eq!(saved_content(&mut c, "p"), (false, 1));
}

#[test]
fn sync_of_a_former_file_does_not_count() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    // Same version, dropped and fetched again into a new file.
    fetched_file(&mut c, "f");
    sync(&mut c, "f", |c| {
        fs::write(dir.path().join("new"), vec![0; 3 * BLOCK_SIZE as usize]).unwrap();
        fs::rename(dir.path().join("new"), c.data_path("f")).unwrap();
    });
    assert_eq!(c.unsynced(), ["f"]);
    // Same file, but another version by now.
    sync(&mut c, "f", |c| c.get_mut("f").unwrap().content.as_mut().unwrap().size += 1);
    assert_eq!(c.unsynced(), ["f"]);
    sync(&mut c, "f", |c| c.rename_tree("f", "g").unwrap());
    assert_eq!(c.unsynced(), ["g"]);
    assert_eq!(saved_content(&mut c, "g"), (false, 0));
    // The new name has to be synced as well.
    sync(&mut c, "g", |_| {});
    assert_eq!(saved_content(&mut c, "g"), (true, 0));
    c.rename_tree("g", "h").unwrap();
    assert_eq!(saved_content(&mut c, "h"), (false, 0));
}

#[test]
fn replaced_content_is_disclaimed_first() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    for (name, checkpoint) in [("log", false), ("snapshot", true)] {
        fetched_file(&mut c, name);
        sync(&mut c, name, |_| {});
        if checkpoint { c.checkpoint().unwrap() } else { c.save().unwrap() }
        assert!(Cache::load(dir.path()).unwrap().entries[name].has_data);
        c.disclaim(name).unwrap();
        assert!(!Cache::load(dir.path()).unwrap().entries[name].has_any_data(), "{name}");
    }
    // Nothing to disclaim: nothing is written.
    fetched_file(&mut c, "new");
    let size = |c: &Cache| c.log.as_ref().unwrap().size();
    let before = size(&c);
    c.disclaim("new").unwrap();
    assert_eq!(size(&c), before);
}

#[test]
fn content_without_its_data_file_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    for name in ["good", "missing", "short"] {
        fetched_file(&mut c, name);
        sync(&mut c, name, |_| {});
    }
    fs::remove_file(c.data_path("missing")).unwrap();
    fs::write(c.data_path("short"), "x").unwrap();
    c.save().unwrap();
    let c = Cache::open(dir.path()).unwrap();
    assert!(c.get("good").unwrap().has_data);
    assert!(!c.get("missing").unwrap().has_any_data() && !c.get("short").unwrap().has_any_data());
}

/// Changes that need not survive a power loss right away are written, but
/// not waited for; the next sync covers them.
#[test]
fn changes_can_be_synced_later() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    c.insert("a", Entry::new(file_attr(1)));
    c.save().unwrap();
    assert!(c.pending_sync().is_none());
    c.insert("b", Entry::new(file_attr(1)));
    c.append().unwrap();
    assert_saved(&c, "without a sync");
    let (first, _) = c.pending_sync().expect("not synced yet");
    c.insert("c", Entry::new(file_attr(1)));
    c.append().unwrap();
    c.mark_synced(first);
    let (second, _) = c.pending_sync().expect("the later change is not covered");
    assert!(second > first);
    // Nothing new to write, but something to sync.
    c.save().unwrap();
    assert!(c.pending_sync().is_none());
    c.insert("d", Entry::new(file_attr(1)));
    c.append().unwrap();
    c.checkpoint().unwrap();
    assert!(c.pending_sync().is_none());
    c.mark_synced(first);
    assert!(c.pending_sync().is_none());
    assert_saved(&c, "at the end");
}

#[test]
fn changed_file_without_its_data_is_not_uploaded() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    c.set_listing("", vec![DirEntry { name: "changed".into(), attr: file_attr(1), link: None, no_xattrs: false }]);
    for name in ["changed", "new", "good"] {
        let mut e = Entry::new(file_attr(1));
        e.dirty = true;
        e.has_data = true;
        e.local_only = name != "changed";
        c.insert(name, e);
        c.push_op(JournalOp::Put { path: name.into() });
    }
    fs::write(c.data_path("good"), "x").unwrap();
    c.save().unwrap();
    let c = Cache::open(dir.path()).unwrap();
    assert_eq!(c.journal(), &[JournalOp::Put { path: "good".into() }]);
    let e = c.get("changed").unwrap();
    assert!(!e.dirty && !e.has_any_data());
    assert!(c.get("new").is_none());
    assert_eq!(c.children("").len(), 2);
}

/// Until the withdrawal of a claim is synced, the disk may still make it.
#[test]
fn disclaiming_waits_for_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    fetched_file(&mut c, "f");
    sync(&mut c, "f", |_| {});
    c.save().unwrap();
    c.insert("x", Entry::new(file_attr(1)));
    c.append().unwrap();
    let (before, _) = c.pending_sync().unwrap();
    c.get_mut("f").unwrap().drop_content();
    c.append().unwrap();
    c.mark_synced(before);
    assert!(c.pending_sync().is_some());
    c.disclaim("f").unwrap();
    assert!(c.pending_sync().is_none(), "the claim may still be on disk");
    // Now it is not, so there is nothing to wait for.
    c.insert("y", Entry::new(file_attr(1)));
    c.append().unwrap();
    c.disclaim("f").unwrap();
    assert!(c.pending_sync().is_some());
}

/// A crash while saving loses at most the change being saved.
#[test]
fn interrupted_save() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("state.log");
    let mut c = Cache::open(dir.path()).unwrap();
    c.push_op(JournalOp::Put { path: "first".into() });
    c.save().unwrap();
    let before = fs::read(&log).unwrap();
    let old = persistent(&c.state);
    c.insert("second", Entry::new(file_attr(1)));
    c.push_op(JournalOp::Put { path: "second".into() });
    c.save().unwrap();
    let after = fs::read(&log).unwrap();
    assert!(after.starts_with(&before) && after.len() > before.len());

    let kept = |n| assert_eq!(files(dir.path(), "state.log.damaged-") > 0, n);
    let clean = || {
        for e in fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap()) {
            if e.file_name().to_str().unwrap().starts_with("state.log.damaged-") {
                fs::remove_file(e.path()).unwrap();
            }
        }
    };
    for cut in before.len()..after.len() {
        fs::write(&log, &after[..cut]).unwrap();
        assert_eq!(persistent(&Cache::load(dir.path()).unwrap()), old, "cut at {cut}");
        kept(cut > before.len());
        clean();
        // Garbage instead of the data (blocks not written in time).
        let mut bytes = after.clone();
        bytes[cut] ^= 0x55;
        fs::write(&log, &bytes).unwrap();
        assert_eq!(persistent(&Cache::load(dir.path()).unwrap()), old, "damaged at {cut}");
        kept(true);
        clean();
    }

    // Work goes on after that, and nothing is appended behind the damage.
    fs::write(&log, &after[..after.len() - 1]).unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    assert_eq!(c.journal(), &[JournalOp::Put { path: "first".into() }]);
    c.push_op(JournalOp::Put { path: "third".into() });
    c.save().unwrap();
    assert_saved(&c, "after a damaged log");
}

/// A crash between writing `state.bin` and removing `state.log`.
#[test]
fn interrupted_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("state.log");
    let mut c = Cache::open(dir.path()).unwrap();
    c.push_op(JournalOp::Put { path: "a".into() });
    c.save().unwrap();
    let outdated = fs::read(&log).unwrap();
    c.push_op(JournalOp::Put { path: "b".into() });
    c.checkpoint().unwrap();
    fs::write(&log, &outdated).unwrap();
    assert_saved(&c, "with an outdated log");
    // It is replaced, not continued.
    c.push_op(JournalOp::Put { path: "c".into() });
    c.save().unwrap();
    assert_saved(&c, "after replacing it");
    assert_eq!(Cache::open(dir.path()).unwrap().journal().len(), 3);
}

#[test]
fn failed_append_rewrites_the_state() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    c.push_op(JournalOp::Put { path: "a".into() });
    c.save().unwrap();
    // Not writable: as with a full disk.
    c.log.as_mut().unwrap().file = Arc::new(fs::File::open(dir.path().join("state.log")).unwrap());
    c.push_op(JournalOp::Put { path: "b".into() });
    c.save().unwrap();
    assert!(c.log.is_none());
    assert_saved(&c, "after a failed append");

    // If that fails as well nothing is forgotten.
    fs::create_dir(dir.path().join("state.bin.tmp")).unwrap();
    c.push_op(JournalOp::Put { path: "c".into() });
    assert!(c.checkpoint().is_err());
    c.push_op(JournalOp::Put { path: "d".into() });
    assert!(c.save().is_err());
    fs::remove_dir(dir.path().join("state.bin.tmp")).unwrap();
    c.save().unwrap();
    assert_eq!(Cache::load(dir.path()).unwrap().journal.len(), 4);
}

#[test]
fn log_size_is_limited() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    let link = "x".repeat(200_000);
    for i in 0..20 {
        let mut e = Entry::new(file_attr(i));
        e.link = Some(link.clone());
        c.insert("big", e);
        c.save().unwrap();
        let size = fs::metadata(dir.path().join("state.log")).map_or(0, |m| m.len());
        assert!(size <= MIN_LOG_LIMIT + 1000, "{size}");
        assert_saved(&c, "big");
    }
}

/// Small changes in a large directory do not write its whole listing.
#[test]
fn saved_changes_are_small() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    let listing = |n: u64| (0..n).map(|i| DirEntry { name: format!("file-{i}"), attr: file_attr(0), link: None, no_xattrs: false }).collect::<Vec<_>>();
    let entries = listing(5000);
    c.set_listing("", entries.clone());
    for i in 0..1000 {
        c.push_op(JournalOp::Put { path: format!("file-{i}") });
    }
    c.checkpoint().unwrap();
    let mut size = 0;
    let mut grown = |c: &mut Cache| {
        c.save().unwrap();
        assert_saved(c, "large directory");
        let now = fs::metadata(dir.path().join("state.log")).unwrap().len();
        now - std::mem::replace(&mut size, now)
    };
    c.insert("new", Entry::new(file_attr(1)));
    c.push_op(JournalOp::Put { path: "new".into() });
    assert!(grown(&mut c) < 1500);
    c.remove_op(&JournalOp::Put { path: "file-0".into() });
    assert!(grown(&mut c) < 1500);
    c.rename_tree("new", "newer").unwrap();
    assert!(grown(&mut c) < 1500);
    let mut same = entries;
    same.push(DirEntry { name: "newer".into(), attr: c.get("newer").unwrap().attr.clone(), link: None, no_xattrs: false });
    c.set_listing("", same);
    assert!(grown(&mut c) < 1500);
}

/// `state.bin` as written before there was a `state.log`.
#[test]
fn state_v3_is_readable() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("state.bin"), include_bytes!("../../tests/state-v3.bin")).unwrap();
    let c = Cache::open(dir.path()).unwrap();
    assert_eq!(c.client_id(), "sample");
    assert_eq!(c.access(), Some(Access::ReadWrite));
    assert_eq!(c.get("docs/b").unwrap().attr.size, 9);
    assert_eq!(c.children("").len(), 2);
    let t = Timestamp { secs: 1_700_000_000, nanos: 5 };
    assert_eq!(c.journal(), &[
        JournalOp::Unlink { path: "docs/old".into(), base: Some(Version { ino: 7, size: 4, mtime: t }) },
        JournalOp::Rename { from: "x".into(), to: "a".into() },
    ]);
}

/// Neither the journal nor the log written by earlier releases is lost.
#[test]
fn older_state_with_log_is_readable() {
    for format in [3, 4, 5, 6] {
        older_state_with_log(format);
    }
}

fn older_state_with_log(format: u32) {
    let missing = missing_in_format(format).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    c.push_op(JournalOp::Put { path: "a".into() });
    let shorten = |mut bytes: Vec<u8>| {
        assert!(bytes.ends_with(missing));
        bytes.truncate(bytes.len() - missing.len());
        bytes
    };
    let state = shorten(bin_format::serialize_as(format, &(format, &c.state)).unwrap());
    c.saved_journal.clone_from(&c.state.journal);
    c.push_op(JournalOp::Unlink { path: "b".into(), base: None });
    c.insert("new", Entry::new(file_attr(5)));
    let delta = shorten(bin_format::serialize_as(format, &c.delta()).unwrap());
    let journal = c.journal().to_vec();
    drop(c);
    fs::write(dir.path().join("state.bin"), &state).unwrap();
    StateLog::create(dir.path(), &statelog::snapshot_id(&state), &delta).unwrap();
    for _ in 0..2 {
        // The second time it is the current format.
        let c = Cache::open(dir.path()).unwrap();
        assert_eq!(c.journal(), journal);
        assert_eq!(c.get("new").unwrap().attr.size, 5);
        assert_eq!(files(dir.path(), "state.bin.unreadable-") + files(dir.path(), "state.log.damaged-"), 0);
    }
}

#[test]
fn late_answers_are_recognized() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    for p in ["f", "g"] {
        c.insert(p, Entry::new(file_attr(1)));
    }
    let start = c.moment();
    assert!(!c.changed_since(start, "f", false));
    c.remove_tree("f");
    assert!(c.changed_since(start, "f", false));
    assert!(!c.changed_since(start, "g", false));
    // The directory's listing is outdated, its attributes are asked again anyway.
    assert!(c.changed_since(start, "", true));
    assert!(!c.changed_since(start, "", false));
    assert!(!c.changed_since(c.moment(), "f", false));

    let since = c.moment();
    c.rename_tree("g", "d").unwrap();
    assert!(c.changed_since(since, "g", false) && c.changed_since(since, "d/below", false));
    let since = c.moment();
    c.push_op(JournalOp::Put { path: "h".into() });
    assert!(c.changed_since(since, "h", false));
    let since = c.moment();
    c.remove_op(&JournalOp::Put { path: "h".into() });
    assert!(c.changed_since(since, "h", false));

    // What the server reports counts for how long an answer is used.
    let ttl = Duration::from_secs(60);
    c.insert("d", Entry::empty_dir(synthetic_attr(FileKind::Dir, 0o755, 0)));
    for (path, outdated) in [("other/f", false), ("d/f", true)] {
        let asked = c.moment();
        c.note_notified(path);
        c.set_listing("d", vec![]);
        c.check_answer(asked, "d", true);
        assert_eq!(c.listing_fresh("d", ttl), !outdated, "{path}");
    }

    // Too long ago to tell.
    let since = c.moment();
    for _ in 0..=MAX_CHANGES {
        c.note_change("x");
    }
    assert!(c.changed_since(since, "f", false));
}

#[test]
fn listing_keeps_local_changes() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    c.set_listing("", vec![
        DirEntry { name: "a".into(), attr: file_attr(1), link: None, no_xattrs: false },
        DirEntry { name: "b".into(), attr: file_attr(2), link: None, no_xattrs: false },
    ]);
    c.get_mut("b").unwrap().dirty = true;
    c.set_listing("", vec![]);
    let names: Vec<_> = c.children("").into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, vec!["b"]);
    assert!(c.get("a").is_none());
}

#[test]
fn rename_moves_data_and_entries() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    c.insert("d", Entry::new(synthetic_attr(FileKind::Dir, 0o755, 0)));
    c.insert("d/x", Entry::new(file_attr(3)));
    fs::create_dir_all(c.data_path("d")).unwrap();
    fs::write(c.data_path("d/x"), b"abc").unwrap();
    c.rename_tree("d", "e").unwrap();
    assert!(c.get("e/x").is_some() && c.get("d/x").is_none());
    assert_eq!(fs::read(c.data_path("e/x")).unwrap(), b"abc");
}

#[test]
fn journal_rename_semantics() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    c.push_op(JournalOp::Put { path: "loose.txt".into() });
    c.push_op(JournalOp::Mkdir { path: "new".into(), perm: 0o755 });
    c.push_op(JournalOp::Put { path: "new/f".into() });
    c.push_op(JournalOp::Put { path: "old/g".into() });
    c.push_op(JournalOp::Put { path: "old/g".into() }); // deduplicated
    c.journal_rename("new", "new2", true);
    c.journal_rename("old", "old2", false);
    // A file created offline and moved into a directory created later.
    c.journal_rename("loose.txt", "new2/loose.txt", true);
    assert_eq!(c.journal(), &[
        JournalOp::Mkdir { path: "new2".into(), perm: 0o755 },
        JournalOp::Put { path: "new2/f".into() },
        JournalOp::Rename { from: "old".into(), to: "old2".into() },
        JournalOp::Put { path: "old2/g".into() },
        JournalOp::Put { path: "new2/loose.txt".into() },
    ]);
}

/// Files closed while the server renames them or their directory.
#[test]
fn uploads_follow_a_rename_on_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    let put = |path: &str| JournalOp::Put { path: path.into() };
    ["d/x", "dx", "e/old", "d"].into_iter().for_each(|p| c.push_op(put(p)));
    c.follow_rename("d", "e");
    assert_eq!(c.journal(), &[put("e/x"), put("dx"), put("e")]);
    assert!(c.has_pending_put("e/x") && !c.journal_touches("d"));
    assert_counted(&mut c, "after a rename");
}

/// A new symlink is created under its last name, with the time it was given.
#[test]
fn renamed_directory_takes_new_symlinks_along() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    let link = |path: &str| JournalOp::Symlink { path: path.into(), target: "x".into() };
    let touch = |path: &str| JournalOp::SetAttr { path: path.into(), perm: None, mtime: Some(Timestamp::default()) };
    let ops = [touch("d/l"), touch("d/f"), link("d/l"), touch("d/l"), link("other"), touch("other")];
    ops.into_iter().for_each(|op| c.push_op(op));
    c.journal_rename("d", "e", false);
    let rename = JournalOp::Rename { from: "d".into(), to: "e".into() };
    // The first one was for a former file.
    assert_eq!(c.journal(), &[touch("d/l"), touch("d/f"), link("other"), touch("other"), rename.clone(), link("e/l"), touch("e/l")]);
    c.drop_ops_within("e/l");
    assert_eq!(c.journal(), &[touch("d/l"), touch("d/f"), link("other"), touch("other"), rename]);
}

/// The removal of a file with unsent changes is saved before these are deleted.
#[test]
fn unsent_data_is_deleted_after_the_removal_is_saved() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    let base = add_clean(&mut c, "f", "old");
    c.get_mut("f").unwrap().dirty = true;
    c.push_op(JournalOp::Put { path: "f".into() });
    c.save().unwrap();
    // Nothing can be saved, as if we were killed before.
    c.unsaved.all = true;
    fs::create_dir(dir.path().join("state.bin.tmp")).unwrap();
    c.drop_data_ops_within("f");
    c.push_op(JournalOp::Unlink { path: "f".into(), base: Some(base) });
    c.remove_and_save("f");
    assert!(c.get("f").is_none());
    drop(c);
    fs::remove_dir(dir.path().join("state.bin.tmp")).unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    assert_eq!(content(&c, "f").as_deref(), Some("old"));
    assert_eq!(c.journal(), &[JournalOp::Put { path: "f".into() }]);

    // Killed after it was saved, and before the data was deleted.
    c.drop_data_ops_within("f");
    c.push_op(JournalOp::Unlink { path: "f".into(), base: Some(base) });
    c.remove_and_save("f");
    assert!(!c.data_path("f").exists());
    fs::write(c.data_path("f"), "old").unwrap();
    drop(c);
    let c = Cache::open(dir.path()).unwrap();
    assert!(c.get("f").is_none() && !c.data_path("f").exists());
}

/// A file that was left over does not keep a directory from getting its name.
#[test]
fn directory_takes_the_place_of_a_left_over_file() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    fs::write(c.data_path("d"), "x").unwrap();
    c.create_data_dir("d").unwrap();
    assert!(c.data_path("d").is_dir());
}

#[test]
fn removal_keeps_needed_renames() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    // Server file f: uploaded change queued, renamed to g, then g removed.
    c.push_op(JournalOp::Put { path: "f".into() });
    c.journal_rename("f", "g", false);
    c.drop_data_ops_within("g");
    c.push_op(JournalOp::Unlink { path: "g".into(), base: None });
    assert_eq!(c.journal(), &[
        JournalOp::Rename { from: "f".into(), to: "g".into() },
        JournalOp::Unlink { path: "g".into(), base: None },
    ]);
    // A server file moved into a local-only directory that is then removed.
    let mut c = Cache::open(&dir.path().join("2")).unwrap();
    c.push_op(JournalOp::Mkdir { path: "new".into(), perm: 0o755 });
    c.push_op(JournalOp::Put { path: "new/local".into() });
    c.journal_rename("old.txt", "new/old.txt", false);
    c.drop_ops_within("new");
    // It is removed below its new name first, which here was left out.
    assert_eq!(c.journal(), &[
        JournalOp::Mkdir { path: "new".into(), perm: 0o755 },
        JournalOp::Rename { from: "old.txt".into(), to: "new/old.txt".into() },
        JournalOp::Rmdir { path: "new".into() },
    ]);
    // Nothing of the server was ever in it.
    c.set_journal(vec![
        JournalOp::Mkdir { path: "new".into(), perm: 0o755 },
        JournalOp::Mkdir { path: "new/x".into(), perm: 0o755 },
    ]);
    c.drop_ops_within("new");
    assert_eq!(c.journal(), &[]);
}

fn cached_file(c: &mut Cache, path: &str, size: usize, access_ms: u64, count: u64, cached_ms: u64) {
    let mut e = Entry::new(file_attr(size as u64));
    e.has_data = true;
    e.content = Some(e.attr.version);
    e.last_access_ms = access_ms;
    e.access_count = count;
    e.cached_at_ms = cached_ms;
    c.insert(path, e);
    fs::write(c.data_path(path), vec![0u8; size]).unwrap();
}

/// a: 100 B, old access, many opens, newest download
/// b: 300 B, recent access, few opens, oldest download
/// c: 200 B, middle in everything
fn three_files(dir: &Path) -> Cache {
    let mut c = Cache::open(dir).unwrap();
    cached_file(&mut c, "a", 100, 1, 50, 30);
    cached_file(&mut c, "b", 300, 3, 1, 10);
    cached_file(&mut c, "c", 200, 2, 10, 20);
    c
}

fn evicted(c: &Cache) -> Vec<&str> {
    let mut v: Vec<&str> = ["a", "b", "c"].into_iter().filter(|p| !c.get(p).unwrap().has_data).collect();
    v.sort();
    v
}

#[test]
fn ops_of_a_former_entry_are_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    let removal = JournalOp::Unlink { path: "f".into(), base: None };
    let put = |p: &str| JournalOp::Put { path: p.into() };
    // Server file "f" removed, then created again locally.
    c.set_journal(vec![removal.clone(), put("f"), put("x")]);
    c.journal_rename("f", "g", true);
    assert_eq!(c.journal(), &[removal.clone(), put("x"), put("g")]);
    c.set_journal(vec![removal.clone(), put("f"), put("x")]);
    c.drop_ops_within("f");
    assert_eq!(c.journal(), &[removal, put("x")]);
    // Server file moved away, then its name reused.
    let away = JournalOp::Rename { from: "f".into(), to: "old".into() };
    c.set_journal(vec![away.clone(), put("f")]);
    c.journal_rename("f", "g", true);
    assert_eq!(c.journal(), &[away, put("g")]);
}

#[test]
fn replacing_a_file_is_one_upload() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    let put = |p: &str| JournalOp::Put { path: p.into() };
    for local_only in [false, true] {
        let target = Entry::new(file_attr(5));
        let base = target.removal_base();
        c.insert("doc", target);
        let mut tmp = Entry::new(file_attr(7));
        tmp.has_data = true;
        tmp.dirty = true;
        tmp.local_only = local_only;
        let tmp_base = tmp.removal_base();
        c.insert("tmp", tmp);
        fs::write(c.data_path("tmp"), b"content").unwrap();
        c.set_journal(vec![put("doc"), put("tmp")]);
        c.replace_file("tmp", "doc").unwrap();

        let mut want = vec![put("doc")];
        if !local_only {
            want.push(JournalOp::Unlink { path: "tmp".into(), base: tmp_base });
        }
        assert_eq!(c.journal(), &want[..]);
        let e = c.get("doc").unwrap();
        assert!(e.dirty && !e.local_only && e.content == base && e.dirty_blocks.is_none());
        assert_eq!(fs::read(c.data_path("doc")).unwrap(), b"content");
        assert!(c.get("tmp").is_none());
    }
}

#[test]
fn removals_have_a_base_version() {
    // Only listed: the version seen there.
    let mut e = Entry::new(file_attr(5));
    assert_eq!(e.removal_base(), Some(e.attr.version));
    // Cached: the version the user could read.
    let read = Version { size: 4, ..e.attr.version };
    e.content = Some(read);
    assert_eq!(e.removal_base(), Some(read));
}

#[test]
fn eviction_policies() {
    let none = HashSet::new();
    // Limit 450 of 600 bytes, evict down to 400.
    let cases = [
        (EvictionPolicy::Lru, vec!["a", "c"]),         // oldest access first: a (100) then c (200)
        (EvictionPolicy::Lfu, vec!["b"]),              // fewest opens: b (300) is enough
        (EvictionPolicy::Fifo, vec!["b"]),             // oldest download: b
        (EvictionPolicy::LargestFirst, vec!["b"]),     // biggest: b
    ];
    for (policy, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let mut c = three_files(dir.path());
        assert_eq!(c.cached_bytes(), 600);
        let st = c.evict(450, 400.0 / 450.0, policy, &none);
        assert_eq!(evicted(&c), expected, "{policy:?}");
        assert_eq!(st.remaining, c.cached_bytes());
        assert!(st.remaining <= 400, "{policy:?}");
        for p in expected {
            assert!(!c.data_path(p).exists());
            assert!(c.get(p).is_some(), "metadata stays");
        }
    }
}

#[test]
fn eviction_spares_dirty_pinned_and_unlimited() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = three_files(dir.path());
    assert_eq!(c.evict(0, 0.9, EvictionPolicy::Lru, &HashSet::new()).evicted, 0, "0 = unlimited");
    assert_eq!(c.evict(600, 0.9, EvictionPolicy::Lru, &HashSet::new()).evicted, 0, "within limit");
    c.get_mut("a").unwrap().dirty = true;
    let pinned: HashSet<String> = ["c".to_string()].into();
    let st = c.evict(1, 0.9, EvictionPolicy::Lru, &pinned);
    assert_eq!(evicted(&c), vec!["b"]);
    assert_eq!(st.remaining, 300, "dirty and pinned data stay, limit exceeded");
}

#[test]
fn cache_dir_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let c = dir.path().join("m");
    Cache::open(&c).unwrap();
    assert_eq!(fs::metadata(&c).unwrap().permissions().mode() & 0o777, 0o700);
}

#[test]
fn incompatible_state_is_kept_aside() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("state.bin"), b"garbage").unwrap();
    let c = Cache::open(dir.path()).unwrap();
    assert!(c.journal().is_empty());
    let kept = fs::read_dir(dir.path()).unwrap().filter_map(|e| e.ok()).any(|e| {
        e.file_name().to_string_lossy().starts_with("state.bin.unreadable-")
    });
    assert!(kept);
}

#[test]
fn state_persists_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut c = Cache::open(dir.path()).unwrap();
        let mut e = Entry::new(file_attr(1));
        e.dirty = true;
        e.has_data = true;
        c.insert("f", e);
        fs::write(c.data_path("f"), "x").unwrap();
        c.save().unwrap();
    }
    let c = Cache::open(dir.path()).unwrap();
    assert_eq!(c.journal(), &[JournalOp::Put { path: "f".into() }]);
}

/// Names are checked where they arrive (`Remote::read_dir`). This is the
/// second line of defence, also for a state saved before that was done.
#[test]
fn odd_paths_stay_inside_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let victim = dir.path().join("victim");
    fs::create_dir_all(victim.join("sub")).unwrap();
    let mut c = Cache::open(&dir.path().join("cache")).unwrap();
    c.ensure_root();
    for name in [victim.to_str().unwrap(), "../../victim", "..", ".", "a/../../../victim"] {
        assert!(c.data_path(name).starts_with(dir.path().join("cache/data")));
        assert!(!c.data_path(name).components().any(|p| p == std::path::Component::ParentDir), "{name}");
        c.set_listing("", vec![DirEntry { name: name.into(), attr: file_attr(1), link: None, no_xattrs: false }]);
        c.set_listing("", vec![]);
        assert!(victim.join("sub").exists(), "{name}");
    }
    assert!(dir.path().join("cache/data").exists());
}

/// A file whose content `data` is cached as the server's version.
fn add_clean(c: &mut Cache, path: &str, data: &str) -> Version {
    let mut e = Entry::new(file_attr(data.len() as u64));
    e.attr.version.ino = 5;
    let v = e.attr.version;
    fs::write(c.data_path(path), data).unwrap();
    c.insert(path, e);
    c.get_mut(path).unwrap().set_synced(v);
    v
}

/// A file created offline and queued for upload.
fn add_unsent(c: &mut Cache, path: &str, data: &str) {
    fs::create_dir_all(c.data_path(path).parent().unwrap()).unwrap();
    fs::write(c.data_path(path), data).unwrap();
    let mut e = Entry::new(file_attr(data.len() as u64));
    (e.local_only, e.dirty, e.has_data) = (true, true, true);
    c.insert(path, e);
    c.push_op(JournalOp::Put { path: path.into() });
}

fn content(c: &Cache, path: &str) -> Option<String> {
    c.get(path).filter(|e| e.has_data)?;
    fs::read_to_string(c.data_path(path)).ok()
}

/// The client is killed during a rename, after it moved the data and before
/// it saved the state.
#[test]
fn unsaved_rename_loses_nothing() {
    for (what, to) in [("new name", None), ("clean target", Some(false)), ("unsent target", Some(true))] {
        for dir in [false, true] {
            if dir && to.is_some() {
                continue;
            }
            let tmp = tempfile::tempdir().unwrap();
            let mut c = Cache::open(tmp.path()).unwrap();
            let (from, file) = if dir { ("d", "d/f") } else { ("from", "from") };
            if dir {
                c.insert("d", Entry::empty_dir(synthetic_attr(FileKind::Dir, 0o755, 0)));
            }
            add_unsent(&mut c, file, "new");
            match to {
                Some(true) => add_unsent(&mut c, "to", "old"),
                Some(false) => drop(add_clean(&mut c, "to", "old")),
                None => {}
            }
            c.save().unwrap();
            let before = c.journal().to_vec();
            if to.is_some() {
                c.replace_file(from, "to").unwrap();
            } else {
                c.rename_tree(from, "to").unwrap();
                c.journal_rename(from, "to", true);
            }
            drop(c);

            let c = Cache::open(tmp.path()).unwrap();
            assert_eq!(content(&c, file).as_deref(), Some("new"), "{what}");
            assert_eq!(c.journal(), before, "{what}");
            match to {
                Some(true) => assert_eq!(content(&c, "to").as_deref(), Some("old"), "{what}"),
                // Fetched again at worst, but never the wrong content.
                Some(false) => assert_ne!(content(&c, "to").as_deref(), Some("new"), "{what}"),
                None => assert!(c.get("to").is_none(), "{what}"),
            }
        }
    }
}

/// The same with two files that are clean, of the same size.
#[test]
fn unsaved_rename_over_a_clean_file_does_not_mix_them_up() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = Cache::open(tmp.path()).unwrap();
    add_clean(&mut c, "from", "aaa");
    add_clean(&mut c, "to", "bbb");
    c.save().unwrap();
    c.rename_tree("from", "to").unwrap();
    drop(c);
    let c = Cache::open(tmp.path()).unwrap();
    assert_ne!(content(&c, "from").as_deref(), Some("bbb"));
    assert_ne!(content(&c, "to").as_deref(), Some("aaa"));
}

#[test]
fn saved_rename_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = Cache::open(tmp.path()).unwrap();
    add_unsent(&mut c, "from", "new");
    add_unsent(&mut c, "to", "old");
    c.save().unwrap();
    c.replace_file("from", "to").unwrap();
    c.save().unwrap();
    drop(c);
    let c = Cache::open(tmp.path()).unwrap();
    assert_eq!(content(&c, "to").as_deref(), Some("new"));
    assert!(c.get("from").is_none());
    assert!(!c.data_path("from").exists());
}

/// Another kind of object has taken the name on the server.
#[test]
fn local_changes_survive_a_change_of_kind_on_the_server() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = Cache::open(tmp.path()).unwrap();
    let dir = || synthetic_attr(FileKind::Dir, 0o755, 0);
    c.insert("d", Entry::empty_dir(dir()));
    add_unsent(&mut c, "d/f", "mine");
    add_unsent(&mut c, "f", "mine");
    c.insert("clean", Entry::empty_dir(dir()));
    c.update_attr("d", file_attr(1));
    c.update_attr("f", dir());
    c.update_attr("clean", file_attr(1));
    assert_eq!(content(&c, "d/f").as_deref(), Some("mine"));
    assert_eq!(content(&c, "f").as_deref(), Some("mine"));
    assert_eq!(c.get("f").unwrap().attr.kind, FileKind::File, "else it would not be uploaded");
    assert_eq!(c.get("clean").unwrap().attr.kind, FileKind::File);
}

/// Several versions of a file, even within a second.
#[test]
fn preserved_versions_do_not_replace_each_other() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = Cache::open(tmp.path()).unwrap();
    for data in ["one", "two", "three"] {
        add_unsent(&mut c, "f", data);
        c.preserve("f").unwrap();
        assert!(!c.get("f").unwrap().has_data);
    }
    let mut found: Vec<_> = c.conflict_files().iter().map(|(n, _)| fs::read_to_string(c.conflicts_dir().join(n)).unwrap()).collect();
    found.sort();
    assert_eq!(found, ["one", "three", "two"]);
}

/// While changes are queued the listing is that of the server with them
/// applied, whatever the directory was called before.
#[test]
fn queued_changes_are_merged_into_a_listing() {
    let tmp = tempfile::tempdir().unwrap();
    let mut c = Cache::open(tmp.path()).unwrap();
    for d in ["old", "old/sub"] {
        c.insert(d, Entry::new(synthetic_attr(FileKind::Dir, 0o755, 0)));
    }
    for f in ["old/removed", "old/a", "old/sub/x"] {
        c.insert(f, Entry::new(file_attr(1)));
    }
    c.remove_tree("old/removed");
    c.push_op(JournalOp::Unlink { path: "old/removed".into(), base: None });
    c.journal_rename("old/a", "old/b", false);
    c.rename_tree("old/a", "old/b").unwrap();
    c.journal_rename("old", "dir", false);
    c.rename_tree("old", "dir").unwrap();
    add_unsent(&mut c, "dir/new", "x");
    c.push_op(JournalOp::Put { path: "dir/sub/x".into() });

    assert!(!c.knows_children("dir"));
    let server_path = c.server_path("dir").unwrap();
    assert_eq!(server_path, "old");
    let on_server = ["a", "other", "removed", "sub"].map(|n| {
        let kind = if n == "sub" { FileKind::Dir } else { FileKind::File };
        DirEntry { name: n.into(), attr: synthetic_attr(kind, 0o644, 3), link: None, no_xattrs: false }
    });
    c.merge_listing("dir", on_server.into(), &c.queued_children(&server_path));
    let names: Vec<String> = c.children("dir").into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, ["b", "new", "other", "sub"]);
    assert!(c.get("dir/new").unwrap().local_only);
    assert!(c.knows_children("dir"));
    // It holds names the server does not have (yet).
    assert!(!c.listing_fresh("dir", Duration::from_secs(60)));

    c.push_op(JournalOp::Mkdir { path: "created".into(), perm: 0o755 });
    assert_eq!(c.server_path("created/below"), None);
}

/// Notes on written blocks, as after a crash: `boot` is that of the notes.
fn write_notes(dir: &Path, inode: u64, boot: &str, records: &[u8]) {
    fs::create_dir_all(dir.join("writing")).unwrap();
    fs::write(dir.join(format!("writing/{inode}")), [format!("{boot}\n").as_bytes(), records].concat()).unwrap();
}

fn blocks(list: &[u64]) -> BlockSet {
    let mut set = BlockSet::new();
    list.iter().for_each(|b| set.insert(*b));
    set
}

#[test]
fn notes_on_written_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let mut notes = WriteNotes::new(dir.path());
    notes.note(7, 2..4).unwrap();
    notes.note(7, 9..10).unwrap();
    notes.note(8, 0..0).unwrap();
    notes.note(9, 1..2).unwrap();
    notes.forget(9);
    let want = HashMap::from([(7, blocks(&[2, 3, 9])), (8, BlockSet::new())]);
    assert_eq!(WriteNotes::new(dir.path()).left_over(), want);
    // We ended while the last one was written.
    let file = dir.path().join("writing/7");
    let bytes = fs::read(&file).unwrap();
    fs::write(&file, &bytes[..bytes.len() - 1]).unwrap();
    assert_eq!(WriteNotes::new(dir.path()).left_over()[&7], blocks(&[2, 3]));
    // Nothing of what was not synced can be relied on after a power loss.
    write_notes(dir.path(), 7, "another boot", &bytes[bytes.len() - 32..]);
    assert_eq!(WriteNotes::new(dir.path()).left_over().get(&7), None);
}

/// A cache with the file `f` of four blocks, of which 0 and 1 were fetched and
/// 1 was changed. `change` is done before the crash.
fn crashed_while_writing(change: impl FnOnce(&mut Cache, u64)) -> (tempfile::TempDir, Cache) {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Cache::open(dir.path()).unwrap();
    let size = 4 * BLOCK_SIZE;
    let mut e = Entry::new(file_attr(size));
    e.attr.version.ino = 5;
    let v = e.attr.version;
    c.insert("f", e);
    let file = c.open_content("f", v).unwrap();
    let e = c.get_mut("f").unwrap();
    e.present = blocks(&[0, 1]);
    e.dirty_blocks = Some(blocks(&[1]));
    e.dirty = true;
    c.save().unwrap();
    change(&mut c, io_inode(&file.metadata().unwrap()));
    drop(c);
    let c = Cache::open(dir.path()).unwrap();
    (dir, c)
}

/// What was fetched may not have reached the disk, what is noted counts.
#[test]
fn incomplete_file_after_a_crash() {
    let put = JournalOp::Put { path: "f".into() };
    let (_dir, c) = crashed_while_writing(|c, inode| c.note_written(inode, 3..4).unwrap());
    let e = c.get("f").unwrap();
    assert!(e.is_incomplete() && e.dirty);
    assert_eq!((&e.present, e.dirty_blocks.as_ref()), (&blocks(&[1, 3]), Some(&blocks(&[1, 3]))));
    assert_eq!(c.journal(), std::slice::from_ref(&put));

    // Cut, which the state did not say yet.
    let (_dir, c) = crashed_while_writing(|c, _| {
        open_data(&c.data_path("f")).unwrap().set_len(2 * BLOCK_SIZE).unwrap();
    });
    assert_eq!(c.get("f").unwrap().kept_size(), 2 * BLOCK_SIZE);
    assert_eq!(c.journal(), [put]);
}

#[test]
fn incomplete_file_without_changes_is_clean_after_a_crash() {
    let (_dir, c) = crashed_while_writing(|c, _| {
        c.get_mut("f").unwrap().dirty_blocks = Some(BlockSet::new());
        c.save().unwrap();
    });
    let e = c.get("f").unwrap();
    assert!(!e.is_local() && !e.has_any_data());
    assert_eq!(c.journal(), []);
}

/// After the upload the file has the blocks that were here, and is only
/// complete if these are all.
#[test]
fn incomplete_file_after_its_upload() {
    let mut e = Entry::new(file_attr(4 * BLOCK_SIZE));
    e.content = Some(e.attr.version);
    e.dirty = true;
    e.present = blocks(&[0, 1]);
    e.dirty_blocks = Some(blocks(&[1]));
    let new = file_attr(6 * BLOCK_SIZE).version;
    let mut partly = e.clone();
    partly.set_synced(new);
    assert!(!partly.has_data && !partly.dirty);
    // All behind the old end was written here.
    assert_eq!((partly.content, &partly.present), (Some(new), &blocks(&[0, 1, 4, 5])));
    e.present = blocks(&[0, 1, 2, 3]);
    e.set_synced(new);
    assert!(e.has_data);
}

#[test]
fn inode_number_of_a_file_with_several_names() {
    let mut e = Entry::new(file_attr(3));
    e.attr.version.ino = 5;
    assert_eq!(e.shared_inode(), None);
    e.attr.nlink = 2;
    let number = e.shared_inode().unwrap();
    // The same after a restart.
    assert_eq!(e.clone().shared_inode(), Some(number));
    assert!(number >= 1 << 63);
    // Another file with the same number, on another file system.
    let mut other = e.clone();
    other.attr.ctime.nanos ^= 1;
    assert_ne!(other.shared_inode(), Some(number));
    e.dirty = true;
    assert_eq!(e.shared_inode(), None);
}
