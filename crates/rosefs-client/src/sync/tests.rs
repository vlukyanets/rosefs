use std::sync::{Arc, mpsc};

use rosefs_proto::*;

use crate::{blocks::*, cache::*, remote::*};
use super::*;
use super::{conflict::utc_stamp, queue::next_ops};

#[test]
fn dependent_ops_wait_for_postponed_ones() {
    let put = |p: &str| JournalOp::Put { path: p.into() };
    let rename = |a: &str, b: &str| JournalOp::Rename { from: a.into(), to: b.into() };
    let version = rosefs_proto::Version { ino: 7, ..synthetic_attr(FileKind::File, 0, 1).version };
    let unlink = |p: &str| JournalOp::Unlink { path: p.into(), base: Some(version) };
    let order = |journal: &[JournalOp], stuck: &JournalOp| {
        let (mut journal, mut postponed, mut done) = (journal.to_vec(), HashSet::new(), Vec::new());
        loop {
            let ops = next_ops(&journal, &postponed);
            match ops.first() {
                None => return done,
                Some(op) if op == stuck => drop(postponed.insert(op.clone())),
                Some(_) => {
                    journal.retain(|op| !ops.contains(op));
                    done.extend(ops);
                }
            }
        }
    };
    let all = [put("x"), rename("a", "b"), rename("b", "c"), put("c"), put("d/c"), put("bb")];
    assert_eq!(order(&all, &put("none")), all);
    assert_eq!(order(&all, &all[1]), [put("x"), put("d/c"), put("bb")]);
    // Below or above a postponed path.
    assert_eq!(order(&[rename("d", "e"), put("e/f"), put("f")], &rename("d", "e")), [put("f")]);
    assert_eq!(order(&[put("d/f"), rename("d", "e"), put("e/g")], &put("d/f")), []);
    // Both halves of a replacement are postponed.
    let removal = unlink("b");
    assert_eq!(order(&[removal.clone(), rename("a", "b"), put("a"), put("f")], &removal), [put("f")]);
    assert_eq!(next_ops(&[removal.clone(), rename("a", "b")], &HashSet::new()).len(), 2);
}
use crate::{blocks::BlockSet, cache::synthetic_attr};

#[test]
fn conflict_names() {
    let n = conflict_name("dir/report.final.pdf", "laptop");
    assert!(n.starts_with("dir/report.final (conflict from laptop "), "{n}");
    assert!(n.ends_with(").pdf"));
    let n = conflict_name(".bashrc", "pc");
    assert!(n.starts_with(".bashrc (conflict from pc "), "{n}");
    assert!(!n.contains(':'));
}

#[test]
fn upload_plans() {
    let mb = 1 << 20;
    let mut e = Entry::new(synthetic_attr(FileKind::File, 0o644, 10 * mb));
    e.content = Some(e.attr.version);
    e.has_data = true;
    // Unknown changes or no base: full upload.
    assert_eq!(plan_upload(&e, 10 * mb), UploadPlan::full(10 * mb));
    // One changed block in the middle.
    let mut d = BlockSet::new();
    d.insert(5);
    e.dirty_blocks = Some(d);
    let p = plan_upload(&e, 10 * mb);
    assert_eq!(p.mode, UploadMode::Patch { keep: 10 * mb });
    assert_eq!(p.ranges, vec![(5 * BLOCK_SIZE, BLOCK_SIZE)]);
    // Appended data is sent, truncated data is not taken from the server.
    let p = plan_upload(&e, 10 * mb + 100);
    assert_eq!(p.ranges, vec![(5 * BLOCK_SIZE, BLOCK_SIZE), (10 * mb, 100)]);
    e.keep_limit = Some(9 * mb);
    let p = plan_upload(&e, 10 * mb);
    assert_eq!(p.mode, UploadMode::Patch { keep: 9 * mb });
    assert_eq!(p.ranges, vec![(5 * BLOCK_SIZE, BLOCK_SIZE), (9 * mb, mb)]);
    // Mostly rewritten: full upload.
    let mut d = BlockSet::new();
    d.insert_range(0..30);
    e.dirty_blocks = Some(d);
    assert_eq!(plan_upload(&e, 10 * mb).mode, UploadMode::Full);
    // Unless the others are not here.
    e.has_data = false;
    e.dirty = true;
    let p = plan_upload(&e, 10 * mb);
    assert_eq!((p.mode, p.bytes()), (UploadMode::Patch { keep: 9 * mb }, 30 * BLOCK_SIZE + mb));
    e.has_data = true;
    // Local-only files have no base.
    e.local_only = true;
    assert_eq!(plan_upload(&e, 10 * mb).mode, UploadMode::Full);
}

#[test]
fn range_locks_exclude_overlapping_paths() {
    let locks = Arc::new(RangeLocks::default());
    let g = locks.lock(&["a/b"]);
    let _independent = locks.lock(&["a/c", "d"]);
    let (tx, rx) = mpsc::channel();
    let l = locks.clone();
    let t = std::thread::spawn(move || {
        let _g = l.lock(&["a"]);
        tx.send(()).unwrap();
    });
    assert!(rx.recv_timeout(Duration::from_millis(100)).is_err(), "parent must wait");
    drop(g);
    drop(_independent);
    rx.recv_timeout(Duration::from_secs(2)).unwrap();
    t.join().unwrap();
}

#[test]
fn stamps() {
    assert_eq!(utc_stamp(0), "1970-01-01 00-00-00");
    assert_eq!(utc_stamp(1_709_210_096), "2024-02-29 12-34-56");
    assert_eq!(utc_stamp(1_798_761_599), "2026-12-31 23-59-59");
}
