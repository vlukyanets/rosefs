use super::*;

/// The kernel only forgets what it has looked up: walking a large tree
/// must not leave an entry for every name in it.
#[test]
fn listed_names_are_not_kept() {
    let mut inodes = Inodes::new();
    let known = inodes.lookup("known");
    assert_eq!(inodes.listed("known"), known);
    let numbers: std::collections::HashSet<u64> = (0..100).map(|i| inodes.listed(&format!("f{i}"))).collect();
    assert_eq!(numbers.len(), 100, "they look like hard links");
    assert_eq!((inodes.paths.len(), inodes.inos.len()), (2, 2));
    let later = inodes.lookup("f1");
    assert!(later != known && inodes.path(later).unwrap() == "f1");
    inodes.forget(known, 1);
    inodes.forget(later, 1);
    assert_eq!((inodes.paths.len(), inodes.inos.len(), inodes.lookups.len()), (1, 1, 0));
}
