//! Unit tests for the inode numbers.

use super::{Inodes, ROOT_INO};

/// Insert each component of `path`, and return the last number.
fn insert(inodes: &mut Inodes, path: &str) -> u64 {
    path.split('/').fold(ROOT_INO, |parent, name| {
        inodes.insert(parent, name).expect("a known parent")
    })
}

#[test]
fn a_name_keeps_its_number() {
    let mut inodes = Inodes::new();
    let file = insert(&mut inodes, "a/b/c");
    assert_eq!(insert(&mut inodes, "a/b/c"), file);
    assert_eq!(inodes.path(file).as_deref(), Some("a/b/c"));
    assert_eq!(inodes.path(ROOT_INO).as_deref(), Some(""));
    assert_eq!(inodes.insert(999, "x"), None);
}

#[test]
fn a_rename_moves_each_path_below_a_directory() {
    let mut inodes = Inodes::new();
    let file = insert(&mut inodes, "old/sub/file");
    let target = insert(&mut inodes, "target");

    inodes.rename((ROOT_INO, "old"), (target, "new"));
    assert_eq!(inodes.path(file).as_deref(), Some("target/new/sub/file"));
    assert_eq!(inodes.child(ROOT_INO, "old"), None);
}

#[test]
fn a_replaced_or_removed_number_lives_until_the_kernel_forgets_it() {
    let mut inodes = Inodes::new();
    let kept = insert(&mut inodes, "kept");
    let replaced = insert(&mut inodes, "replaced");
    inodes.remember(replaced);
    inodes.remember(replaced);

    inodes.rename((ROOT_INO, "kept"), (ROOT_INO, "replaced"));
    assert_eq!(inodes.child(ROOT_INO, "replaced"), Some(kept));
    assert_eq!(inodes.path(replaced), None);

    inodes.forget(replaced, 1);
    assert!(inodes.entries.contains_key(&replaced));
    inodes.forget(replaced, 1);
    assert!(!inodes.entries.contains_key(&replaced));

    inodes.remove(ROOT_INO, "replaced");
    assert!(!inodes.entries.contains_key(&kept));
    assert_ne!(insert(&mut inodes, "replaced"), kept);
}
