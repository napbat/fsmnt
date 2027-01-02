//! Unit tests for the inode numbers.

use fuser::FileType;

use super::{Identity, Inodes, ROOT_INO};

const FILE: Identity = Identity {
    kind: FileType::RegularFile,
    id: None,
};
const DIRECTORY: Identity = Identity {
    kind: FileType::Directory,
    id: None,
};

fn file(id: u64) -> Identity {
    Identity {
        id: Some(id),
        ..FILE
    }
}

/// Find each component of `path`, and return the last number.
fn find(inodes: &mut Inodes, path: &str, identity: Identity) -> u64 {
    let (directories, name) = path.rsplit_once('/').unwrap_or(("", path));
    let parent = directories
        .split_terminator('/')
        .fold(ROOT_INO, |parent, name| {
            inodes
                .found(parent, name, DIRECTORY)
                .expect("a known parent")
        });
    inodes
        .found(parent, name, identity)
        .expect("a known parent")
}

#[test]
fn a_name_keeps_its_number() {
    let mut inodes = Inodes::new();
    let number = find(&mut inodes, "a/b/c", FILE);
    inodes.remember(number);
    inodes.forget(number, 1);
    assert_eq!(find(&mut inodes, "a/b/c", FILE), number);
    assert_eq!(inodes.path(number).as_deref(), Some("a/b/c"));
    assert_eq!(inodes.path(ROOT_INO).as_deref(), Some(""));
    assert_eq!(inodes.found(999, "x", FILE), None);
    assert_ne!(find(&mut inodes, "a/b/c", DIRECTORY), number);
}

#[test]
fn a_rename_moves_each_path_below_a_directory() {
    let mut inodes = Inodes::new();
    let moved = find(&mut inodes, "old/sub/file", FILE);
    let target = find(&mut inodes, "target", DIRECTORY);

    inodes.rename((ROOT_INO, "old"), (target, "new"));
    assert_eq!(inodes.path(moved).as_deref(), Some("target/new/sub/file"));
    assert_eq!(inodes.child(ROOT_INO, "old"), None);
}

#[test]
fn a_replaced_or_removed_number_lives_until_the_kernel_forgets_it() {
    for (first, second) in [(FILE, FILE), (file(20), file(21))] {
        let mut inodes = Inodes::new();
        let kept = find(&mut inodes, "kept", first);
        let replaced = find(&mut inodes, "replaced", second);
        inodes.remember(kept);
        inodes.remember(replaced);
        inodes.remember(replaced);

        inodes.rename((ROOT_INO, "kept"), (ROOT_INO, "replaced"));
        assert_eq!(inodes.child(ROOT_INO, "replaced"), Some(kept));
        assert_eq!(inodes.path(replaced), None);

        inodes.forget(replaced, 1);
        assert!(inodes.is_known(replaced));
        // The identifier can come back before the kernel forgets the old file.
        let new = inodes
            .created(ROOT_INO, "new", second)
            .expect("a known parent");
        assert_ne!(new, replaced);
        inodes.forget(replaced, 1);
        assert!(!inodes.entries.contains_key(&replaced));
        assert_eq!(find(&mut inodes, "new", second), new);

        inodes.remove(ROOT_INO, "replaced");
        inodes.forget(kept, 1);
        assert!(!inodes.entries.contains_key(&kept));
    }
}

#[test]
fn hard_links_are_one_file() {
    let mut inodes = Inodes::new();
    let number = find(&mut inodes, "a/first", file(50));
    assert_eq!(number, 50);
    inodes.remember(number);
    assert_eq!(find(&mut inodes, "b/second", file(50)), number);
    let directory = inodes.child(ROOT_INO, "b").expect("a directory");
    inodes.link(number, directory, "third");
    assert_eq!(inodes.names(number), 3);

    inodes.remove(directory, "third");
    inodes.remove(directory, "second");
    assert_eq!(inodes.path(number).as_deref(), Some("a/first"));
    // A directory with the same identifier is damage, and could make a cycle.
    let directory = Identity {
        id: Some(50),
        ..DIRECTORY
    };
    assert_ne!(find(&mut inodes, "a/directory", directory), number);
}

/// A program can move and replace files in the source, without the mount.
#[test]
fn a_change_in_the_source_is_seen() {
    let mut inodes = Inodes::new();
    let first = find(&mut inodes, "file", file(30));
    inodes.remember(first);
    let second = find(&mut inodes, "file", file(31));
    assert_ne!(second, first);
    assert_eq!(inodes.path(first), None);

    inodes.remember(second);
    assert_eq!(find(&mut inodes, "moved", file(31)), second);
    assert_eq!(inodes.path(second).as_deref(), Some("moved"));
}

#[test]
fn the_table_keeps_only_what_the_kernel_knows() {
    let mut inodes = Inodes::new();
    let directory = Identity {
        id: Some(10),
        ..DIRECTORY
    };
    let parent = find(&mut inodes, "directory", directory);
    inodes.remember(parent);
    for id in 100..200 {
        let name = id.to_string();
        assert_eq!(inodes.listed(parent, &name, Some(id)), Some(id));
        assert_eq!(inodes.child(parent, &name), None);
    }
    let child = inodes
        .found(parent, "100", file(100))
        .expect("a known parent");
    inodes.remember(child);
    inodes.forget(parent, 1);
    assert_eq!(inodes.path(child).as_deref(), Some("directory/100"));
    inodes.forget(child, 1);
    assert_eq!(inodes.entries.len(), 1);

    // Without an identifier, only the table can give the same number again.
    let listed = inodes.listed(ROOT_INO, "file", None).expect("a number");
    assert_eq!(find(&mut inodes, "file", FILE), listed);
}
