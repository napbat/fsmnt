use std::convert::Infallible;

use super::{FsTree, FsTreeBuilder, MAX_DEPTH, TreeMetadata};
use crate::{DirFilesystem, FsEntryFlags, FsError, TargetFilesystem};

const ROOT: u64 = 5;

fn directory() -> TreeMetadata {
    TreeMetadata {
        is_dir: true,
        ..TreeMetadata::default()
    }
}

fn file(size: u64) -> TreeMetadata {
    TreeMetadata {
        size,
        ..TreeMetadata::default()
    }
}

fn paths(tree: &FsTree) -> Vec<String> {
    let mut paths = Vec::new();
    let Ok(()) = tree.for_each_path(|path, entry| {
        assert_eq!(path, entry.path());
        paths.push(path.to_string());
        Ok::<_, Infallible>(())
    });
    paths
}

fn orphans(tree: &FsTree) -> Vec<String> {
    tree.entries()
        .filter(|entry| entry.is_orphan())
        .map(super::TreeEntry::path)
        .collect()
}

/// `top/sub/deep` and `top/file`, and `last` in the root. The content comes
/// before its directory.
fn sample() -> FsTree {
    let mut builder = FsTreeBuilder::new(ROOT);
    builder.add(10, 12, "deep", file(1));
    builder.add(11, 13, "file", file(2));
    builder.add(12, 13, "sub", directory());
    builder.add(13, ROOT, "top", directory());
    builder.add(14, ROOT, "last", file(4));
    builder.finish().expect("memory")
}

#[test]
fn entries_in_any_order_become_a_tree() {
    let tree = sample();
    assert_eq!(
        paths(&tree),
        ["top", "top/file", "top/sub", "top/sub/deep", "last"]
    );
    assert_eq!(orphans(&tree), [] as [&str; 0]);
    let root: Vec<_> = tree.root().map(super::TreeEntry::name).collect();
    assert_eq!(root, ["top", "last"]);
    let top = tree.root().next().expect("the first entry");
    assert!(top.parent().is_none());
    let children: Vec<_> = top.children().map(super::TreeEntry::name).collect();
    assert_eq!(children, ["file", "sub"]);
}

#[test]
fn one_pass_in_reverse_adds_up_each_directory() {
    let tree = sample();
    let mut totals = vec![0; tree.len()];
    for entry in tree.entries().rev() {
        totals[entry.index()] += entry.metadata().size;
        if let Some(parent) = entry.parent() {
            totals[parent.index()] += totals[entry.index()];
        }
    }
    let of = |name| {
        let entry = tree.entries().find(|entry| entry.name() == name);
        totals[entry.expect("the entry").index()]
    };
    assert_eq!([of("sub"), of("top"), of("last")], [1, 3, 4]);
}

#[test]
fn entries_without_a_way_to_the_root_are_orphans() {
    let mut builder = FsTreeBuilder::new(ROOT);
    builder.add(1, 99, "lost", directory());
    builder.add(2, 1, "below", file(0));
    // Two directories hold each other, and one holds itself.
    builder.add(3, 4, "x", directory());
    builder.add(4, 3, "y", directory());
    builder.add(5_000, 4, "z", file(0));
    builder.add(6, 6, "self", directory());
    // A file holds nothing.
    builder.add(7, ROOT, "file", file(0));
    builder.add(8, 7, "in a file", file(0));
    let tree = builder.finish().expect("memory");

    assert_eq!(paths(&tree), ["file"]);
    assert_eq!(tree.len(), 8, "no entry gets lost");
    let mut orphans = orphans(&tree);
    orphans.sort();
    assert_eq!(
        orphans,
        [
            "in a file",
            "lost",
            "lost/below",
            "self",
            "x",
            "x/y",
            "x/y/z"
        ]
    );
}

#[test]
fn a_chain_that_is_too_deep_is_cut() {
    let length = u64::try_from(MAX_DEPTH).expect("fits") + 10;
    let mut builder = FsTreeBuilder::new(0);
    for id in 1..=length {
        builder.add(id, id - 1, "d", directory());
    }
    let tree = builder.finish().expect("memory");
    assert_eq!(paths(&tree).len(), MAX_DEPTH + 1);
    assert_eq!(orphans(&tree).len(), 9);
}

#[test]
fn the_content_of_a_system_file_is_a_system_file() {
    let mut builder = FsTreeBuilder::new(ROOT);
    builder.add(1, 2, "journal", file(0));
    builder.add(
        2,
        ROOT,
        "system",
        TreeMetadata {
            flags: FsEntryFlags::SYSTEM_FILE,
            ..directory()
        },
    );
    let tree = builder.finish().expect("memory");
    assert!(
        tree.entries()
            .all(|entry| entry.metadata().flags == FsEntryFlags::SYSTEM_FILE)
    );
}

#[test]
fn an_error_of_the_caller_ends_the_visit() {
    let mut calls = 0;
    let result = sample().for_each_path(|_, _| {
        calls += 1;
        Err("stop")
    });
    assert_eq!((result, calls), (Err("stop"), 1));
}

#[test]
fn a_host_directory_has_a_tree() {
    let host = tempfile::tempdir().expect("temp dir");
    std::fs::create_dir_all(host.path().join("a/b")).expect("directories");
    std::fs::create_dir(host.path().join("empty")).expect("directory");
    std::fs::write(host.path().join("a/b/file"), b"12345").expect("file");

    let tree = DirFilesystem::new(host.path()).tree().expect("read all");
    let mut found = paths(&tree);
    found.sort();
    assert_eq!(found, ["a", "a/b", "a/b/file", "empty"]);
    let file = tree.entries().find(|entry| entry.name() == "file");
    assert_eq!(file.expect("the file").metadata().size, 5);
    assert_eq!(tree.unreadable(), 0);

    let missing = DirFilesystem::new(host.path().join("missing"));
    assert!(missing.tree().is_err(), "the root must be readable");
}

#[test]
fn a_path_finds_its_entry() {
    let mut builder = FsTreeBuilder::new(ROOT);
    builder.add(1, ROOT, "Top", directory());
    builder.add(2, 1, "FILE", file(1));
    builder.add(3, 1, "File", file(2));
    builder.add(4, ROOT, "\u{c4}rger", file(3));
    let tree = builder.finish().expect("memory");
    for (path, size) in [
        ("Top/File", Some(2)),
        ("top/FILE", Some(1)),
        ("/Top//file/", Some(1)),
        ("\u{e4}RGER", Some(3)),
        ("Top/other", None),
        ("Top/File/below", None),
        ("", None),
    ] {
        let found = tree.find(path).map(|entry| entry.metadata().size);
        assert_eq!(found, size, "{path}");
    }
    let names = |path| {
        let entries = tree.list(path)?;
        Some(entries.map(super::TreeEntry::name).collect::<Vec<_>>())
    };
    assert_eq!(names(""), names("/"));
    assert_eq!(names("").map(|names| names.len()), Some(2));
    assert_eq!(names("top").map(|names| names.len()), Some(2));
    assert_eq!(names("Top/File"), Some(Vec::new()));
    assert_eq!(names("Top/other"), None);
}

#[test]
fn a_file_number_and_an_allocated_size_can_be_unknown() {
    let mut builder = FsTreeBuilder::new(ROOT);
    let known = TreeMetadata {
        file_id: Some(0),
        allocated: Some(0),
        ..file(7)
    };
    builder.add(1, ROOT, "known", known);
    builder.add(2, ROOT, "unknown", file(7));
    let tree = builder.finish().expect("memory");
    let metadata: Vec<_> = tree.entries().map(super::TreeEntry::metadata).collect();
    assert_eq!(metadata, [known, file(7)]);
}

#[test]
fn the_caller_sees_the_progress_and_can_cancel() {
    let host = tempfile::tempdir().expect("temp dir");
    std::fs::create_dir(host.path().join("a")).expect("directory");
    std::fs::create_dir(host.path().join("b")).expect("directory");
    let filesystem = DirFilesystem::new(host.path());
    let mut reports = Vec::new();
    let mut stop_at_one = |done: u64, _: u64| {
        reports.push(done);
        done < 1
    };
    let result = filesystem.tree_with_progress(&mut stop_at_one);
    assert!(matches!(result, Err(FsError::Cancelled)), "{result:?}");
    assert_eq!(reports, [0, 1]);
}

#[test]
#[cfg(unix)]
fn the_second_name_of_a_host_file_is_a_hard_link() {
    let host = tempfile::tempdir().expect("temp dir");
    std::fs::write(host.path().join("a"), b"12345").expect("file");
    std::fs::hard_link(host.path().join("a"), host.path().join("b")).expect("link");
    std::fs::write(host.path().join("c"), b"12345").expect("file");
    let tree = DirFilesystem::new(host.path()).tree().expect("read all");
    let links = tree
        .entries()
        .filter(|entry| entry.metadata().flags.contains(FsEntryFlags::HARD_LINK));
    assert_eq!(links.count(), 1);
}
