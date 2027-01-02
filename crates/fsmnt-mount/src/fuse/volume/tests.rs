//! Unit tests for a volume over a host directory, without a mount.

use std::fs;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use fsmnt_vfs::{DirFilesystem, FsError, MountAccess, MountConfig};
use fuser::FileType;
use tempfile::TempDir;

use super::{AttributeChange, ROOT_INO, Volume};
use crate::paused::{Paused, Point};

/// A writable volume over a new directory.
fn writable() -> (TempDir, Volume) {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let fs = DirFilesystem::new_writable(directory.path());
    let config = MountConfig::new("dir", "test").with_access(MountAccess::ReadWrite);
    let volume = Volume::new(Box::new(fs), &config);
    (directory, volume)
}

/// Create a file with `content`, close it, and return its number.
fn create(volume: &Volume, parent: u64, name: &str, content: &[u8]) -> u64 {
    let (attr, _) = volume
        .create(parent, name, 0o644, true, false)
        .expect("create a file");
    let ino = attr.ino.0;
    assert_eq!(
        volume.write(ino, 0, content).expect("write the file"),
        content.len()
    );
    volume.release(ino);
    ino
}

/// Read a file the way that the kernel does.
fn read(volume: &Volume, ino: u64) -> Vec<u8> {
    let mut buffer = vec![0; 64];
    volume.open(ino, false, false).expect("open a file");
    let count = volume.read(ino, 0, &mut buffer).expect("read a file");
    volume.release(ino);
    buffer.truncate(count);
    buffer
}

fn host(directory: &TempDir, path: impl AsRef<Path>) -> Vec<u8> {
    fs::read(directory.path().join(path)).expect("read the host file")
}

#[test]
fn a_file_is_created_written_and_truncated() {
    let (directory, volume) = writable();
    let (created, _) = volume
        .create(ROOT_INO, "file", 0o644, true, false)
        .expect("create a file");
    let ino = created.ino.0;
    assert_eq!((created.size, created.perm, created.nlink), (0, 0o644, 1));

    volume.write(ino, 0, b"hello").expect("write");
    volume.write(ino, 7, b"!").expect("write beyond the end");
    volume.sync(ino).expect("flush");
    assert_eq!(volume.attributes(ino).expect("attributes").size, 8);
    assert_eq!(host(&directory, "file"), b"hello\0\0!");

    for size in [2, 4] {
        let change = AttributeChange {
            size: Some(size),
            ..AttributeChange::default()
        };
        let attr = volume.set_attributes(ino, &change).expect("set the size");
        assert_eq!(attr.size, size);
    }
    assert_eq!(read(&volume, ino), b"he\0\0");
    volume.release(ino);

    let error = volume.create(ROOT_INO, "file", 0o644, true, false);
    assert!(matches!(error, Err(FsError::AlreadyExists(_))), "{error:?}");
}

#[test]
fn a_reader_sees_the_writes_of_another_program() {
    let (_directory, volume) = writable();
    let ino = create(&volume, ROOT_INO, "file", b"old");

    volume.open(ino, false, false).expect("open for reads");
    let error = volume.write(ino, 0, b"x");
    assert!(error.is_err(), "no program opened the file for writes");

    volume.open(ino, true, false).expect("open for writes");
    volume.write(ino, 0, b"newer").expect("write");
    volume.release(ino);
    assert_eq!(read(&volume, ino), b"newer");
    volume.release(ino);
    assert!(volume.state().open_files.is_empty());
}

#[test]
fn a_rename_replaces_a_file_that_is_still_open() {
    let (directory, volume) = writable();
    let new = create(&volume, ROOT_INO, "new", b"new content");
    let old = create(&volume, ROOT_INO, "file", b"old");
    volume
        .open(old, true, false)
        .expect("keep the old file open");

    let refused = volume.rename((ROOT_INO, "new"), (ROOT_INO, "file"), false);
    assert!(
        matches!(refused, Err(FsError::AlreadyExists(_))),
        "{refused:?}"
    );
    volume
        .rename((ROOT_INO, "new"), (ROOT_INO, "file"), true)
        .expect("replace the file");

    assert_eq!(host(&directory, "file"), b"new content");
    let found = volume.lookup(ROOT_INO, "file").expect("find the new file");
    assert_eq!(found.ino.0, new);
    let missing = volume.lookup(ROOT_INO, "new");
    assert!(matches!(missing, Err(FsError::NotFound(_))), "{missing:?}");

    // The old file has no name, and its handle still works.
    volume.write(old, 3, b"er").expect("write the old file");
    assert_eq!(read(&volume, old), b"older");
    let attr = volume.attributes(old).expect("attributes");
    assert_eq!((attr.size, attr.nlink), (5, 0));
    volume.release(old);
}

/// The kernel looks a name up and opens the file after that. A program that replaces the
/// file in between must not make the open fail.
#[test]
fn a_replaced_file_opens_until_the_kernel_forgets_it() {
    let (_directory, volume) = writable();
    create(&volume, ROOT_INO, "new", b"new");
    let old = create(&volume, ROOT_INO, "file", b"old");
    assert!(volume.state().open_files.is_empty());

    let refused = volume.rename((ROOT_INO, "new"), (ROOT_INO, "file"), false);
    assert!(refused.is_err());
    assert!(volume.state().open_files.is_empty());
    volume
        .rename((ROOT_INO, "new"), (ROOT_INO, "file"), true)
        .expect("replace the file");
    for _ in 0..2 {
        assert_eq!(read(&volume, old), b"old");
    }
    assert_eq!(volume.attributes(old).expect("attributes").nlink, 0);
    volume.forget(old, 1);
    assert!(volume.state().open_files.is_empty());
    assert!(volume.open(old, false, false).is_err());
}

/// An open finds the path first. It must not open another file that gets this path.
#[test]
fn an_open_gets_the_file_that_the_kernel_found() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let (fs, gate) = Paused::new(directory.path());
    let config = MountConfig::new("dir", "test").with_access(MountAccess::ReadWrite);
    let volume = Volume::new(Box::new(fs), &config);
    for write in [false, true] {
        create(&volume, ROOT_INO, "new", b"new");
        let old = create(&volume, ROOT_INO, "file", b"old");
        let (opened, renamed) = gate.overlap(
            Point::Opens,
            || volume.open(old, write, false),
            || volume.rename((ROOT_INO, "new"), (ROOT_INO, "file"), true),
        );
        opened.expect("open the old file");
        renamed.expect("replace the file");
        assert_eq!(read(&volume, old), b"old");
        volume.release(old);
        volume
            .remove_file(ROOT_INO, "file")
            .expect("remove the file");
    }
}

/// The size of a file without a name comes only from what the volume stored.
#[test]
fn a_write_during_a_removal_counts() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let (fs, gate) = Paused::new(directory.path());
    let config = MountConfig::new("dir", "test").with_access(MountAccess::ReadWrite);
    let volume = Volume::new(Box::new(fs), &config);
    let ino = create(&volume, ROOT_INO, "file", b"data");
    volume.open(ino, true, false).expect("open the file");
    let (removed, written) = gate.overlap(
        Point::HasMetadata,
        || volume.remove_file(ROOT_INO, "file"),
        || volume.write(ino, 4, b" and more"),
    );
    removed.expect("remove the file");
    assert_eq!(written.expect("write the file"), 9);
    assert_eq!(volume.attributes(ino).expect("attributes").size, 13);
    volume.release(ino);
}

#[test]
fn a_renamed_directory_moves_the_open_files_in_it() {
    let (directory, volume) = writable();
    let folder = volume
        .create_directory(ROOT_INO, "folder")
        .expect("create a directory");
    assert_eq!((folder.kind, folder.perm), (FileType::Directory, 0o755));
    let file = create(&volume, folder.ino.0, "file", b"one");
    volume.open(file, true, false).expect("open the file");

    volume
        .rename((ROOT_INO, "folder"), (ROOT_INO, "moved"), true)
        .expect("rename the directory");
    volume
        .write(file, 3, b" two")
        .expect("write after the move");
    assert_eq!(volume.attributes(file).expect("attributes").size, 7);
    assert_eq!(host(&directory, "moved/file"), b"one two");
    volume.release(file);

    volume
        .open(file, false, false)
        .expect("open at the new path");
    assert_eq!(read(&volume, file), b"one two");
    volume.release(file);
}

#[test]
fn a_removed_file_works_until_it_is_closed() {
    let (directory, volume) = writable();
    let ino = create(&volume, ROOT_INO, "file", b"data");
    volume.open(ino, true, false).expect("open the file");
    volume.remove_file(ROOT_INO, "file").expect("remove");
    assert!(!directory.path().join("file").exists());

    volume.write(ino, 4, b"base").expect("write");
    let change = AttributeChange {
        size: Some(6),
        ..AttributeChange::default()
    };
    let attr = volume.set_attributes(ino, &change).expect("truncate");
    assert_eq!((attr.size, attr.nlink), (6, 0));
    assert_eq!(read(&volume, ino), b"databa");
    volume.release(ino);

    let again = create(&volume, ROOT_INO, "file", b"");
    assert_ne!(again, ino, "a new file gets a new number");
}

#[test]
fn only_an_empty_directory_is_removed() {
    let (_directory, volume) = writable();
    let folder = volume
        .create_directory(ROOT_INO, "folder")
        .expect("create a directory")
        .ino
        .0;
    create(&volume, folder, "file", b"");

    let error = volume.remove_directory(ROOT_INO, "folder");
    assert!(
        matches!(error, Err(FsError::DirectoryNotEmpty(_))),
        "{error:?}"
    );
    volume.remove_file(folder, "file").expect("remove the file");
    volume
        .remove_directory(ROOT_INO, "folder")
        .expect("remove the directory");
    assert!(volume.lookup(ROOT_INO, "folder").is_err());
}

/// `rm -r` removes the entries of a directory while it reads them.
#[test]
fn a_listing_stays_the_same_until_it_is_rewound() {
    let (_directory, volume) = writable();
    for name in ["a", "b", "c"] {
        create(&volume, ROOT_INO, name, b"");
    }
    let handle = volume.open_directory();
    let names = |volume: &Volume, offset: usize| -> Vec<String> {
        volume
            .list(ROOT_INO, handle, offset)
            .expect("list the directory")
            .iter()
            .skip(offset)
            .map(|entry| entry.name.clone())
            .collect()
    };
    let all = names(&volume, 0);
    assert_eq!(all.len(), 5);
    volume.remove_file(ROOT_INO, "a").expect("remove");
    volume.remove_file(ROOT_INO, "b").expect("remove");

    assert_eq!(names(&volume, 3), all[3..]);
    assert_eq!(names(&volume, 9), Vec::<String>::new());
    assert_eq!(names(&volume, 0), [".", "..", "c"]);
    volume.release_directory(handle);
    assert!(volume.state().listings.is_empty());
}

#[test]
fn attributes_change() {
    let (_directory, volume) = writable();
    let ino = create(&volume, ROOT_INO, "file", b"");
    let modified = UNIX_EPOCH + Duration::from_secs(1_000_000);
    let change = AttributeChange {
        mode: Some(0o555),
        modified: Some(modified),
        ..AttributeChange::default()
    };
    let attr = volume.set_attributes(ino, &change).expect("change");
    assert_eq!((attr.perm, attr.mtime), (0o444, modified));

    let change = AttributeChange {
        mode: Some(0o600),
        ..AttributeChange::default()
    };
    let attr = volume.set_attributes(ino, &change).expect("change");
    assert_eq!(attr.perm, 0o644);

    let (readonly, _) = volume
        .create(ROOT_INO, "readonly", 0o444, true, false)
        .expect("create a read-only file");
    assert_eq!(readonly.perm, 0o444);
    volume
        .write(readonly.ino.0, 0, b"x")
        .expect("the creator can write");
}

#[test]
fn a_read_only_volume_refuses_each_change() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    fs::write(directory.path().join("file"), b"data").expect("write a file");
    fs::create_dir(directory.path().join("folder")).expect("create a directory");
    // The source can change, so only the configuration refuses.
    let fs = DirFilesystem::new_writable(directory.path());
    let volume = Volume::new(Box::new(fs), &MountConfig::new("dir", "test"));

    let file = volume.lookup(ROOT_INO, "file").expect("find the file");
    assert_eq!(file.perm, 0o444);
    let ino = file.ino.0;
    volume.open(ino, false, false).expect("open for reads");
    assert_eq!(read(&volume, ino), b"data");

    let change = AttributeChange {
        size: Some(0),
        ..AttributeChange::default()
    };
    let root = ROOT_INO;
    for (name, result) in [
        ("open", volume.open(ino, true, false).map(drop)),
        ("write", volume.write(ino, 0, b"x").map(drop)),
        ("truncate", volume.set_attributes(ino, &change).map(drop)),
        (
            "create",
            volume.create(root, "new", 0o644, true, false).map(drop),
        ),
        ("mkdir", volume.create_directory(root, "new").map(drop)),
        ("unlink", volume.remove_file(root, "file")),
        ("rmdir", volume.remove_directory(root, "folder")),
        ("rename", volume.rename((root, "file"), (root, "new"), true)),
    ] {
        assert!(matches!(result, Err(FsError::ReadOnly(_))), "{name}");
    }
    assert_eq!(host(&directory, "file"), b"data");
    assert!(directory.path().join("folder").exists());
}
