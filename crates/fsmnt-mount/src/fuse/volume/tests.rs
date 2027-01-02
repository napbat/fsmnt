//! Unit tests for a volume over a host directory, without a mount.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use fsmnt_vfs::{
    AttributeWrite, DeviceNumber, DirFilesystem, FsError, MountAccess, MountConfig, NewKind,
};
use fuser::FileType;
use tempfile::TempDir;

use super::{AttributeChange, New, Value, Volume};
use crate::fuse::inodes::ROOT_INO;
use crate::paused::{Paused, Point};

/// A writable volume over a new directory.
fn writable() -> (TempDir, Volume) {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let fs = DirFilesystem::new_writable(directory.path());
    let config = MountConfig::new("dir", "test").with_access(MountAccess::ReadWrite);
    let volume = Volume::new(Box::new(fs), &config);
    (directory, volume)
}

/// Describes a new entry of the user that runs the test.
fn new(mode: u32) -> New {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let owner = fs::metadata(directory.path()).expect("stat");
    New {
        mode,
        uid: owner.uid(),
        gid: owner.gid(),
    }
}

/// Create a file with `content`, close it, and return its number.
fn create(volume: &Volume, parent: u64, name: &str, content: &[u8]) -> u64 {
    let (attr, _) = volume
        .create(parent, name, new(0o644), true, false)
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
        .create(ROOT_INO, "file", new(0o644), true, false)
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

    let error = volume.create(ROOT_INO, "file", new(0o644), true, false);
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
        .create_node(ROOT_INO, "folder", NewKind::Directory, new(0o755))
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
        .create_node(ROOT_INO, "folder", NewKind::Directory, new(0o755))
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

/// Read a directory from `offset` on, in answers with room for two entries. Return the
/// names and the offsets after them.
fn names(volume: &Volume, handle: u64, mut offset: u64, described: bool) -> Vec<(String, u64)> {
    let mut found = Vec::new();
    loop {
        let mut answer = Vec::new();
        let mut add = |name: &str, next: u64| {
            let has_room = answer.len() < 2;
            if has_room {
                answer.push((name.to_string(), next));
            }
            has_room
        };
        if described {
            volume.list_described(ROOT_INO, handle, offset, |entry| {
                add(entry.name, entry.next)
            })
        } else {
            volume.list(ROOT_INO, handle, offset, |entry| {
                add(entry.name, entry.next)
            })
        }
        .expect("list the directory");
        let Some((_, next)) = answer.last() else {
            return found;
        };
        offset = *next;
        found.append(&mut answer);
    }
}

/// `rm -r` removes the entries of a directory while it reads them.
#[test]
fn a_listing_goes_on_during_changes_until_it_is_rewound() {
    for described in [false, true] {
        let (_directory, volume) = writable();
        for name in ["a", "b", "c", "d", "e"] {
            create(&volume, ROOT_INO, name, b"");
        }
        let handle = volume.open_directory(ROOT_INO).expect("open");
        let all = names(&volume, handle, 0, described);
        assert_eq!(all.len(), 7);
        assert_eq!((&*all[0].0, &*all[1].0), (".", ".."));
        let removed = [&*all[2].0, &*all[3].0];
        for name in removed {
            volume.remove_file(ROOT_INO, name).expect("remove");
        }
        assert_eq!(names(&volume, handle, all[3].1, described), all[4..]);
        assert_eq!(names(&volume, handle, all[6].1, described), []);

        create(&volume, ROOT_INO, "new", b"");
        let again = names(&volume, handle, 0, described);
        assert_eq!(again.len(), 6);
        assert!(again.iter().any(|(name, _)| name == "new"));
        assert!(!again.iter().any(|(name, _)| removed.contains(&&**name)));
        volume.release_directory(handle);
        assert!(volume.state().listings.is_empty());
    }
}

/// The kernel forgets an entry one time for each answer that had it.
#[test]
fn a_listing_with_attributes_counts_only_the_entries_that_the_kernel_gets() {
    let (_directory, volume) = writable();
    create(&volume, ROOT_INO, "first", b"data");
    create(&volume, ROOT_INO, "second", b"data");
    let handle = volume.open_directory(ROOT_INO).expect("open");
    let mut taken = Vec::new();
    volume
        .list_described(ROOT_INO, handle, 2, |entry| {
            let has_room = taken.is_empty();
            if has_room {
                assert_eq!((entry.attr.size, entry.is_valid), (4, true));
                taken.push(entry.attr.ino.0);
            }
            has_room
        })
        .expect("list the directory");
    for name in ["first", "second"] {
        let ino = volume.lookup(ROOT_INO, name).expect("find").ino.0;
        // One of `create`, one of this lookup, and one of the listing.
        let references = if taken == [ino] { 3 } else { 2 };
        volume.forget(ino, references - 1);
        assert!(volume.state().inodes.is_known(ino), "{name}");
        volume.forget(ino, 1);
        assert!(!volume.state().inodes.is_known(ino), "{name}");
    }
}

#[test]
fn attributes_change() {
    let (directory, volume) = writable();
    let ino = create(&volume, ROOT_INO, "file", b"");
    let modified = UNIX_EPOCH + Duration::from_secs(1_000_000);
    let change = AttributeChange {
        mode: Some(0o4555),
        modified: Some(modified),
        ..AttributeChange::default()
    };
    let attr = volume.set_attributes(ino, &change).expect("change");
    assert_eq!((attr.perm, attr.mtime), (0o4555, modified));
    let host = fs::metadata(directory.path().join("file")).expect("stat");
    assert_eq!(
        (host.ino(), host.mode() & 0o7777),
        (attr.ino.0, u32::from(attr.perm))
    );

    assert!(volume.check_write(ino, 0).is_ok());
    let refused = volume.check_write(ino, 1);
    assert!(matches!(refused, Err(FsError::PermissionDenied(_))));
    assert!(volume.check_run(ino).is_ok());
    let change = AttributeChange {
        mode: Some(0o600),
        ..AttributeChange::default()
    };
    volume.set_attributes(ino, &change).expect("change");
    assert!(volume.check_write(ino, 1).is_ok());
    assert!(volume.check_run(ino).is_err());

    let (readonly, _) = volume
        .create(ROOT_INO, "readonly", new(0o444), true, false)
        .expect("create a read-only file");
    assert_eq!(readonly.perm, 0o444);
    volume
        .write(readonly.ino.0, 0, b"x")
        .expect("the creator can write");
}

/// A user must not put a program into a file that runs with the rights of another user.
#[test]
fn a_change_takes_the_set_id_bits_away() {
    let (directory, volume) = writable();
    let ino = create(&volume, ROOT_INO, "file", b"");
    volume.open(ino, true, false).expect("open");
    let mode = || {
        let host = fs::metadata(directory.path().join("file")).expect("stat");
        host.mode() & 0o7777
    };
    let owner = fs::metadata(directory.path()).expect("stat").uid();
    // The second time, the volume must look again.
    for (before, after) in [(0o6755, 0o755), (0o6745, 0o2745), (0o4711, 0o711)] {
        for by_owner in [false, true] {
            let change = AttributeChange {
                mode: Some(before),
                ..AttributeChange::default()
            };
            volume.set_attributes(ino, &change).expect("chmod");
            assert_eq!(mode(), before);
            if by_owner {
                let change = AttributeChange {
                    uid: Some(owner),
                    ..AttributeChange::default()
                };
                volume.set_attributes(ino, &change).expect("chown");
            } else {
                volume.clear_ids(ino).expect("before a write");
            }
            assert_eq!(mode(), after);
        }
    }
    volume.release(ino);
}

#[test]
fn a_hard_link_is_the_same_file() {
    let (directory, volume) = writable();
    let ino = create(&volume, ROOT_INO, "first", b"data");
    let linked = volume.link(ino, ROOT_INO, "second").expect("link");
    assert_eq!((linked.ino.0, linked.nlink), (ino, 2));
    fs::hard_link(
        directory.path().join("first"),
        directory.path().join("third"),
    )
    .expect("link in the source");
    let third = volume.lookup(ROOT_INO, "third").expect("find");
    assert_eq!((third.ino.0, third.nlink), (ino, 3));

    // Each name leads to the one open file.
    volume.open(ino, true, false).expect("open");
    volume.remove_file(ROOT_INO, "first").expect("remove");
    volume.write(ino, 4, b" more").expect("write");
    assert_eq!(volume.attributes(ino).expect("attributes").nlink, 2);
    for name in ["second", "third"] {
        assert_eq!(host(&directory, name), b"data more");
        volume.remove_file(ROOT_INO, name).expect("remove");
    }
    assert_eq!(volume.attributes(ino).expect("attributes").nlink, 0);
    assert_eq!(read(&volume, ino), b"data more");
    volume.release(ino);
}

#[test]
fn a_symbolic_link_is_not_its_target() {
    let (directory, volume) = writable();
    create(&volume, ROOT_INO, "file", b"data");
    for (name, target) in [("link", "file"), ("broken", "not there")] {
        let kind = NewKind::Symlink {
            target: target.as_bytes(),
            is_dir: false,
        };
        let attr = volume
            .create_node(ROOT_INO, name, kind, new(0o777))
            .expect("create a link");
        assert_eq!(attr.kind, FileType::Symlink);
        assert_eq!(attr.size, target.len() as u64);
        let ino = attr.ino.0;
        assert_eq!(volume.read_link(ino).expect("target"), target.as_bytes());

        let time = UNIX_EPOCH + Duration::from_secs(1_000);
        let change = AttributeChange {
            modified: Some(time),
            ..AttributeChange::default()
        };
        volume.set_attributes(ino, &change).expect("set the time");
        let host = fs::symlink_metadata(directory.path().join(name)).expect("stat");
        assert_eq!(host.mtime(), 1_000);
        volume.remove_file(ROOT_INO, name).expect("remove");
    }
    let file = fs::metadata(directory.path().join("file")).expect("stat");
    assert_ne!(file.mtime(), 1_000, "the target keeps its time");
}

#[test]
fn a_directory_gives_its_group_bit_to_a_new_directory() {
    let (_directory, volume) = writable();
    let parent = volume
        .create_node(ROOT_INO, "shared", NewKind::Directory, new(0o2775))
        .expect("create");
    assert_eq!(parent.perm, 0o2775);
    let child = volume
        .create_node(parent.ino.0, "child", NewKind::Directory, new(0o700))
        .expect("create");
    assert_eq!((child.perm, child.gid), (0o2700, parent.gid));
    let pipe = volume.create_node(parent.ino.0, "pipe", NewKind::Pipe, new(0o640));
    if cfg!(target_os = "linux") {
        let pipe = pipe.expect("create a pipe");
        assert_eq!((pipe.kind, pipe.perm), (FileType::NamedPipe, 0o640));
    }
    let device = NewKind::CharDevice(DeviceNumber { major: 1, minor: 3 });
    // Only an administrator can do this on the host.
    if let Ok(device) = volume.create_node(parent.ino.0, "device", device, new(0o600)) {
        assert_eq!((device.kind, device.rdev), (FileType::CharDevice, 0x103));
    }
}

#[test]
fn extended_attributes_reach_the_source() {
    let (_directory, volume) = writable();
    let ino = create(&volume, ROOT_INO, "file", b"");
    volume.open(ino, true, false).expect("open");
    let name = b"user.comment";
    // The second time, the file has no name any more.
    for has_name in [true, false] {
        if !has_name {
            volume.remove_file(ROOT_INO, "file").expect("remove");
        }
        let set = |value: &[u8], write| volume.set_attribute(ino, name, value, write);
        assert!(!set(b"x", AttributeWrite::Replace).expect("set"));
        assert!(set(b"value", AttributeWrite::Create).expect("set"));
        assert!(!set(b"x", AttributeWrite::Create).expect("set"));
        let list = volume.attribute_list(ino).expect("list");
        assert!(list.split(|byte| *byte == 0).any(|found| found == name));
        for (limit, value) in [
            (0, Value::Size(5)),
            (4, Value::TooLong),
            (5, Value::Data(b"value".to_vec())),
            (100, Value::Data(b"value".to_vec())),
        ] {
            let read = volume.attribute(ino, name, limit).expect("read");
            assert_eq!(read, Some(value));
        }
        assert!(volume.remove_attribute(ino, name).expect("remove"));
        assert!(!volume.remove_attribute(ino, name).expect("remove"));
        assert_eq!(volume.attribute(ino, name, 9).expect("read"), None);
    }
    volume.release(ino);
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
            volume
                .create(root, "new", new(0o644), true, false)
                .map(drop),
        ),
        (
            "mkdir",
            volume
                .create_node(root, "new", NewKind::Directory, new(0o755))
                .map(drop),
        ),
        ("unlink", volume.remove_file(root, "file")),
        ("rmdir", volume.remove_directory(root, "folder")),
        ("rename", volume.rename((root, "file"), (root, "new"), true)),
    ] {
        assert!(matches!(result, Err(FsError::ReadOnly(_))), "{name}");
    }
    assert_eq!(host(&directory, "file"), b"data");
    assert!(directory.path().join("folder").exists());
}
