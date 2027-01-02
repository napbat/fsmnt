//! Names: create, remove, link and move.

use fs_qnx6::{Qnx6AttributeChange, Qnx6Error, Qnx6FileType, Qnx6Object, Qnx6Times, Qnx6Writer};
use fsmnt_testkit::{SharedImage, checked_locks};

use crate::support::{LAYOUTS, NEW, SMALL, TIME, check, pattern};
use crate::volume::bytes;

fn open(image: &SharedImage) -> Qnx6Writer<SharedImage> {
    Qnx6Writer::new(image.clone(), checked_locks()).expect("open for writes")
}

fn names(volume: &Qnx6Writer<SharedImage>, path: &[u8]) -> Vec<String> {
    let entries = volume.read_directory(path).expect("list");
    let names = entries
        .into_iter()
        .map(|entry| String::from_utf8(entry.into_name()));
    names.map(|name| name.expect("UTF-8")).collect()
}

#[test]
fn an_empty_volume_passes_the_checker() {
    for layout in LAYOUTS {
        let found = check(&layout.build());
        assert_eq!(
            found.into_iter().collect::<Vec<_>>(),
            [("/.boot".into(), None)]
        );
    }
}

#[test]
fn names_of_all_lengths_come_back() {
    for layout in LAYOUTS {
        let image = SharedImage::new(layout.build());
        let volume = open(&image);
        let long = |length: usize| "\u{e9}".repeat(length / 2) + &"x".repeat(length % 2);
        let lengths = [1, 27, 28, 29, 300, 510];
        for length in lengths {
            volume
                .create_file(long(length).as_bytes(), &NEW)
                .expect("create");
        }
        let expected: Vec<_> = [".", "..", ".boot"]
            .map(String::from)
            .into_iter()
            .chain(lengths.map(long))
            .collect();
        assert_eq!(names(&volume, b"/"), expected);
        volume.flush().expect("flush");
        assert_eq!(check(&bytes(&image)).len(), 7);

        // The place of a removed name gets a new one, and the last one goes.
        for length in [29, 510] {
            volume
                .remove_file(long(length).as_bytes(), TIME)
                .expect("remove");
        }
        volume
            .create_file(long(31).as_bytes(), &NEW)
            .expect("create");
        volume.flush().expect("flush");
        assert_eq!(check(&bytes(&image)).len(), 6);
        assert!(volume.open(long(31).as_bytes()).is_ok());
        assert!(matches!(
            volume.open(long(510).as_bytes()),
            Err(Qnx6Error::NotFound)
        ));
    }
}

#[test]
fn a_name_that_qnx_does_not_permit_is_an_error() {
    let volume = open(&SharedImage::new(SMALL.build()));
    let long = [b'a'; 511];
    let names: [&[u8]; 7] = [b"", b"/", b".", b"..", b"a\0b", b"\xFF", &long];
    for name in names {
        let result = volume.create_file(name, &NEW);
        assert!(matches!(result, Err(Qnx6Error::InvalidName)), "{name:?}");
    }
    assert!(matches!(
        volume.create_file(b"a/b", &NEW),
        Err(Qnx6Error::NotFound)
    ));
    volume.create_file(b"a", &NEW).expect("create");
    assert!(matches!(
        volume.create_file(b"/a/", &NEW),
        Err(Qnx6Error::AlreadyExists)
    ));
    assert!(matches!(
        volume.create_file(b"a/b", &NEW),
        Err(Qnx6Error::NotADirectory(_))
    ));
}

#[test]
fn a_directory_grows_over_all_levels() {
    // 16 slots in a block, so 300 entries need an indirect block.
    let layout = fsmnt_testkit::qnx6::EmptyQnx6 {
        inodes: 400,
        blocks: 4000,
        ..SMALL
    };
    let image = SharedImage::new(layout.build());
    let volume = open(&image);
    volume.create_directory(b"d", &NEW).expect("create");
    for number in 0..300 {
        let path = format!("d/file {number}");
        volume.create_file(path.as_bytes(), &NEW).expect("create");
    }
    volume.flush().expect("flush");
    assert_eq!(check(&bytes(&image)).len(), 302);
    for number in 0..300 {
        let path = format!("d/file {number}");
        volume.remove_file(path.as_bytes(), TIME).expect("remove");
    }
    volume.remove_directory(b"d", TIME).expect("remove");
    volume.flush().expect("flush");
    assert_eq!(check(&bytes(&image)).len(), 1);
    // All blocks and inodes are free again.
    volume.flush().expect("flush");
    let fresh = open(&SharedImage::new(layout.build()));
    assert_eq!(volume.free_blocks(), fresh.free_blocks());
    assert_eq!(volume.free_inodes(), fresh.free_inodes());
}

#[test]
fn rename_moves_and_replaces() {
    let image = SharedImage::new(SMALL.build());
    let volume = open(&image);
    for path in ["a", "a/b", "c", "c/full"] {
        volume
            .create_directory(path.as_bytes(), &NEW)
            .expect("create");
    }
    for (path, seed) in [("f", 1), ("a/g", 2)] {
        let file = volume.create_file(path.as_bytes(), &NEW).expect("create");
        volume
            .write(&file, 0, &pattern(seed, 700), TIME)
            .expect("write");
    }
    let rename = |from: &str, to: &str, replace| {
        volume.rename(from.as_bytes(), to.as_bytes(), replace, TIME)
    };

    assert!(matches!(
        rename("f", "a/g", false),
        Err(Qnx6Error::AlreadyExists)
    ));
    assert!(matches!(
        rename("a", "a/b/x", false),
        Err(Qnx6Error::MoveIntoItself)
    ));
    rename("a", "a", true).expect("the same name");
    assert!(matches!(
        rename("a", "c", true),
        Err(Qnx6Error::DirectoryNotEmpty)
    ));
    assert!(matches!(
        rename("a", "f", true),
        Err(Qnx6Error::NotADirectory(_))
    ));
    assert!(matches!(
        rename("f", "a", true),
        Err(Qnx6Error::NotAFile(_))
    ));
    assert!(matches!(
        rename(".boot", "x", false),
        Err(Qnx6Error::SystemInode(2))
    ));
    assert!(matches!(rename("x", "y", false), Err(Qnx6Error::NotFound)));

    let long = "a new name with more than 27 bytes";
    rename("f", long, false).expect("rename");
    rename(long, "a/g", true).expect("replace");
    rename("a", "c/full", true).expect("replace an empty directory");
    rename("c/full/b", "b", false).expect("move a directory up");
    rename("b", "b", true).expect("keep the name");
    volume.flush().expect("flush");
    let found = check(&bytes(&image));
    let paths: Vec<_> = found.keys().map(String::as_str).collect();
    assert_eq!(paths, ["/.boot", "/b", "/c", "/c/full", "/c/full/g"]);
    assert_eq!(found["/c/full/g"], Some(pattern(1, 700)));
}

#[test]
fn links_share_an_inode() {
    let image = SharedImage::new(SMALL.build());
    let volume = open(&image);
    let file = volume.create_file(b"first", &NEW).expect("create");
    volume
        .create_link(b"first", b"second", TIME + 1)
        .expect("link");
    volume.write(&file, 0, b"both", TIME).expect("write");
    let inode = volume.inode(b"second").expect("inode");
    assert_eq!((inode.link_count(), inode.size()), (2, 4));
    assert!(matches!(
        volume.create_link(b".boot", b"x", TIME),
        Err(Qnx6Error::NotAFile(2))
    ));
    // Two names of one object: nothing happens.
    volume
        .rename(b"first", b"second", true, TIME)
        .expect("rename");
    volume.flush().expect("flush");
    let found = check(&bytes(&image));
    assert_eq!(found["/first"], found["/second"]);

    volume.remove_file(b"first", TIME).expect("remove");
    volume.write(&file, 4, b" are one", TIME).expect("write");
    volume.flush().expect("flush");
    assert_eq!(
        check(&bytes(&image))["/second"],
        Some(b"both are one".to_vec())
    );
}

#[test]
fn a_symbolic_link_keeps_its_target() {
    for layout in LAYOUTS {
        let image = SharedImage::new(layout.build());
        let volume = open(&image);
        for (name, length) in [("short", 3), ("long", 1023)] {
            let target = pattern(0, length);
            volume
                .create_symbolic_link(name.as_bytes(), &target, &NEW)
                .expect("link");
            assert_eq!(volume.read_link(name.as_bytes()).expect("read"), target);
            let handle = volume.open(name.as_bytes()).expect("open");
            let mut content = vec![0; length + 1];
            let count = volume.read(&handle, 0, &mut content).expect("read");
            assert_eq!(content[..count], target);
            assert!(volume.write(&handle, 0, b"x", TIME).is_err());
        }
        for target in [&b""[..], b"a\0", &[b'a'; 1024]] {
            let result = volume.create_symbolic_link(b"bad", target, &NEW);
            assert!(matches!(result, Err(Qnx6Error::InvalidLinkTarget)));
        }
        volume.flush().expect("flush");
        assert_eq!(check(&bytes(&image))["/long"], Some(pattern(0, 1023)));
        assert_eq!(volume.read_link(b"long").expect("read"), pattern(0, 1023));
        assert!(volume.read_link(b".boot").is_err());
        volume.remove_file(b"long", TIME).expect("remove");
        volume.flush().expect("flush");
        check(&bytes(&image));
    }
}

#[test]
fn a_directory_goes_only_when_it_is_empty() {
    let image = SharedImage::new(SMALL.build());
    let volume = open(&image);
    volume.create_directory(b"d", &NEW).expect("create");
    volume.create_file(b"d/f", &NEW).expect("create");
    assert!(matches!(
        volume.remove_directory(b"d", TIME),
        Err(Qnx6Error::DirectoryNotEmpty)
    ));
    assert!(matches!(
        volume.remove_directory(b"d/f", TIME),
        Err(Qnx6Error::NotADirectory(_))
    ));
    assert!(matches!(
        volume.remove_file(b"d", TIME),
        Err(Qnx6Error::NotAFile(_))
    ));
    assert!(matches!(
        volume.remove_directory(b"/", TIME),
        Err(Qnx6Error::InvalidName)
    ));
    assert!(matches!(
        volume.remove_directory(b".boot", TIME),
        Err(Qnx6Error::SystemInode(2))
    ));
    volume.remove_file(b"d/f", TIME).expect("remove");
    volume.remove_directory(b"d", TIME).expect("remove");
    volume.flush().expect("flush");
    assert_eq!(check(&bytes(&image)).len(), 1);
}

#[test]
fn attributes_change_alone() {
    for layout in LAYOUTS {
        let image = SharedImage::new(layout.build());
        let volume = open(&image);
        volume.create_file(b"f", &NEW).expect("create");
        let change = Qnx6AttributeChange {
            permissions: Some(0o177_751),
            gid: Some(9),
            times: Qnx6Times {
                accessed: Some(5),
                ..Qnx6Times::default()
            },
            ..Qnx6AttributeChange::default()
        };
        volume
            .set_attributes(b"f", &change, TIME + 2)
            .expect("change");
        for from_source in [false, true] {
            let inode = if from_source {
                volume.flush().expect("flush");
                let reader = fs_qnx6::Qnx6::new(image.clone()).expect("open");
                reader.resolve_path(b"f").expect("find")
            } else {
                volume.inode(b"f").expect("inode")
            };
            assert_eq!(inode.file_type(), Qnx6FileType::Regular);
            assert_eq!(inode.permissions(), 0o7751);
            assert_eq!((inode.uid(), inode.gid()), (7, 9));
            assert_eq!((inode.created_time(), inode.modified_time()), (TIME, TIME));
            assert_eq!((inode.accessed_time(), inode.changed_time()), (5, TIME + 2));
        }
    }
}

#[test]
fn a_handle_names_the_object_after_a_move() {
    let image = SharedImage::new(SMALL.build());
    let volume = open(&image);
    volume.create_directory(b"d", &NEW).expect("create");
    let file = volume.create_file(b"d/old", &NEW).expect("create");
    let directory = volume.open(b"d").expect("open");
    volume
        .rename(b"d/old", b"d/new", false, TIME)
        .expect("move");
    volume.rename(b"d", b"e", false, TIME).expect("move");
    // Another file has the old path.
    volume.create_directory(b"d", &NEW).expect("create");
    volume.create_file(b"d/old", &NEW).expect("create");

    for (read_only, permissions) in [(true, 0o444), (true, 0o444), (false, 0o644)] {
        let change = Qnx6AttributeChange {
            read_only: Some(read_only),
            permissions: (!read_only).then_some(0o644),
            ..Qnx6AttributeChange::default()
        };
        volume.set_attributes(&file, &change, TIME).expect("change");
        let inode = volume.inode(b"e/new").expect("inode");
        assert_eq!(inode.permissions(), permissions);
    }
    volume.create_link(&file, b"link", TIME).expect("link");
    assert_eq!(volume.inode(b"e/new").expect("inode").link_count(), 2);
    let mut names = Vec::new();
    volume
        .visit_directory(&directory, |name, inode| {
            names.push((name.to_vec(), inode.link_count()));
            Ok(())
        })
        .expect("list");
    assert_eq!(names, [(b"new".to_vec(), 2)]);

    volume.remove_file(b"e/new", TIME).expect("remove");
    assert!(volume.inode(&file).is_ok());
    volume.remove_file(b"link", TIME).expect("remove");
    let object = Qnx6Object::from(&file);
    assert!(matches!(volume.inode(object), Err(Qnx6Error::NotFound)));
    let result = volume.create_link(object, b"again", TIME);
    assert!(matches!(result, Err(Qnx6Error::NotFound)));
    let result = volume.create_at(&file, b"again", &NEW);
    assert!(matches!(result, Err(Qnx6Error::UnknownHandle)));
}
