//! Names, attributes and handles.

use fs_apfs::{ApfsAttributeChange, ApfsError, ApfsNewKind, ApfsTimes, FileType};
use fsmnt_testkit::SharedImage;

use crate::check::{Object, check};
use crate::support::{FILLED, NEW, SENSITIVE, SMALL, TIME, bytes, empty, open, pattern};

#[test]
fn a_handle_outlives_its_names() {
    let image = SharedImage::new(empty(SMALL));
    let volume = open(&image);
    let file = volume.create_file("file", &NEW).expect("create");
    volume
        .write(&file, 0, &pattern(1, 30_000), TIME)
        .expect("write");
    volume.rename("file", "moved", false, TIME).expect("rename");
    volume.write(&file, 0, b"new", TIME).expect("write");
    let free = volume.free_blocks();
    volume.remove_file("moved", TIME).expect("remove");
    volume.flush().expect("flush");
    // A stop of the system now leaves no trace of the file.
    assert!(check(&bytes(&image)).is_empty());

    let mut expected = pattern(1, 30_000);
    expected[..3].copy_from_slice(b"new");
    let mut found = vec![0; 30_000];
    volume.read(&file, 0, &mut found).expect("read");
    assert!(found == expected);
    volume.write(&file, 29_999, b"more", TIME).expect("write");
    assert_eq!(volume.size(&file).expect("size"), 30_003);
    volume.read(&file, 3, &mut found).expect("read");
    assert!(found[..29_996] == expected[3..29_999]);
    drop(file);
    volume.flush().expect("flush");
    assert!(volume.free_blocks() >= free + 7);
    check(&bytes(&image));
}

#[test]
fn a_full_container_keeps_what_fits() {
    for name in [SMALL, SENSITIVE] {
        let image = SharedImage::new(empty(name));
        let volume = open(&image);
        let space = usize::try_from(volume.free_blocks()).expect("a small number") * 4096;
        let data = pattern(3, space + 1);
        let big = volume.create_file("big", &NEW).expect("create");
        let count = volume.write(&big, 0, &data, TIME).expect("write what fits");
        assert!(
            count < space && count + 100 * 4096 > space,
            "{count} {space}"
        );
        let result = (0..10_000).try_for_each(|number| {
            volume
                .create_file(&format!("a file {number}"), &NEW)
                .map(drop)
        });
        assert!(matches!(result, Err(ApfsError::NoSpace)), "{result:?}");
        volume.flush().expect("flush");
        let found = check(&bytes(&image));
        assert!(matches!(&found["/big"].0, Object::File(file) if data.starts_with(file)));

        // There is always room for a removal.
        volume.set_size(&big, 5000, TIME).expect("cut");
        volume.remove_file("big", TIME).expect("remove");
        drop(big);
        volume.flush().expect("flush");
        check(&bytes(&image));
        volume.create_file("again", &NEW).expect("create");
    }
}

#[test]
fn attributes_and_times_change_alone() {
    let image = SharedImage::new(empty(SMALL));
    let volume = open(&image);
    let times = ApfsTimes {
        created: Some(1),
        modified: Some(2),
        accessed: Some(3),
    };
    let new = fs_apfs::ApfsNewObject { times, ..NEW };
    let file = volume.create_file("file", &new).expect("create");
    let (number, inode) = volume.inode("file").expect("find");
    assert_eq!(
        (inode.create_time, inode.mod_time, inode.access_time),
        (1, 2, 3)
    );
    assert_eq!(
        (inode.owner, inode.group, inode.permissions()),
        (7, 8, 0o644)
    );

    volume.write(&file, 0, b"text", TIME + 5).expect("write");
    let change = ApfsAttributeChange {
        read_only: Some(true),
        uid: Some(70_000),
        ..ApfsAttributeChange::default()
    };
    volume
        .set_attributes(&file, &change, TIME + 6)
        .expect("change");
    let (same, inode) = volume.inode(&file).expect("find");
    assert_eq!(same, number);
    assert_eq!((inode.mod_time, inode.change_time), (TIME + 5, TIME + 6));
    assert_eq!(
        (inode.owner, inode.group, inode.permissions()),
        (70_000, 8, 0o444)
    );
    volume.flush().expect("flush");
    check(&bytes(&image));
}

#[test]
fn attributes_read_in_parts() {
    let image = SharedImage::new(empty(FILLED[0]));
    let volume = open(&image);
    volume
        .set_attribute("text", "small", Some(b"0123456789"), |_| true, TIME)
        .expect("store");
    for name in ["small", "a large value"] {
        let whole = check(&bytes(&image));
        let mut content = vec![0; 100_000];
        let read = |offset, buffer: &mut [u8]| {
            let count = volume.read_attribute("text", name, offset, buffer);
            count.expect("read").expect("the attribute is there")
        };
        let count = read(0, &mut content);
        if let Some(expected) = whole["/text"].1.get(name) {
            assert!(content[..count] == **expected);
        }
        let mut part = vec![0; 5];
        assert_eq!(read(count as u64 - 7, &mut part), 5);
        assert_eq!(part, content[count - 7..count - 2]);
        assert_eq!(read(count as u64 - 2, &mut part), 2);
        assert_eq!(read(count as u64 + 9, &mut part), 0);
    }
    let missing = volume.read_attribute("text", "none", 0, &mut []);
    assert_eq!(missing.expect("look"), None);
}

#[test]
fn special_files_have_their_types() {
    let image = SharedImage::new(empty(SMALL));
    let volume = open(&image);
    let kinds = [
        (ApfsNewKind::Pipe, FileType::Fifo),
        (ApfsNewKind::Socket, FileType::Socket),
        (ApfsNewKind::CharDevice(5, 1), FileType::CharDevice),
        (ApfsNewKind::BlockDevice(200, 70_000), FileType::BlockDevice),
    ];
    for (index, (kind, expected)) in kinds.into_iter().enumerate() {
        let path = format!("{index}");
        volume.create(&path, kind, &NEW).expect("create");
        let (_, inode) = volume.inode(path.as_str()).expect("find");
        assert_eq!(inode.file_type(), expected);
    }
    volume.flush().expect("flush");
    assert_eq!(check(&bytes(&image)).len(), 4);
}

#[test]
fn a_wrong_request_changes_nothing() {
    let image = SharedImage::new(empty(SMALL));
    let volume = open(&image);
    volume
        .create("d", ApfsNewKind::Directory, &NEW)
        .expect("create");
    volume.create_file("d/f", &NEW).expect("create");
    volume.flush().expect("flush");
    let before = check(&bytes(&image));
    let long = "n".repeat(256);
    for name in ["", ".", "d/..", "a\0b", long.as_str()] {
        let result = volume.create_file(name, &NEW);
        assert!(matches!(result, Err(ApfsError::InvalidName)), "{result:?}");
    }
    let result = volume.create_file("D", &NEW);
    assert!(matches!(result, Err(ApfsError::AlreadyExists)));
    let result = volume.create_file("d/f/g", &NEW);
    assert!(matches!(result, Err(ApfsError::NotADirectory)));
    let result = volume.rename("d", "d/e", false, TIME);
    assert!(matches!(result, Err(ApfsError::MoveIntoItself)));
    let result = volume.remove_directory("d", TIME);
    assert!(matches!(result, Err(ApfsError::NotEmpty)));
    let result = volume.remove_file("d", TIME);
    assert!(matches!(result, Err(ApfsError::NotAFile)));
    let result = volume.create_link("d", "e", TIME);
    assert!(matches!(result, Err(ApfsError::NotAFile)));
    let result = volume.set_attribute("d", "com.apple.fs.symlink", Some(b"x"), |_| true, TIME);
    assert!(matches!(result, Err(ApfsError::InvalidName)));
    let result = volume.set_attribute("d", "a", Some(&[0; 3805]), |_| true, TIME);
    assert!(matches!(result, Err(ApfsError::NoSpace)));
    for target in [&b""[..], b"a\0", &[b'a'; 4000]] {
        let result = volume.create("link", ApfsNewKind::SymbolicLink(target), &NEW);
        assert!(
            matches!(result, Err(ApfsError::InvalidLinkTarget)),
            "{result:?}"
        );
    }
    volume.flush().expect("flush");
    assert_eq!(check(&bytes(&image)), before);
}
