//! New files with their attributes, security descriptors, extended attributes and the label.

use fs_ntfs::structured_values::{NtfsEa, NtfsFileAttributeFlags, NtfsStandardInformation};
use fs_ntfs::{
    Ntfs, NtfsAttributeChange, NtfsAttributeType, NtfsCreate, NtfsEaChange, NtfsEaCondition,
    NtfsError, NtfsNewKind, NtfsTime, ntfs_secure_lookup,
};
use fsmnt_parser_core::io::ReadCursor;

use crate::support::{CLUSTER_SIZES, Open, pattern, time, with_file};

/// A user that Windows knows on each computer.
const USERS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 2, 0, 0];

/// A descriptor with an owner, and with a list of one entry if `has_list`.
fn descriptor(has_list: bool) -> Vec<u8> {
    let control: u16 = if has_list { 0x9004 } else { 0x8000 };
    let list = [
        &[2, 0, 32, 0, 1, 0, 0, 0, 0, 0, 24, 0, 0xFF, 1, 0x1F, 0][..],
        &USERS,
    ]
    .concat();
    let mut bytes = vec![1, 0];
    bytes.extend(control.to_le_bytes());
    let list_start = if has_list { 36 } else { 0 };
    for offset in [20_u32, 0, 0, list_start] {
        bytes.extend(offset.to_le_bytes());
    }
    bytes.extend(USERS);
    if has_list {
        bytes.extend(list);
    }
    bytes
}

/// Returns the security descriptor of a file.
fn security(image: &[u8], path: &str) -> Vec<u8> {
    let id = with_file(image, path, |file, _| {
        file.info().expect("information").security_id()
    });
    let fs = &mut ReadCursor::new(image);
    let ntfs = Ntfs::new(fs).expect("open");
    let secure = ntfs.file(fs, 9).expect("$Secure");
    let mut entry = Vec::new();
    ntfs_secure_lookup(&secure, fs, id.expect("an identifier"), &mut entry).expect("descriptor");
    entry.split_off(20)
}

fn extended(image: &[u8], path: &str) -> Vec<(Vec<u8>, Vec<u8>)> {
    with_file(image, path, |file, fs| {
        let mut attributes = file.attributes();
        while let Some(item) = attributes.next(fs) {
            let item = item.expect("an attribute");
            let attribute = item.to_attribute().expect("an attribute");
            if attribute.ty().expect("a type") == NtfsAttributeType::EA {
                let list: NtfsEa = attribute.structured_value(fs).expect("a list");
                let entries = list.entries().map(|entry| entry.expect("an entry"));
                return entries
                    .map(|entry| (entry.name().to_vec(), entry.value().to_vec()))
                    .collect();
            }
        }
        Vec::new()
    })
}

#[test]
fn a_new_file_has_its_attributes() {
    for cluster_size in CLUSTER_SIZES {
        let open = Open::empty(cluster_size);
        let fs = &mut open.fs();
        let own = descriptor(true);
        let new = NtfsCreate {
            attributes: NtfsFileAttributeFlags::HIDDEN | NtfsFileAttributeFlags::DIRECTORY,
            modified: Some(time(500)),
            security: Some(&own),
            extended: &[(b"$LXUID", &[1, 2, 3, 4]), (b"$LXGID", &[0; 4])],
            ..NtfsCreate::new(NtfsNewKind::File)
        };
        open.writer
            .create(fs, "file", &new, time(1))
            .expect("create");
        for (name, kind) in [
            ("pipe", NtfsNewKind::Pipe),
            ("socket", NtfsNewKind::Socket),
            (
                "disk",
                NtfsNewKind::BlockDevice {
                    major: 8,
                    minor: 300,
                },
            ),
            (
                "link",
                NtfsNewKind::WslLink {
                    target: b"a\\b\xFF",
                },
            ),
        ] {
            let new = NtfsCreate::new(kind);
            open.writer.create(fs, name, &new, time(1)).expect("create");
        }
        let bad = NtfsCreate {
            security: Some(&own[..30]),
            ..NtfsCreate::new(NtfsNewKind::Directory)
        };
        let error = open.writer.create(fs, "bad", &bad, time(1));
        assert!(matches!(
            error,
            Err(NtfsError::InvalidSecurityDescriptor { .. })
        ));
        let image = open.close();
        with_file(&image, "file", |file, _| {
            let information: NtfsStandardInformation = file.info().expect("information");
            assert_eq!(
                information.file_attributes(),
                NtfsFileAttributeFlags::HIDDEN | NtfsFileAttributeFlags::ARCHIVE
            );
            assert_eq!(information.modification_time(), time(500));
            assert_eq!(information.creation_time(), time(1));
        });
        assert_eq!(extended(&image, "file").len(), 2);
        let found = security(&image, "file");
        let list = usize::from(found[16]);
        assert_eq!(found[list..list + 32], own[36..]);
        // The group comes from the directory.
        assert_ne!(found[8..12], [0; 4]);
        assert_eq!(
            extended(&image, "disk"),
            [(b"$LXDEV".to_vec(), vec![8, 0, 0, 0, 44, 1, 0, 0])]
        );
        let target = with_file(&image, "link", |file, fs| {
            let point = file.reparse_point(fs).expect("a point").expect("valid");
            let link = point.as_lx_symlink().expect("a link of WSL");
            link.target_path_bytes().to_vec()
        });
        assert_eq!(target, b"a\\b\xFF");
    }
}

#[test]
fn a_descriptor_changes_only_its_parts() {
    let open = Open::empty(4096);
    let fs = &mut open.fs();
    let file = open.create("file", b"");
    open.create("other", b"");
    let set = |descriptor: &[u8]| {
        let fs = &mut open.fs();
        open.writer
            .set_security_descriptor(fs, &file, descriptor, time(2))
    };
    set(&descriptor(true)).expect("set");
    open.writer
        .rename(fs, "file", "moved", false, time(3))
        .expect("rename");
    // Without a list, the one from before stays.
    set(&descriptor(false)).expect("set through the handle");
    let mut bad = descriptor(true);
    bad[36 + 10] = 200;
    for bad in [&bad[..], &[], &descriptor(true)[..40]] {
        assert!(matches!(
            set(bad),
            Err(NtfsError::InvalidSecurityDescriptor { .. })
        ));
    }
    open.writer
        .set_security_descriptor(fs, "", &descriptor(true), time(2))
        .expect("set the one of the root directory");
    let child = open.create("child", b"");
    drop((file, child));
    let image = open.close();
    let found = security(&image, "moved");
    assert_eq!(found[2..4], [4, 0x90]);
    assert_eq!(found.len(), security(&image, "moved").len());
    let list = usize::from(found[16]);
    assert_eq!(found[list..list + 32], descriptor(true)[36..]);
    assert_ne!(security(&image, "other"), found);
}

#[test]
fn extended_attributes_grow_out_of_the_record() {
    use NtfsEaCondition::{Always, Missing, Present};

    for cluster_size in CLUSTER_SIZES {
        let open = Open::empty(cluster_size);
        let fs = &mut open.fs();
        let file = open.create("file", b"content");
        let large = pattern(3, 30_000);
        let change = |name, value, condition| NtfsEaChange {
            name,
            value,
            condition,
        };
        for (change, expected) in [
            (change(&b"first"[..], Some(&b"1"[..]), Missing), true),
            (change(b"FIRST", Some(b"2"), Missing), false),
            (change(b"second", Some(b"2"), Present), false),
            (change(b"large", Some(&large), Always), true),
            (change(b"First", Some(b""), Present), true),
            (change(b"none", None, Present), false),
        ] {
            let done = open
                .writer
                .change_extended_attributes(fs, &file, &[change], time(2));
            assert_eq!(done.expect("change"), expected);
        }
        let too_large = vec![1; 40_000];
        for (name, value) in [(&b""[..], &b""[..]), (b"a:b", b""), (b"x", &too_large)] {
            let change = [NtfsEaChange::set(name, value)];
            let result = open
                .writer
                .change_extended_attributes(fs, "file", &change, time(2));
            assert!(result.is_err());
        }
        open.writer.flush(fs).expect("flush");
        let image = open.image();
        assert_eq!(
            extended(&image, "file"),
            [
                (b"LARGE".to_vec(), large.clone()),
                (b"FIRST".to_vec(), Vec::new())
            ]
        );
        let all = [b"LARGE", b"FIRST"].map(|name| change(name, None, Present));
        open.writer
            .change_extended_attributes(fs, &file, &all, time(2))
            .expect("remove");
        drop(file);
        open.writer
            .remove_file(fs, "file", time(3))
            .expect("remove");
        open.close();
    }
}

#[test]
fn the_label_changes() {
    let open = Open::empty(4096);
    let fs = &mut open.fs();
    for label in ["A label of 32 units: 9abcdef01234", "\u{e4}\u{1f600}", ""] {
        let label: String = label.chars().take(32).collect();
        open.writer.set_label(fs, &label, time(1)).expect("set");
        let ntfs = Ntfs::new(fs).expect("open");
        let name = ntfs.volume_name(fs).expect("a label").expect("valid");
        assert_eq!(name.name().to_string_lossy(), label);
    }
    let long = "x".repeat(33);
    let error = open.writer.set_label(fs, &long, time(1));
    assert!(matches!(error, Err(NtfsError::InvalidName)));
    open.close();
}

/// A program that unpacks an archive writes a file, and then sets its time.
#[test]
fn a_time_from_a_program_replaces_the_one_of_a_write() {
    let open = Open::empty(4096);
    let fs = &mut open.fs();
    let file = open.create("file", &pattern(1, 10_000));
    open.writer
        .write(fs, &file, 0, b"new", time(5))
        .expect("write");
    let times = open.writer.unwritten_times().expect("memory");
    assert_eq!(times.len(), 1);
    assert_eq!(times[0].1, time(5));
    let change = NtfsAttributeChange {
        modified: Some(time(1)),
        ..NtfsAttributeChange::default()
    };
    open.writer
        .set_attributes(fs, &file, &change, time(6))
        .expect("set the time");
    assert_eq!(open.writer.unwritten_times().expect("memory"), []);
    drop(file);
    let image = open.close();
    let found = with_file(&image, "file", |file, _| -> NtfsTime {
        file.info().expect("information").modification_time()
    });
    assert_eq!(found, time(1));
}
