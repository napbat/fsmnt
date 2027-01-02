//! Extended attributes, access control lists, special files and the label.

use std::collections::BTreeMap;

use fsmnt_testkit::{Cursor, checked_locks};

use super::check::check;
use super::format::{EXT3, EXT4, LAYOUTS, Layout};
use super::model::{Random, pattern, time};
use crate::{
    Ext, ExtCreate, ExtDeviceId, ExtError, ExtHandle, ExtSpecialFile, ExtWriter, ExtXattrWrite,
};

const NOW: crate::ExtTimestamp = time(1_700_000_000);
const ANY: ExtXattrWrite = ExtXattrWrite::CreateOrReplace;

fn mode(mode: u16) -> ExtCreate {
    ExtCreate {
        mode,
        ..ExtCreate::default()
    }
}

fn open(layout: Layout) -> (ExtWriter, Cursor<Vec<u8>>) {
    let mut fs = Cursor::new(layout.format());
    let volume = ExtWriter::new(&mut fs, checked_locks()).unwrap();
    (volume, fs)
}

fn close(volume: &mut ExtWriter, mut fs: Cursor<Vec<u8>>) -> Vec<u8> {
    volume.finish(&mut fs, NOW).unwrap();
    check(fs.get_ref());
    fs.into_inner()
}

#[test]
fn attributes_agree_with_a_model() {
    for (seed, layout) in (1..).zip(LAYOUTS) {
        let (mut volume, mut fs) = open(layout);
        let free = volume.free_blocks(&mut fs, NOW).unwrap();
        let file = volume
            .create_file(&mut fs, "file", &mode(0o644), NOW)
            .unwrap();
        let mut random = Random::new(seed);
        let mut model = BTreeMap::new();
        for _ in 0..300 {
            let name = format!("user.{}", "n".repeat(1 + random.below(12)));
            if random.below(4) == 0 {
                let removed = volume.remove_xattr(&mut fs, &file, name.as_bytes(), NOW);
                assert_eq!(removed.unwrap(), model.remove(&name).is_some());
                continue;
            }
            let most = [8, 60, 400][random.below(3)];
            let value = pattern(random.below(200), random.below(most));
            match volume.set_xattr(&mut fs, &file, name.as_bytes(), &value, ANY, NOW) {
                Ok(stored) => {
                    assert!(stored);
                    model.insert(name, value);
                }
                Err(ExtError::AttributeTooLarge) => {
                    let size: usize = model.values().map(Vec::len).sum();
                    assert!(size + value.len() > 500, "{size}");
                }
                Err(error) => panic!("{error:?}"),
            }
            let found = volume.xattrs(&mut fs, &file).unwrap();
            let found: BTreeMap<String, Vec<u8>> = found
                .iter()
                .map(|found| (found.name().into(), found.value().to_vec()))
                .collect();
            assert!(found == model, "{layout:?}");
        }
        volume.flush(&mut fs).unwrap();
        check(fs.get_ref());
        volume.remove_file(&mut fs, "file", NOW).unwrap();
        drop(file);
        assert_eq!(volume.free_blocks(&mut fs, NOW).unwrap(), free);
        close(&mut volume, fs);
    }
}

#[test]
fn a_write_can_ask_for_a_new_or_an_old_attribute() {
    let (mut volume, mut fs) = open(EXT4);
    let file = volume.create_file(&mut fs, "a", &mode(0o644), NOW).unwrap();
    let mut set = |write| volume.set_xattr(&mut fs, &file, b"user.a", b"1", write, NOW);
    assert!(!set(ExtXattrWrite::Replace).unwrap());
    assert!(set(ExtXattrWrite::Create).unwrap());
    assert!(!set(ExtXattrWrite::Create).unwrap());
    assert!(set(ExtXattrWrite::Replace).unwrap());
    let error = volume.set_xattr(&mut fs, &file, b"other.a", b"1", ANY, NOW);
    assert!(matches!(error, Err(ExtError::InvalidAttribute { .. })));
    close(&mut volume, fs);
}

/// A list in the format of Linux programs.
fn list(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut bytes = 2_u32.to_le_bytes().to_vec();
    for (tag, perm, id) in entries {
        bytes.extend(tag.to_le_bytes());
        bytes.extend(perm.to_le_bytes());
        bytes.extend(id.to_le_bytes());
    }
    bytes
}

const NONE: u32 = u32::MAX;

fn mode_of(volume: &ExtWriter, fs: &mut Cursor<Vec<u8>>, file: &ExtHandle) -> u16 {
    volume.inode(fs, file).unwrap().mode() & 0o7777
}

#[test]
fn an_access_list_changes_the_mode_and_back() {
    const NAME: &[u8] = b"system.posix_acl_access";

    for layout in [EXT3, EXT4] {
        let (mut volume, mut fs) = open(layout);
        let file = volume
            .create_file(&mut fs, "a", &mode(0o4640), NOW)
            .unwrap();
        let named = list(&[
            (1, 7, NONE),
            (2, 6, 1000),
            (4, 4, NONE),
            (0x10, 6, NONE),
            (0x20, 1, NONE),
        ]);
        assert!(
            volume
                .set_xattr(&mut fs, &file, NAME, &named, ANY, NOW)
                .unwrap()
        );
        assert_eq!(mode_of(&volume, &mut fs, &file), 0o4761);
        let change = crate::ExtAttributeChange {
            mode: Some(0o600),
            ..Default::default()
        };
        volume.set_attributes(&mut fs, &file, &change, NOW).unwrap();
        let inode = volume.inode(&mut fs, &file).unwrap();
        let entries = volume.with_view(&mut fs, |_, view| inode.posix_acl_access(view));
        let entries = entries.unwrap().unwrap();
        assert_eq!(entries[3], crate::PosixAclEntry::Mask { perm: 0 });

        // A list that says no more than the mode is not stored.
        let plain = list(&[(1, 6, NONE), (4, 4, NONE), (0x20, 4, NONE)]);
        volume
            .set_xattr(&mut fs, &file, NAME, &plain, ANY, NOW)
            .unwrap();
        assert_eq!(mode_of(&volume, &mut fs, &file), 0o644);
        assert!(volume.xattrs(&mut fs, &file).unwrap().is_empty());

        for bad in [
            &list(&[(1, 6, NONE), (4, 4, NONE)])[..],
            &list(&[(4, 4, NONE), (1, 6, NONE), (0x20, 4, NONE)]),
            &list(&[(1, 6, NONE), (2, 4, 5), (4, 4, NONE), (0x20, 4, NONE)]),
            &list(&[(1, 8, NONE), (4, 4, NONE), (0x20, 4, NONE)]),
            &[2, 0, 0, 0, 1],
            &[1, 0, 0, 0],
        ] {
            let error = volume.set_xattr(&mut fs, &file, NAME, bad, ANY, NOW);
            assert!(matches!(error, Err(ExtError::InvalidAttribute { .. })));
        }
        close(&mut volume, fs);
    }
}

#[test]
fn a_new_file_gets_the_lists_and_the_group_of_its_directory() {
    const NAME: &[u8] = b"system.posix_acl_default";

    let (mut volume, mut fs) = open(EXT4);
    let top = ExtCreate {
        gid: 77,
        ..mode(0o2775)
    };
    let directory = volume.create_directory(&mut fs, "d", &top, NOW).unwrap();
    let default = list(&[
        (1, 7, NONE),
        (4, 5, NONE),
        (8, 7, 500),
        (0x10, 7, NONE),
        (0x20, 5, NONE),
    ]);
    volume
        .set_xattr(&mut fs, &directory, NAME, &default, ANY, NOW)
        .unwrap();
    let create = ExtCreate {
        gid: 1,
        ..mode(0o640)
    };
    let file = volume.create_file(&mut fs, "d/f", &create, NOW).unwrap();
    let below = volume
        .create_directory(&mut fs, "d/e", &mode(0o750), NOW)
        .unwrap();
    let link = volume
        .create_symlink(&mut fs, "d/l", "t", &create, NOW)
        .unwrap();
    for (handle, mode, names) in [
        (&file, 0o640, &["system.posix_acl_access"][..]),
        (
            &below,
            0o2750,
            &["system.posix_acl_default", "system.posix_acl_access"],
        ),
        (&link, 0o777, &[]),
    ] {
        let inode = volume.inode(&mut fs, handle).unwrap();
        assert_eq!((inode.mode() & 0o7777, inode.gid()), (mode, 77));
        let found = volume.xattrs(&mut fs, handle).unwrap();
        let found: Vec<_> = found.iter().map(crate::Xattr::name).collect();
        assert_eq!(found, names);
    }
    let inode = volume.inode(&mut fs, &file).unwrap();
    let entries = volume.with_view(&mut fs, |_, view| inode.posix_acl_access(view));
    let entries = entries.unwrap().unwrap();
    assert!(entries.contains(&crate::PosixAclEntry::Group { gid: 500, perm: 7 }));
    assert!(entries.contains(&crate::PosixAclEntry::Mask { perm: 4 }));
    close(&mut volume, fs);
}

#[test]
fn special_files_and_the_label_are_on_the_disk() {
    for layout in LAYOUTS {
        let (mut volume, mut fs) = open(layout);
        let device = |major, minor| ExtDeviceId { major, minor };
        let files = [
            ("pipe", ExtSpecialFile::Pipe, None),
            ("socket", ExtSpecialFile::Socket, None),
            (
                "old",
                ExtSpecialFile::CharDevice(device(4, 64)),
                Some(device(4, 64)),
            ),
            (
                "new",
                ExtSpecialFile::BlockDevice(device(259, 70_000)),
                Some(device(259, 70_000)),
            ),
        ];
        for (name, special, _) in files {
            volume
                .create_special(&mut fs, name, special, &mode(0o600), NOW)
                .unwrap();
        }
        let large = ExtSpecialFile::CharDevice(device(4096, 0));
        let error = volume.create_special(&mut fs, "x", large, &mode(0), NOW);
        assert!(matches!(error, Err(ExtError::InvalidDevice)));
        volume.set_label(&mut fs, b"a label", NOW).unwrap();
        assert_eq!(&volume.label()[..8], b"a label\0");
        assert!(volume.set_label(&mut fs, &[b'l'; 17], NOW).is_err());

        let mut fs = Cursor::new(close(&mut volume, fs));
        assert_eq!(&fs.get_ref()[1024 + 0x78..][..8], b"a label\0");
        let ext = Ext::new(&mut fs).unwrap();
        for (name, _, device) in files {
            let entry = ext.root_directory().lookup(&mut fs, name.as_bytes());
            let inode = ext.inode(&mut fs, entry.unwrap().inode_number).unwrap();
            assert_eq!(inode.device_id(), device, "{name}");
        }
    }
}
