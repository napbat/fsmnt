//! Listings in parts, owners, attributes and streams, compared with what Linux shows.

use std::collections::BTreeMap;
use std::fs;
use std::ops::ControlFlow;
use std::path::Path;

use chrono::{DateTime, Utc};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{FilesystemOpenOptions, FscryptKeySpec};
use fsmnt_drivers::{ApfsFilesystem, ExtFilesystem, NtfsFilesystem, default_registry};
use fsmnt_testkit::{Cursor, check_listing, read_zstd_fixture};
use fsmnt_vfs::{
    AttributeNames, CaseRule, Detail, DetailMask, FileKind, FileRef, FsError, ListDetail,
    ListOutcome, ListPosition, OpenedTarget, TargetFilesystem, VolumeFeatures,
};

/// Returns each directory of a volume, also the root.
fn directories(volume: &dyn TargetFilesystem) -> Vec<String> {
    let mut found = vec![String::new()];
    let mut next = 0;
    while let Some(directory) = found.get(next).cloned() {
        next += 1;
        for entry in volume.read_dir(&directory).expect("a listing") {
            if entry.metadata.is_dir {
                found.push(format!("{directory}/{}", entry.name));
            }
        }
    }
    found
}

fn check_listings(volume: &dyn TargetFilesystem) {
    for directory in directories(volume) {
        check_listing(volume, &directory);
    }
}

fn attributes(volume: &dyn TargetFilesystem, file: FileRef<'_>) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut sizes = Vec::new();
    volume
        .list_attributes(file, &mut |entry| {
            sizes.push((entry.name.to_vec(), entry.size));
            ControlFlow::Continue(())
        })
        .expect("list the attributes");
    let read = |(name, size): (Vec<u8>, u64)| {
        let size = usize::try_from(size).expect("a small attribute");
        let mut value = vec![0; size + 1];
        let count = volume.read_attribute(file, &name, 0, &mut value);
        assert_eq!(count.expect("read"), Some(size), "{name:?}");
        value.truncate(size);
        if size > 2 {
            let mut part = [0; 2];
            let count = volume.read_attribute(file, &name, 1, &mut part);
            assert_eq!(count.expect("read a part"), Some(2));
            assert_eq!(part, value[1..3]);
        }
        (name, value)
    };
    sizes.into_iter().map(read).collect()
}

fn bytes(digits: &str) -> Vec<u8> {
    let (pairs, _) = digits.as_bytes().as_chunks::<2>();
    let pair = |pair: &[u8; 2]| {
        let digits = str::from_utf8(pair).expect("digits");
        u8::from_str_radix(digits, 16).expect("hexadecimal digits")
    };
    pairs.iter().map(pair).collect()
}

fn time(nanoseconds: &str) -> DateTime<Utc> {
    DateTime::from_timestamp_nanos(nanoseconds.parse().expect("a time"))
}

/// Returns the type and the rights of a mode in octal digits.
fn mode(digits: &str) -> (FileKind, u32) {
    let mode = u32::from_str_radix(digits, 8).expect("a mode");
    let kind = match mode >> 12 {
        0o10 => FileKind::File,
        0o04 => FileKind::Directory,
        0o12 => FileKind::Symlink,
        0o01 => FileKind::Pipe,
        0o02 => FileKind::CharDevice,
        0o06 => FileKind::BlockDevice,
        0o14 => FileKind::Socket,
        other => panic!("{other}"),
    };
    (kind, mode & 0o7777)
}

/// Returns the attributes of a manifest, which has the names and values as digits.
fn attributes_in(field: &str) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let pairs = field.split(',').filter_map(|pair| pair.split_once('='));
    pairs
        .map(|(name, value)| (bytes(name), bytes(value)))
        .collect()
}

fn names(volume: &dyn TargetFilesystem, directory: &str) -> Vec<String> {
    let opened = volume
        .open(directory)
        .and_then(OpenedTarget::into_directory);
    let mut names = Vec::new();
    let outcome = volume.list_open_directory(
        &opened.expect("a directory"),
        ListPosition::START,
        ListDetail::Names,
        &mut |entry| {
            names.push(entry.name.to_owned());
            ControlFlow::Continue(())
        },
    );
    assert_eq!(outcome.expect("list"), ListOutcome::End);
    names
}

mod f2fs {
    use super::*;

    fn unpack(name: &str) -> Vec<u8> {
        let path = format!("../formats/fs-f2fs/testdata/{name}.zst");
        read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path).expect("Git tracks this fixture")
    }

    fn open(name: &str) -> Box<dyn TargetFilesystem> {
        let key: Vec<u8> = (0..64).collect();
        let descriptor = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        let options = FilesystemOpenOptions::new().with_fscrypt_keys(vec![
            FscryptKeySpec::v2(key.clone()),
            FscryptKeySpec::v1(descriptor, key),
        ]);
        let reader = Box::new(Cursor::new(unpack(&format!("{name}.img"))));
        default_registry()
            .open_with_options(reader, DetectedBootSector::F2fs, &options)
            .expect("open the image")
    }

    /// `guest.py` wrote what `stat` and `getxattr` of the kernel gave for each file.
    #[test]
    fn each_file_has_the_facts_of_linux() {
        for name in ["features", "hctr2"] {
            let volume = open(name);
            let manifest = String::from_utf8(unpack(&format!("{name}.tsv"))).expect("text");
            for line in manifest.lines() {
                let fields: Vec<&str> = line.split('\t').collect();
                let path = String::from_utf8(bytes(fields[0])).expect("a name");
                let path = if path == "." { "" } else { &path };
                let number = |index: usize| fields[index].parse::<u64>().expect("a number");
                let details = volume
                    .details(path.into(), DetailMask::all())
                    .expect("details");
                let (kind, rights) = mode(fields[1]);
                assert_eq!(details.kind, Detail::Known(kind), "{path}");
                assert_eq!(details.mode.known().map(u32::from), Some(rights), "{path}");
                let ids = [details.uid, details.gid].map(|id| id.known().map(u64::from));
                assert_eq!(ids, [Some(number(2)), Some(number(3))], "{path}");
                assert_eq!(details.links.known(), Some(number(4)), "{path}");
                assert_eq!(details.file_id.known(), Some(number(7)), "{path}");
                assert_eq!(details.changed, Detail::Known(time(fields[11])), "{path}");
                let device = details.device.known().map_or(0, |device| {
                    let (major, minor) = (u64::from(device.major), u64::from(device.minor));
                    major << 8 | minor & 0xFF | (minor & !0xFF) << 12
                });
                assert_eq!(device, number(8), "{path}");
                let expected = attributes_in(fields[15]);
                assert_eq!(attributes(&*volume, path.into()), expected, "{path}");
                if kind.is_special() {
                    assert!(
                        matches!(volume.open(path), Err(FsError::NotAFile(_))),
                        "{path}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_listing_in_parts_has_each_name() {
        for name in ["features", "unclean", "read-only", "block-16k", "hctr2"] {
            check_listings(&*open(name));
        }
    }

    #[test]
    fn the_volume_tells_its_features() {
        let info = open("features").volume_info().expect("information");
        assert_eq!(info.case_rule, Detail::Known(CaseRule::PerDirectory));
        assert_eq!(info.attribute_names, Detail::Known(AttributeNames::Linux));
        assert!(info.created.known().is_some());
        assert_eq!(info.has(VolumeFeatures::COMPRESSION), Some(true));
        let info = open("unclean").volume_info().expect("information");
        assert_eq!(info.case_rule, Detail::Known(CaseRule::Sensitive));
        assert_eq!(info.created, Detail::Absent);
        assert_eq!(info.has(VolumeFeatures::ENCRYPTION), Some(false));
    }
}

mod ext {
    use super::*;

    fn images() -> Vec<(String, Vec<u8>)> {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/fs-ext/testdata");
        fs::read_dir(folder)
            .expect("the folder of the images")
            .map(|entry| entry.expect("an image").path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "img"))
            .map(|path| (path.display().to_string(), fs::read(&path).expect("read")))
            .collect()
    }

    #[test]
    fn a_listing_in_parts_has_each_name() {
        for (name, image) in images() {
            // Some images are damaged on purpose.
            if let Ok(volume) = ExtFilesystem::new(Cursor::new(image)) {
                println!("{name}");
                check_listings(&volume);
            }
        }
    }

    #[test]
    fn debugfs_wrote_these_attributes() {
        let Some((_, image)) = images()
            .into_iter()
            .find(|(name, _)| name.ends_with("ext4.img"))
        else {
            return;
        };
        let volume = ExtFilesystem::new(Cursor::new(image)).expect("open");
        let found = attributes(&volume, "xattr_ibody".into());
        let expected = [
            ("security.selinux", "unconfined_t"),
            ("user.greeting", "hello"),
            ("user.tag", "important"),
        ];
        let expected = expected.map(|(name, value)| (name.into(), value.into()));
        assert_eq!(found, BTreeMap::from(expected));
        assert!(attributes(&volume, "xattr_block".into()).len() >= 5);
        let details = volume.details("".into(), DetailMask::all());
        let details = details.expect("details");
        assert_eq!(details.kind, Detail::Known(FileKind::Directory));
        assert_eq!(details.file_id, Detail::Known(2));
    }
}

mod apfs {
    use super::*;

    fn unpack(name: &str) -> Vec<u8> {
        let path = format!("../formats/fs-apfs/testdata/{name}.zst");
        read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path).expect("Git tracks this fixture")
    }

    /// `guest.py` wrote what the module `linux-apfs-rw` showed for each file.
    #[test]
    fn each_file_has_the_facts_of_linux() {
        for (name, rule) in [
            ("linux-case-sensitive", CaseRule::Sensitive),
            ("linux-case-insensitive", CaseRule::Insensitive),
        ] {
            let reader = Cursor::new(unpack(&format!("{name}.img")));
            let volume = ApfsFilesystem::new(reader).expect("open the image");
            check_listings(&volume);
            let info = volume.volume_info().expect("information");
            assert_eq!(info.case_rule, Detail::Known(rule));
            assert_eq!(info.label.known().as_deref(), Some("a label"));

            let manifest = String::from_utf8(unpack(&format!("{name}.tsv"))).expect("text");
            let mut in_names = Vec::new();
            for line in manifest.lines() {
                let fields: Vec<&str> = line.split('\t').collect();
                let path = String::from_utf8(bytes(fields[0])).expect("a name");
                let path = if path == "." { "" } else { &path };
                if let Some(name) = path.strip_prefix("names/") {
                    in_names.push(name.to_owned());
                }
                let details = volume
                    .details(path.into(), DetailMask::all())
                    .expect("details");
                let (kind, rights) = mode(fields[1]);
                assert_eq!(details.kind, Detail::Known(kind), "{path}");
                assert_eq!(details.mode.known().map(u32::from), Some(rights), "{path}");
                let number = |index: usize| fields[index].parse::<u64>().expect("a number");
                let ids = [details.uid, details.gid].map(|id| id.known().map(u64::from));
                assert_eq!(ids, [Some(number(2)), Some(number(3))], "{path}");
                if kind == FileKind::Directory {
                    assert_eq!(details.links, Detail::Absent, "{path}");
                } else {
                    assert_eq!(details.links.known(), Some(number(4)), "{path}");
                }
                assert_eq!(details.file_id.known(), Some(number(6)), "{path}");
                // The module stores the number of Linux, whose minor number has 20 bits. The
                // one of macOS has 24.
                let device = details.device.known().unwrap_or_default();
                let stored = device.major << 24 | device.minor;
                let device = format!("{}:{}", stored >> 20, stored & 0xF_FFFF);
                assert_eq!(device, fields[7], "{path}");
                assert_eq!(details.changed, Detail::Known(time(fields[10])), "{path}");
                let mut expected = attributes_in(fields[12]);
                // This one is the target of a link, which `read_link` gives.
                expected.remove(b"com.apple.fs.symlink".as_slice());
                assert_eq!(attributes(&volume, path.into()), expected, "{path}");
                if kind.is_special() {
                    assert!(
                        matches!(volume.open(path), Err(FsError::NotAFile(_))),
                        "{path}"
                    );
                }
                if kind == FileKind::Symlink {
                    assert_eq!(volume.read_link(path).expect("a target"), bytes(fields[11]));
                }
            }
            // The module walks the keys from the last one to the first.
            in_names.reverse();
            assert_eq!(names(&volume, "names"), in_names);
        }
    }
}

mod ntfs {
    use super::*;

    #[test]
    fn a_volume_of_ntfs_3g_has_streams_and_descriptors() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../formats/fs-ntfs/testdata/testfs1");
        let Ok(image) = fs::read(path) else {
            return;
        };
        let volume = NtfsFilesystem::new(Cursor::new(image)).expect("open");
        check_listings(&volume);
        let descriptor = volume.security_descriptor("".into()).expect("read");
        assert!(descriptor.expect("a descriptor").starts_with(&[1, 0]));
        let info = volume.volume_info().expect("information");
        assert_eq!(info.label.known().as_deref(), Some("mylabel"));
        let mut streams = Vec::new();
        volume
            .list_streams("".into(), &mut |stream| {
                streams.push(stream.name.to_owned());
                ControlFlow::Continue(())
            })
            .expect("list");
        println!("{streams:?}");
    }
}
