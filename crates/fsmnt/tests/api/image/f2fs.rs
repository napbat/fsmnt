//! F2FS images that Linux made: the list of the files, their content, damaged
//! superblocks, lost partitions and several devices.

use std::collections::BTreeMap;

use fsmnt::device::{
    DetectedBootSector, HostDriveEnumerator, HostDriveError, HostDriveId, HostDriveInfo,
    HostDriveResult, HostVolumeResolver, LogicalVolume, PhysicalExtent, SourceOrigin,
    SourceSelection,
};
use fsmnt::driver::{FilesystemOpenOptions, FscryptKeySpec};
use fsmnt::{Disk, HostFile, ScanHitKind, TreeEntry, Volume, drivers, scan_image};
use fsmnt_testkit::{read_zstd_fixture, single_partition_mbr};
use sha2::{Digest, Sha256};

use crate::support::image_file;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("../formats/fs-f2fs/testdata/{name}.zst");
    read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path).expect("Git tracks this fixture")
}

fn bytes(digits: &str) -> Vec<u8> {
    let pairs = (0..digits.len()).step_by(2).map(|at| &digits[at..at + 2]);
    let bytes = pairs.map(|pair| u8::from_str_radix(pair, 16).expect("hexadecimal digits"));
    bytes.collect()
}

/// The content of each file as the kernel showed it: the hash of a file that is not
/// larger than 1 GiB, or the target of a link.
fn manifest(name: &str) -> BTreeMap<String, Option<Vec<u8>>> {
    let text = String::from_utf8(fixture(&format!("{name}.tsv"))).expect("ASCII");
    let files = text.lines().filter_map(|line| {
        let fields: Vec<_> = line.split('\t').collect();
        let path = String::from_utf8(bytes(fields[0])).expect("UTF-8");
        let content = (fields[14] != "-").then(|| bytes(fields[14]));
        (path != ".").then_some((path, content))
    });
    files.collect()
}

fn keys() -> FilesystemOpenOptions {
    let key: Vec<u8> = (0..64).collect();
    let descriptor = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    let keys = vec![
        FscryptKeySpec::v2(key.clone()),
        FscryptKeySpec::v1(descriptor, key),
    ];
    FilesystemOpenOptions::new().with_fscrypt_keys(keys)
}

/// Compares the tree and each content with what the kernel showed.
fn check(volume: &Volume, name: &str) {
    assert_eq!(volume.format(), Some(DetectedBootSector::F2fs), "{name}");
    let expected = manifest(name);
    let tree = volume.tree().expect("read the tree");
    assert_eq!(tree.unreadable(), 0, "{name}");
    let entries: BTreeMap<_, _> = tree
        .entries()
        .filter(|entry| !entry.name().starts_with('<') && !entry.is_orphan())
        .map(|entry| (TreeEntry::path(entry).replace('\\', "/"), entry.metadata()))
        .filter(|(path, _)| expected.contains_key(path) || path != "lost+found")
        .collect();
    assert!(
        entries.keys().eq(expected.keys()),
        "{name}: other files than the kernel"
    );
    for (path, metadata) in entries {
        let Some(content) = &expected[&path] else {
            continue;
        };
        if let Ok(target) = volume.read_link(&path) {
            assert!(&target == content, "{name}: {path}");
        } else if metadata.size <= 1 << 30 {
            let hash = Sha256::digest(volume.read(&path).expect("read a file"));
            assert!(hash[..] == content[..], "{name}: {path}");
        }
    }
}

#[test]
fn the_images_have_the_files_that_linux_shows() {
    for name in ["features", "unclean", "read-only", "block-16k", "hctr2"] {
        let image = std::io::Cursor::new(fixture(&format!("{name}.img")));
        let registry = drivers::default_registry();
        let volume = Volume::from_reader_with_options(image, &registry, &keys());
        check(&volume.expect("open the image"), name);
    }
}

#[test]
fn a_partition_opens_through_its_second_superblock() {
    let mut volume = fixture("read-only.img");
    volume[1024..4096].fill(0);
    let media = single_partition_mbr(&volume, 0x83, 2048, 512).expect("partition table");
    let (_directory, path) = image_file(&media);
    let partitions = Disk::image(&path).partitions().expect("partitions");
    check(&partitions[0].open().expect("open"), "read-only");

    let (_directory, path) = image_file(&volume);
    check(
        &Disk::image(&path).open_partition(0).expect("open"),
        "read-only",
    );
}

#[test]
fn a_scan_finds_a_lost_volume_with_one_superblock() {
    let image = fixture("read-only.img");
    let start = 3 << 20;
    for damaged in [None, Some(1024), Some(4096 + 1024)] {
        let mut media = vec![0; start];
        media.extend_from_slice(&image);
        if let Some(superblock) = damaged {
            media[start + superblock..][..3072].fill(0);
        }
        media.extend(vec![0; 1 << 20]);
        let (_directory, path) = image_file(&media);
        let hits = scan_image(&path).expect("scan the image");
        assert_eq!(hits.len(), 1, "{damaged:?}: {hits:?}");
        let hit = &hits[0];
        assert_eq!(hit.offset, start as u64, "{damaged:?}");
        assert_eq!(hit.kind, ScanHitKind::Filesystem(DetectedBootSector::F2fs));
        assert_eq!(hit.size_bytes, Some(image.len() as u64));
    }
}

/// Three drives: the two devices of one volume, and a drive of the same size.
struct Drives;

fn drive_path(id: &HostDriveId) -> HostDriveResult<std::path::PathBuf> {
    static FILES: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    let name = match id.as_str() {
        "other" => "unclean.img",
        "second" => "devices-2.img",
        "first" => "devices-1.img",
        other => return Err(HostDriveError::NotFound(other.to_string())),
    };
    let directory = FILES.get_or_init(|| {
        let directory = tempfile::tempdir().expect("a directory");
        for name in ["unclean.img", "devices-1.img", "devices-2.img"] {
            let mut image = fixture(name);
            if name == "unclean.img" {
                // Without both superblocks, nothing says what it is.
                image[..8192].fill(0);
            }
            std::fs::write(directory.path().join(name), image).expect("write an image");
        }
        directory
    });
    Ok(directory.path().join(name))
}

impl HostDriveEnumerator for Drives {
    type Reader = HostFile;

    fn enumerate_drives() -> HostDriveResult<Vec<HostDriveInfo>> {
        ["other", "second", "first"]
            .map(|id| Self::get_drive_info(&HostDriveId::new(id)))
            .into_iter()
            .collect()
    }

    fn get_drive_info(id: &HostDriveId) -> HostDriveResult<HostDriveInfo> {
        let path = drive_path(id)?;
        let length = path.metadata()?.len();
        Ok(HostDriveInfo::new(id.clone(), path)
            .with_access(length)
            .with_sector_size(512))
    }

    fn open_drive(id: &HostDriveId) -> HostDriveResult<Self::Reader> {
        Ok(HostFile::open(drive_path(id)?)?)
    }
}

impl HostVolumeResolver for Drives {
    type VolumeReader = HostFile;

    fn logical_volumes(_extent: &PhysicalExtent) -> HostDriveResult<Vec<LogicalVolume>> {
        Ok(Vec::new())
    }

    fn open_logical_volume(_volume: &LogicalVolume) -> HostDriveResult<Self::VolumeReader> {
        unreachable!("a raw open needs no logical volume")
    }
}

#[test]
fn the_second_device_is_found_among_the_drives() {
    let options = fsmnt::PartitionOpenOptions::new().with_source(SourceSelection::Raw {
        additional_partitions: Vec::new(),
    });
    let opened = fsmnt::open_device_partition_with_options::<Drives>(
        &HostDriveId::new("first"),
        0,
        &drivers::default_registry(),
        options,
    )
    .expect("open both devices");
    let SourceOrigin::Raw(extents) = &opened.source else {
        panic!("a raw open has physical extents");
    };
    let drives: Vec<_> = extents
        .iter()
        .map(|extent| extent.drive().as_str())
        .collect();
    assert_eq!(drives, ["first", "second"]);
    assert_eq!(opened.filesystem.notices(), Vec::<String>::new());
    check_devices(&*opened.filesystem);
}

fn check_devices(volume: &dyn fsmnt::TargetFilesystem) {
    for (path, content) in manifest("devices") {
        if let Some(content) = content {
            let hash = Sha256::digest(volume.read(&path).expect("read a file"));
            assert!(hash[..] == content[..], "{path}");
        }
    }
}

#[test]
fn a_volume_can_be_in_two_images() {
    let partition = |name: &str| {
        let path = drive_path(&HostDriveId::new(name)).expect("an image");
        let mut partitions = Disk::image(path).partitions().expect("partitions");
        assert_eq!(partitions.len(), 1, "{name}");
        partitions.pop().expect("the whole image")
    };
    let volume = Volume::from_members(&[partition("first"), partition("second")]);
    check_devices(&*volume.expect("open both images"));

    // The files on the missing device say so.
    let volume = partition("first").open().expect("open the first device");
    assert!(volume.notices()[0].contains("device 2 of the F2FS volume is missing"));
}
