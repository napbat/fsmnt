//! F2FS volumes that Linux made, through the driver.

use std::collections::BTreeMap;

use fsmnt_device::{DetectedBootSector, DeviceMember, DeviceSet, SourceMemberId};
use fsmnt_driver_api::{FilesystemOpenOptions, FscryptKeyRef, FscryptKeySpec, MissingFscryptKey};
use fsmnt_drivers::{F2fsFilesystem, F2fsOpenError, default_registry};
use fsmnt_testkit::{Cursor, read_zstd_fixture};
use fsmnt_vfs::{FsError, TargetFilesystem};

fn image(name: &str) -> Vec<u8> {
    let path = format!("../formats/fs-f2fs/testdata/{name}.img.zst");
    read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path).expect("Git tracks this fixture")
}

fn open(image: Vec<u8>, options: &FilesystemOpenOptions) -> Box<dyn TargetFilesystem> {
    let reader = Box::new(Cursor::new(image));
    default_registry()
        .open_with_options(reader, DetectedBootSector::F2fs, options)
        .expect("open the image")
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

/// The path, the size and the inode of each file, from a walk over the directories.
fn walk(volume: &dyn TargetFilesystem) -> BTreeMap<String, (u64, Option<u64>, bool)> {
    let mut files = BTreeMap::new();
    let mut waiting = vec![String::new()];
    while let Some(directory) = waiting.pop() {
        for entry in volume.read_dir(&directory).expect("a listing") {
            let path = format!("{directory}/{}", entry.name);
            if entry.metadata.is_dir {
                waiting.push(path.clone());
            }
            let metadata = entry.metadata;
            files.insert(path, (metadata.size, entry.file_id, metadata.is_dir));
        }
    }
    files
}

fn check_tree(volume: &dyn TargetFilesystem) {
    let tree = volume.tree().expect("read the tree");
    assert_eq!(tree.unreadable(), 0);
    let mut files = BTreeMap::new();
    for entry in tree.entries() {
        let metadata = entry.metadata();
        let is_system = metadata
            .flags
            .contains(fsmnt_vfs::FsEntryFlags::SYSTEM_FILE);
        if !entry.is_orphan() && !is_system {
            let path = format!("/{}", entry.path().trim_start_matches('/'));
            files.insert(path, (metadata.size, metadata.file_id, metadata.is_dir));
        }
    }
    assert!(files == walk(volume), "the tree has other files");
}

#[test]
fn the_tree_has_the_files_of_the_directories() {
    for name in ["features", "unclean", "read-only", "block-16k", "hctr2"] {
        check_tree(&*open(image(name), &keys()));
        check_tree(&*open(image(name), &FilesystemOpenOptions::new()));
    }
}

#[test]
fn links_and_sizes_are_those_of_linux() {
    let volume = open(image("features"), &keys());
    assert_eq!(volume.read_link("link").expect("a link"), b"inline");
    let link = volume.read_link("crypt-v2/link").expect("a link");
    assert_eq!(link, b"../a/target");
    assert!(matches!(
        volume.read_link("inline"),
        Err(FsError::InvalidPath(_))
    ));
    assert!(matches!(volume.read("names"), Err(FsError::NotAFile(_))));
    assert!(matches!(volume.read("fifo"), Err(FsError::NotAFile(_))));
    assert!(matches!(
        volume.read_dir("inline"),
        Err(FsError::NotADirectory(_))
    ));
    // Gigabytes of holes.
    let sparse = volume.metadata("sparse").expect("metadata");
    assert!(sparse.size > 1 << 34);
    assert!(sparse.allocated.expect("a size") < 1 << 20);
    assert_eq!(volume.total_size(), Some(64 << 20));
    assert!(volume.free_space().is_some_and(|free| free < 64 << 20));
    // A casefolded directory with letters that are not ASCII.
    assert!(volume.try_exists("casefold/GROSSE-STRASSE").expect("look"));
    assert!(!volume.try_exists("casefold/other").expect("look"));
}

#[test]
fn an_encrypted_directory_names_the_key_that_it_needs() {
    let volume = open(image("features"), &FilesystemOpenOptions::new());
    let notices = volume.notices().join("\n");
    assert!(notices.contains("no keys registered"), "{notices}");
    assert!(notices.contains("IV_INO_LBLK_32"), "{notices}");
    let error = volume.read("crypt-v1/secret.txt").expect_err("no key");
    let FsError::KeyRequired(error) = error else {
        panic!("{error}");
    };
    let error = error
        .downcast_ref::<MissingFscryptKey>()
        .expect("a typed error");
    let descriptor = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    assert_eq!(error.key, FscryptKeyRef::Descriptor(descriptor));

    // The names that Linux shows lead to the same files.
    for entry in volume.read_dir("crypt-v2").expect("a listing") {
        let path = format!("crypt-v2/{}", entry.name);
        assert!(volume.try_exists(&path).expect("look"), "{path}");
    }

    let volume = open(image("features"), &keys());
    let secret = volume.read("crypt-v1/secret.txt").expect("the key");
    assert_eq!(secret, b"a secret\n");
    assert!(volume.notices().join("\n").contains("2 master key(s)"));
}

#[test]
fn a_key_with_a_wrong_length_is_named_by_its_position() {
    let keys = vec![
        FscryptKeySpec::v2(vec![1; 64]),
        FscryptKeySpec::v2(vec![1; 3]),
    ];
    let options = FilesystemOpenOptions::new().with_fscrypt_keys(keys);
    let reader = Box::new(Cursor::new(image("read-only")));
    let result = default_registry().open_with_options(reader, DetectedBootSector::F2fs, &options);
    let Err(FsError::Format(error)) = result else {
        panic!("the key is too short");
    };
    assert!(matches!(
        error.downcast_ref(),
        Some(F2fsOpenError::FscryptKey { position: 2, .. })
    ));
}

#[test]
fn the_state_after_an_unclean_stop_is_a_choice() {
    let recovered = open(image("unclean"), &FilesystemOpenOptions::new());
    assert!(recovered.notices()[0].contains("recovered in memory"));
    assert!(recovered.try_exists("synced/new-01").expect("look"));

    let options = FilesystemOpenOptions::new().with_journal_replay(false);
    let checkpoint = open(image("unclean"), &options);
    assert!(checkpoint.notices()[0].contains("replay was declined"));
    assert!(!checkpoint.try_exists("synced/new-01").expect("look"));
    check_tree(&*checkpoint);
}

#[test]
fn a_damaged_first_superblock_gives_a_notice() {
    let mut bytes = image("read-only");
    bytes[1024] ^= 1;
    let detected = fsmnt_device::detect_boot_sector_at(&bytes, 0).expect("detect");
    assert_eq!(detected, DetectedBootSector::F2fs);
    let volume = F2fsFilesystem::new(bytes).expect("open the image");
    assert!(volume.notices()[0].contains("second one"));
}

fn member(name: &str, data: Vec<u8>) -> DeviceMember {
    let length = data.len() as u64;
    let id = SourceMemberId::Synthetic(name.to_owned());
    DeviceMember::new(id, Box::new(Cursor::new(data)), length, 4096).expect("a device")
}

#[test]
fn the_devices_of_a_volume_find_their_places() {
    let registry = default_registry();
    let set = || {
        let first = member("first", image("devices-1"));
        let second = member("second", image("devices-2"));
        let detected = fsmnt_device::detect_boot_sector_at(first.reader(), 0).expect("detect");
        assert_eq!(detected, DetectedBootSector::F2fs);
        let found = registry.discover_members(&first, detected);
        let found = found.expect("inspect").expect("an F2FS device");
        assert_eq!(found.discovery().required_members().len(), 2);
        let other = member("other", image("unclean"));
        assert_eq!(
            registry
                .recognize_member(&found, &first, &other)
                .expect("inspect"),
            None
        );
        let id = registry
            .recognize_member(&found, &first, &second)
            .expect("inspect")
            .expect("the second device");
        assert!(found.discovery().requires(&id));
        (first, second)
    };
    let (first, second) = set();
    let mut devices = DeviceSet::new(first);
    devices.push(second).expect("another device");
    let volume = registry
        .open_devices(devices, DetectedBootSector::F2fs)
        .expect("open both devices");
    assert_eq!(volume.notices(), Vec::<String>::new());
    for index in 0..8 {
        let content = volume.read(&format!("file-{index}")).expect("read a file");
        assert_eq!(content.len(), 800_000);
    }

    let (first, _) = set();
    let volume = registry
        .open_devices(DeviceSet::new(first), DetectedBootSector::F2fs)
        .expect("open the first device");
    assert!(volume.notices()[0].contains("device 2 of the F2FS volume is missing"));
}
