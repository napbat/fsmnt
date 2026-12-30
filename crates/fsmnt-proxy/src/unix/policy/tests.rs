//! Unit tests for the storage-device rule.

use std::fs;
use std::os::unix::fs::FileTypeExt;

use super::{is_raw_disk_path, is_storage_device};

#[test]
fn only_exact_raw_disk_names_match() {
    for (path, expected) in [
        ("/dev/rdisk0", true),
        ("/dev/rdisk12", true),
        ("/dev/rdisk3s1", true),
        ("/dev/rdisk3s1s1", true),
        ("/dev/rdisk", false),
        ("/dev/rdisks1", false),
        ("/dev/rdisk3s", false),
        ("/dev/rdisk3/../null", false),
        ("/dev/disk3", false),
        ("/dev//rdisk3", false),
        ("/tmp/dev/rdisk3", false),
        ("rdisk3", false),
        ("/dev/random", false),
        ("", false),
    ] {
        assert_eq!(is_raw_disk_path(path), expected, "{path:?}");
    }
}

#[test]
fn files_directories_and_character_devices_are_refused() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let file = directory.path().join("image.bin");
    fs::write(&file, b"data").expect("write a regular file");

    for path in [&file, directory.path(), "/dev/null".as_ref()] {
        let metadata = fs::metadata(path).expect("read metadata");
        let path = path.to_str().expect("a UTF-8 path");
        assert!(!is_storage_device(path, &metadata), "{path}");
    }
}

/// A container can have no block device, and then this checks nothing.
#[test]
fn block_devices_are_accepted() {
    for entry in fs::read_dir("/dev").expect("list /dev").flatten() {
        let path = entry.path();
        let Ok(metadata) = fs::metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_block_device() {
            assert!(
                is_storage_device(&path.to_string_lossy(), &metadata),
                "{}",
                path.display()
            );
        }
    }
}
