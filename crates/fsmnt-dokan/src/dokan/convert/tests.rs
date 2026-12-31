//! Unit tests for the conversions.

use std::time::{Duration, UNIX_EPOCH};

use dokan::{FileAttributes, FileTimeOperation};
use fsmnt_core::{FsMetadata, MetadataChange, from_system_time};
use widestring::U16CString;

use super::{attribute_change, meta_to_attributes, time_change, to_internal_path};

#[test]
fn internal_paths_are_decoded_and_normalized_in_one_pass() {
    let path = U16CString::from_str(r"\\folder\café.txt").expect("valid path");
    assert_eq!(&*to_internal_path(&path), "folder/café.txt");

    let root = U16CString::from_str(r"\").expect("valid root");
    assert!(to_internal_path(&root).is_empty());
}

#[test]
fn attributes_depend_on_the_access_of_the_mount() {
    let plain = FsMetadata::default();
    let system = FsMetadata {
        system: true,
        readonly: true,
        ..FsMetadata::default()
    };
    for (metadata, writable, expected) in [
        (
            &plain,
            false,
            FileAttributes::READ_ONLY | FileAttributes::NORMAL,
        ),
        (
            &system,
            false,
            FileAttributes::READ_ONLY | FileAttributes::NORMAL,
        ),
        (&plain, true, FileAttributes::NORMAL),
        (
            &system,
            true,
            FileAttributes::READ_ONLY | FileAttributes::SYSTEM,
        ),
    ] {
        assert_eq!(meta_to_attributes(metadata, writable), expected);
    }
}

#[test]
fn only_different_attributes_change() {
    let current = FsMetadata {
        hidden: true,
        ..FsMetadata::default()
    };
    let same = FileAttributes::HIDDEN | FileAttributes::ARCHIVE;
    assert_eq!(attribute_change(same, &current), MetadataChange::default());
    assert_eq!(
        attribute_change(FileAttributes::READ_ONLY, &current),
        MetadataChange {
            readonly: Some(true),
            hidden: Some(false),
            ..MetadataChange::default()
        }
    );
}

#[test]
fn only_set_times_change() {
    let time = UNIX_EPOCH + Duration::from_secs(5);
    let change = time_change(
        FileTimeOperation::DontChange,
        FileTimeOperation::DisableUpdate,
        FileTimeOperation::SetTime(time),
    );
    assert_eq!(
        change,
        Ok(MetadataChange {
            modified: from_system_time(time),
            ..MetadataChange::default()
        })
    );
}
