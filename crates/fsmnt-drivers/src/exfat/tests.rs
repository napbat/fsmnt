//! Tests of the exFAT adapter over a synthetic image.

mod image;

use super::*;
use alloc::string::ToString;

use fsmnt_testkit::CountingReader;

#[test]
fn all_zero_timestamp_is_treated_as_unset() {
    // Month and day of 0 are not a representable date.
    assert!(ts_to_utc(ExFatTimestamp::new(0, 0, 0, 0)).is_none());
}

#[test]
fn valid_timestamp_converts_to_utc() {
    // 2023-06-15 12:00:00, no UTC-offset validity bit.
    let dt =
        ts_to_utc(ExFatTimestamp::new(image::DATE, image::TIME, 0, 0)).expect("representable date");
    assert_eq!(dt.to_string(), "2023-06-15 12:00:00 UTC");
}

// ------------------------------------------------------------------
// End-to-end coverage over a synthetic image
//
// No exFAT adapter existed upstream to port, so the traversal and read
// paths are exercised against a hand-built volume rather than trusted
// by inspection. See [`image`] for the layout.
// ------------------------------------------------------------------

/// Builds the synthetic volume and opens it through the driver.
fn open_image() -> Box<dyn TargetFilesystem> {
    let reader = Box::new(image::build());
    ExFatDriver
        .open(reader, DetectedBootSector::ExFat)
        .expect("synthetic exFAT volume must open")
}

#[test]
fn lists_the_root_directory() {
    let fs = open_image();
    let entries = fs.read_dir("/").expect("read_dir");
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["hello.txt", "subdir"], "names = {names:?}");
}

#[test]
fn root_listing_omits_the_bitmap_and_upcase_entries() {
    let fs = open_image();
    let entries = fs.read_dir("/").expect("read_dir");
    assert_eq!(
        entries.len(),
        2,
        "filesystem-metadata entries must not appear as children"
    );
}

#[test]
fn root_entries_carry_ids_and_timestamps() {
    let fs = open_image();
    let entries = fs.read_dir("/").expect("read_dir");
    let hello = &entries[0];
    assert_eq!(hello.file_id, Some(u64::from(image::HELLO_CLUSTER)));
    assert_eq!(hello.metadata.size, image::HELLO_TEXT.len() as u64);
    assert_eq!(hello.metadata.allocated, Some(image::CLUSTER_SIZE as u64));
    assert!(!hello.metadata.is_dir);
    assert!(hello.metadata.modified.is_some(), "mtime must be populated");

    let subdir = &entries[1];
    assert!(subdir.metadata.is_dir);
    assert_eq!(
        subdir.metadata.size, 0,
        "a directory's dirent-block length is not a file size"
    );
}

#[test]
fn reads_a_file_in_the_root() {
    let fs = open_image();
    assert_eq!(fs.read("/hello.txt").expect("read"), image::HELLO_TEXT);
}

#[test]
fn a_handle_reads_only_the_data() {
    let fs = ExFatFilesystem::new(CountingReader::new(image::build()))
        .expect("synthetic exFAT volume must open");
    let file = fs.open("/hello.txt").expect("open");
    let file = file.into_file().expect("a file");

    fs.format.reader.reset_stats();
    let mut content = [0u8; 5];
    fs.read_open_file(&file, 5, &mut content).expect("read");
    assert_eq!(&content, b", exF");
    assert_eq!(fs.format.reader.stats().read_calls(), 1);
}

#[test]
fn open_handles_keep_their_own_positioned_streams() {
    let fs = ExFatFilesystem::new(image::build()).expect("synthetic exFAT volume must open");
    crate::test_support::assert_open_handles_are_independent(
        &fs,
        "/hello.txt",
        (5, b", exF"),
        (0, b"Hello"),
    );
}

#[test]
fn reads_a_file_in_a_subdirectory() {
    let fs = open_image();
    assert_eq!(
        fs.read("/subdir/inner.txt").expect("read"),
        image::INNER_TEXT
    );
}

#[test]
fn lists_a_subdirectory() {
    let fs = open_image();
    let entries = fs.read_dir("/subdir").expect("read_dir");
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["inner.txt"]);
}

#[test]
fn metadata_reports_size_kind_and_timestamps() {
    let fs = open_image();
    let meta = fs.metadata("/hello.txt").expect("metadata");
    assert!(!meta.is_dir);
    assert_eq!(meta.size, image::HELLO_TEXT.len() as u64);
    assert_eq!(
        meta.modified.expect("mtime").to_string(),
        "2023-06-15 12:00:00 UTC"
    );
    assert!(!meta.readonly);
}

#[test]
fn metadata_maps_dos_attribute_bits() {
    let fs = open_image();
    // inner.txt is written with READ_ONLY | HIDDEN | SYSTEM set.
    let meta = fs.metadata("/subdir/inner.txt").expect("metadata");
    assert!(meta.readonly);
    assert!(meta.hidden);
    assert!(meta.system);
}

#[test]
fn root_metadata_reports_a_directory() {
    let fs = open_image();
    let meta = fs.metadata("/").expect("metadata");
    assert!(meta.is_dir);
    assert_eq!(meta.size, 0);
    assert!(meta.modified.is_none(), "the root has no directory entry");
}

#[test]
fn kind_predicates_agree_with_the_layout() {
    let fs = open_image();
    assert!(fs.try_exists("/").expect("root exists"));
    assert!(fs.try_exists("/hello.txt").expect("file exists"));
    assert!(!fs.try_exists("/nope.txt").expect("missing path"));

    assert!(fs.try_is_dir("/").expect("root is a directory"));
    assert!(fs.try_is_dir("/subdir").expect("subdir is a directory"));
    assert!(
        !fs.try_is_dir("/hello.txt")
            .expect("file is not a directory")
    );
    assert!(!fs.try_is_dir("/nope.txt").expect("missing path"));

    assert!(fs.try_is_file("/hello.txt").expect("file is a file"));
    assert!(!fs.try_is_file("/subdir").expect("directory is not a file"));
    assert!(!fs.try_is_file("/").expect("root is not a file"));
    assert!(!fs.try_is_file("/nope.txt").expect("missing path"));
}

#[test]
fn reading_a_directory_reports_not_a_file() {
    let fs = open_image();
    assert!(matches!(fs.read("/subdir"), Err(FsError::NotAFile(_))));
    assert!(matches!(fs.read("/"), Err(FsError::NotAFile(_))));
}

#[test]
fn listing_a_file_reports_not_a_directory() {
    let fs = open_image();
    assert!(matches!(
        fs.read_dir("/hello.txt"),
        Err(FsError::NotADirectory(_))
    ));
}

#[test]
fn missing_paths_report_not_found() {
    let fs = open_image();
    assert!(matches!(fs.read("/nope.txt"), Err(FsError::NotFound(_))));
    assert!(matches!(
        fs.metadata("/nope.txt"),
        Err(FsError::NotFound(_))
    ));
    assert!(matches!(fs.read_dir("/nope"), Err(FsError::NotFound(_))));
}

#[test]
fn volume_sizes_come_from_the_cluster_heap_and_bitmap() {
    let fs = open_image();
    let cluster_bytes = image::CLUSTER_SIZE as u64;
    assert_eq!(
        fs.total_size(),
        Some(image::CLUSTER_HEAP_OFFSET as u64 + u64::from(image::CLUSTER_COUNT) * cluster_bytes)
    );
    // The bitmap marks clusters 2..=7 allocated.
    assert_eq!(
        fs.free_space(),
        Some((u64::from(image::CLUSTER_COUNT) - 6) * cluster_bytes)
    );
}
