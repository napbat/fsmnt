//! Changes to FAT volumes through the driver.

use chrono::{TimeZone, Utc};
use fsmnt_device::DetectedBootSector;
use fsmnt_testkit::fat::EmptyFat;
use fsmnt_vfs::{FsError, MetadataChange};

use crate::model::{SharedImage, change, open_writable, remove_all, writer};

fn kind(bits: u32) -> DetectedBootSector {
    match bits {
        12 => DetectedBootSector::Fat12,
        16 => DetectedBootSector::Fat16,
        _ => DetectedBootSector::Fat32,
    }
}

/// Small volumes, so that the disk gets full, and large ones.
fn layouts() -> Vec<EmptyFat> {
    let layout = |bits, sector_size, sectors_per_cluster, clusters| EmptyFat {
        bits,
        sector_size,
        sectors_per_cluster,
        clusters,
        root_entries: 224,
    };
    vec![
        layout(12, 512, 1, 1000),
        layout(12, 512, 8, 4084),
        layout(12, 4096, 1, 300),
        layout(16, 512, 1, 4085),
        layout(16, 512, 4, 10_000),
        layout(16, 2048, 2, 5000),
        layout(32, 512, 1, 3000),
        layout(32, 512, 1, 66_000),
        layout(32, 1024, 4, 1000),
    ]
}

#[test]
fn random_changes_match_the_model() {
    std::thread::scope(|scope| {
        for (seed, layout) in (1..).zip(layouts()) {
            scope.spawn(move || {
                let image = SharedImage::new(layout.build());
                let kind = kind(layout.bits);
                let empty = open_writable(&image, kind).free_space();
                let empty = empty.expect("the free space");
                let model = change(&image, kind, seed, 16);
                let free = remove_all(&image, kind, &model);
                // The root directory of FAT32 keeps its clusters.
                let root = if layout.bits == 32 { 64 * 1024 } else { 0 };
                assert!(free <= empty && free + root >= empty, "{layout:?}");
            });
        }
    });
}

#[test]
fn attributes_and_times_survive() {
    let image = SharedImage::new(layouts()[3].build());
    let mut fs = open_writable(&image, DetectedBootSector::Fat16);
    let time = Utc.with_ymd_and_hms(2021, 2, 3, 4, 5, 6).unwrap();
    let change = MetadataChange {
        created: Some(time),
        modified: Some(time),
        // FAT cannot store this time, so it keeps the old one.
        accessed: Utc.timestamp_opt(0, 0).single(),
        readonly: Some(true),
        hidden: Some(true),
        system: None,
    };
    for path in ["file", "a directory"] {
        let fs = writer(fs.as_mut());
        if path == "file" {
            fs.create_file(path).expect("create a file");
        } else {
            fs.create_directory(path).expect("create a directory");
        }
        let before = fs.metadata(path).expect("read the metadata");
        fs.set_metadata(path, &change).expect("change it");
        let after = fs.metadata(path).expect("read the metadata");
        assert_eq!((after.created, after.modified), (Some(time), Some(time)));
        assert_eq!(after.accessed, before.accessed);
        assert_eq!(
            (after.readonly, after.hidden, after.system),
            (true, true, false)
        );
    }
    let result = writer(fs.as_mut()).open_writable("file");
    assert!(matches!(result, Err(FsError::PermissionDenied(_))));
}

#[test]
fn a_directory_handle_survives_a_rename() {
    let image = SharedImage::new(layouts()[0].build());
    let mut fs = open_writable(&image, DetectedBootSector::Fat12);
    writer(fs.as_mut()).create_directory("old").expect("create");
    writer(fs.as_mut()).create_file("old/file").expect("create");
    let mut directory = fs
        .open("old")
        .and_then(fsmnt_vfs::OpenedTarget::into_directory)
        .expect("open a directory");
    writer(fs.as_mut())
        .rename("old", "new", false)
        .expect("rename");
    let entries = fs
        .load_open_directory(&mut directory)
        .expect("list the open directory");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "file");
}

#[test]
fn a_drive_letter_in_a_new_name_is_an_error() {
    let image = SharedImage::new(layouts()[0].build());
    let mut fs = open_writable(&image, DetectedBootSector::Fat12);
    let result = writer(fs.as_mut()).create_file("a:b");
    assert!(matches!(result, Err(FsError::InvalidPath(_))));
}
