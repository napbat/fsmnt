//! Changes to exFAT volumes through the driver.

use chrono::{TimeZone, Utc};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{Clock, FilesystemOpenOptions};
use fsmnt_drivers::{DamagedBootSector, default_registry};
use fsmnt_testkit::exfat::EmptyExFat;
use fsmnt_vfs::{FsError, MetadataChange};

use crate::model::{SharedImage, change, open_writable, remove_all, writer};

const KIND: DetectedBootSector = DetectedBootSector::ExFat;

/// Small volumes, so that the disk gets full, and large ones.
fn layouts() -> Vec<EmptyExFat> {
    let layout = |sector_size, sectors_per_cluster, clusters| EmptyExFat {
        sector_size,
        sectors_per_cluster,
        clusters,
    };
    vec![
        layout(512, 1, 3000),
        layout(512, 1, 40_000),
        layout(512, 8, 300),
        layout(512, 8, 6000),
        layout(4096, 1, 1000),
        layout(1024, 32, 400),
        layout(512, 256, 100),
    ]
}

#[test]
fn random_changes_match_the_model() {
    std::thread::scope(|scope| {
        for (seed, layout) in (1..).zip(layouts()) {
            scope.spawn(move || {
                let image = SharedImage::new(layout.build());
                let empty = open_writable(&image, KIND).free_space();
                let empty = empty.expect("the free space");
                let model = change(&image, KIND, seed, 16);
                let free = remove_all(&image, KIND, &model);
                // The root directory keeps its clusters.
                let root = 64 * 1024 + 2 * u64::from(layout.cluster_size());
                assert!(free <= empty && free + root >= empty, "{layout:?}");
            });
        }
    });
}

#[test]
fn attributes_and_times_survive() {
    let image = SharedImage::new(layouts()[3].build());
    let mut fs = open_writable(&image, KIND);
    let time = Utc.with_ymd_and_hms(2021, 2, 3, 4, 5, 6).unwrap();
    let change = MetadataChange {
        created: Some(time),
        modified: Some(time),
        // exFAT cannot store this time, so it keeps the old one.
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
    let mut fs = open_writable(&image, KIND);
    writer(fs.as_mut()).create_directory("old").expect("create");
    writer(fs.as_mut()).create_file("old/file").expect("create");
    let directory = fs
        .open("old")
        .and_then(fsmnt_vfs::OpenedTarget::into_directory)
        .expect("open a directory");
    writer(fs.as_mut())
        .rename("old", "new", false)
        .expect("rename");
    let entries = fs
        .load_open_directory(&directory)
        .expect("list the open directory");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "file");
}

#[test]
fn a_drive_letter_in_a_new_name_is_an_error() {
    let image = SharedImage::new(layouts()[0].build());
    let mut fs = open_writable(&image, KIND);
    let result = writer(fs.as_mut()).create_file("a:b");
    assert!(matches!(result, Err(FsError::InvalidPath(_))));
}

#[test]
fn a_new_file_has_the_time_of_the_given_clock() {
    let clock = Clock::new(|| Utc.with_ymd_and_hms(2021, 2, 3, 4, 5, 6).unwrap());
    let image = SharedImage::new(layouts()[0].build());
    let options = FilesystemOpenOptions::new().with_clock(clock);
    let mut fs = default_registry()
        .open_writable(Box::new(image), KIND, &options)
        .expect("open the volume for writes");
    writer(fs.as_mut()).create_file("file").expect("create");
    let metadata = fs.metadata("file").expect("read the metadata");
    assert_eq!(metadata.created, Some(clock.now()));
}

#[test]
fn a_volume_with_a_damaged_boot_sector_does_not_open_for_writes() {
    let mut image = layouts()[0].build();
    // The boot region has 12 sectors, and its copy follows.
    image.copy_within(..12 * 512, 12 * 512);
    image[..512].fill(0);
    let result = default_registry().open_writable(
        Box::new(SharedImage::new(image)),
        KIND,
        &FilesystemOpenOptions::new(),
    );
    let Err(FsError::Format(error)) = result else {
        panic!("a damaged volume must not open for writes");
    };
    let damaged = error.downcast::<DamagedBootSector>().expect("the type");
    assert_eq!(damaged.backup_offset, 12 * 512);
}
