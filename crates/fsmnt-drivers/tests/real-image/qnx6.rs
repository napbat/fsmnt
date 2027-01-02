//! Changes to QNX6 volumes through the driver.

use chrono::{TimeZone, Utc};
use fsmnt_device::{DetectedBootSector, WriteAt};
use fsmnt_driver_api::{Clock, FilesystemOpenOptions, OpenError};
use fsmnt_drivers::default_registry;
use fsmnt_testkit::exfat::EmptyExFat;
use fsmnt_testkit::qnx6::{EmptyQnx6, FixtureByteOrder};
use fsmnt_vfs::{
    Detail, DetailChange, DetailMask, FileKind, FileRef, FsError, MetadataChange, NewEntry, NewKind,
};

use crate::model::{SharedImage, change, open_writable, remove_all, writer};

const KIND: DetectedBootSector = DetectedBootSector::Qnx6;

const SMALL: EmptyQnx6 = EmptyQnx6 {
    byte_order: FixtureByteOrder::Little,
    block_size: 1024,
    blocks: 2000,
    inodes: 256,
    reserve: 3,
};

#[test]
fn random_changes_match_the_model() {
    std::thread::scope(|scope| {
        for (seed, layout) in (1..).zip([
            SMALL,
            EmptyQnx6 {
                byte_order: FixtureByteOrder::Big,
                block_size: 512,
                blocks: 30_000,
                inodes: 1024,
                ..SMALL
            },
            EmptyQnx6 {
                block_size: 4096,
                blocks: 4000,
                inodes: 1024,
                ..SMALL
            },
        ]) {
            scope.spawn(move || {
                let image = SharedImage::new(layout.build());
                let empty = open_writable(&image, KIND).free_space();
                let model = change(&image, KIND, seed, 16);
                let free = remove_all(&image, KIND, &model);
                // The root directory and the tree of the long names keep their blocks.
                let kept = u64::from(layout.block_size) * 64;
                assert!(free + kept >= empty.expect("the free space"), "{layout:?}");
            });
        }
    });
}

#[test]
fn details_and_links_survive() {
    let image = SharedImage::new(SMALL.build());
    let fs = open_writable(&image, KIND);
    let time = |seconds| Utc.timestamp_opt(seconds, 0).single();
    let mut new = NewEntry::new(NewKind::File);
    new.details = DetailChange {
        mode: Some(0o4750),
        uid: Some(3),
        gid: Some(4),
    };
    new.metadata.modified = time(77);
    let writes = writer(fs.as_ref());
    let file = writes.create_entry("file", &new).expect("create");
    let file = file.expect("the open file");
    let found = fs.metadata("file").expect("read the metadata");
    assert_eq!(format!("{:?}", file.metadata()), format!("{found:?}"));
    assert_eq!(found.modified, time(77));

    let link = NewEntry::new(NewKind::Symlink {
        target: b"../file",
        is_dir: false,
    });
    writes.create_entry("link", &link).expect("create a link");
    assert!(matches!(
        writes.open_writable("link"),
        Err(FsError::NotAFile(_))
    ));
    writes.rename("file", "moved", false).expect("move");
    // The handle has the old path.
    writes
        .create_link(FileRef::File(&file), "second")
        .expect("link");
    let change = DetailChange {
        gid: Some(9),
        ..DetailChange::default()
    };
    writes
        .set_details(FileRef::File(&file), &change)
        .expect("change");
    let change = MetadataChange {
        readonly: Some(true),
        created: time(-5),
        accessed: time(i64::from(u32::MAX) + 1),
        ..MetadataChange::default()
    };
    writes.set_metadata("second", &change).expect("change");
    drop(file);

    let change = DetailChange {
        mode: Some(0o10_000),
        ..DetailChange::default()
    };
    let result = writes.set_details("moved".into(), &change);
    assert!(matches!(result, Err(FsError::InvalidArgument)));
    let pipe = writes.create_entry("pipe", &NewEntry::new(NewKind::Pipe));
    assert!(matches!(pipe, Err(FsError::Unsupported(_))));
    let result = writes.remove_directory(".boot");
    assert!(matches!(result, Err(FsError::PermissionDenied(_))));
    drop(fs);

    let fs = default_registry()
        .open(Box::new(image), KIND)
        .expect("open for reads");
    let details = fs
        .details("moved".into(), DetailMask::all())
        .expect("details");
    assert_eq!(details.kind, Detail::Known(FileKind::File));
    assert_eq!(details.mode, Detail::Known(0o4550));
    assert_eq!(
        (details.uid, details.gid),
        (Detail::Known(3), Detail::Known(9))
    );
    assert_eq!(details.links, Detail::Known(2));
    let metadata = fs.metadata("second").expect("read the metadata");
    assert!(metadata.readonly);
    assert_eq!(metadata.created, time(0));
    assert_eq!(metadata.accessed, time(u32::MAX.into()));
    assert_eq!(fs.read_link("link").expect("the target"), b"../file");
}

#[test]
fn a_new_file_has_the_time_of_the_given_clock() {
    let clock = Clock::new(|| Utc.with_ymd_and_hms(2021, 2, 3, 4, 5, 6).unwrap());
    let options = FilesystemOpenOptions::new().with_clock(clock);
    let fs = default_registry()
        .open_writable(Box::new(SharedImage::new(SMALL.build())), KIND, &options)
        .expect("open the volume for writes");
    writer(fs.as_ref()).create_file("file").expect("create");
    let metadata = fs.metadata("file").expect("read the metadata");
    assert_eq!(metadata.created, Some(clock.now()));
}

#[test]
fn a_damaged_superblock_needs_the_option_for_a_repair() {
    let image = SharedImage::new(SMALL.build());
    let fs = open_writable(&image, KIND);
    writer(fs.as_ref()).create_file("file").expect("create");
    drop(fs);
    // The first change went to the second superblock, which is the newer one then.
    image
        .write_all_at(0x2000 + 100, &[0x12; 4])
        .expect("damage");

    let open = |repair| {
        let options = FilesystemOpenOptions::new().with_repair(repair);
        default_registry().open_writable(Box::new(image.clone()), KIND, &options)
    };
    assert!(matches!(open(false), Err(FsError::Format(_))));
    let fs = open(true).expect("repair the volume");
    assert_eq!(fs.notices().len(), 1);
    assert!(fs.try_exists("file").expect("look for the file"));
    drop(fs);
    for repair in [false, true] {
        let fs = open(repair).expect("the volume is good");
        assert_eq!(fs.notices(), [] as [String; 0]);
    }
}

#[test]
fn a_driver_without_a_repair_refuses_the_option() {
    let image = EmptyExFat {
        sector_size: 512,
        sectors_per_cluster: 1,
        clusters: 1000,
    };
    let result = default_registry().open_writable(
        Box::new(SharedImage::new(image.build())),
        DetectedBootSector::ExFat,
        &FilesystemOpenOptions::new().with_repair(true),
    );
    let Err(FsError::Format(error)) = result else {
        panic!("exFAT has no repair");
    };
    let error = error.downcast::<OpenError>().expect("the type");
    assert_eq!(*error, OpenError::UnsupportedRepair { driver: "exfat" });
}
