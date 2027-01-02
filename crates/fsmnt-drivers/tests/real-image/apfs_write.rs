//! Changes to APFS volumes through the driver.

use chrono::{TimeZone, Utc};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{FilesystemOpenOptions, FilesystemRoot, OpenError};
use fsmnt_drivers::default_registry;
use fsmnt_testkit::read_zstd_fixture;
use fsmnt_vfs::{
    AttributeWrite, Detail, DetailChange, DetailMask, DeviceNumber, FileKind, FileRef, FsError,
    FsResult, MetadataChange, NewEntry, NewKind, TargetFilesystem,
};

use crate::model::{SharedImage, change, open_writable, remove_all, writer};

const KIND: DetectedBootSector = DetectedBootSector::Apfs;

fn empty(name: &str) -> SharedImage {
    let path = format!("../formats/fs-apfs/testdata/empty-{name}.img.zst");
    let image = read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path);
    SharedImage::new(image.expect("Git has this image"))
}

fn open(
    image: &SharedImage,
    options: &FilesystemOpenOptions,
) -> FsResult<Box<dyn TargetFilesystem>> {
    default_registry().open_writable(Box::new(image.clone()), KIND, options)
}

#[test]
fn random_changes_match_the_model() {
    for (seed, name) in (1..).zip(["small", "sensitive", "medium"]) {
        let image = empty(name);
        let before = open_writable(&image, KIND).free_space();
        let model = change(&image, KIND, seed, 16);
        let free = remove_all(&image, KIND, &model);
        // The last checkpoints and the tables keep some blocks.
        assert!(
            free + 40 * 4096 >= before.expect("the free space"),
            "{name}"
        );
    }
}

#[test]
fn a_change_needs_the_option_for_unproven_writes() {
    let image = empty("small");
    let options = FilesystemOpenOptions::new();
    let Err(FsError::Format(error)) = open(&image, &options) else {
        panic!("no macOS has checked the writer");
    };
    assert!(error.to_string().contains("--unproven-writes"));
    let error = error.downcast::<OpenError>().expect("the type");
    assert_eq!(*error, OpenError::UnprovenWrites { driver: "apfs" });

    let options = options.with_unproven_writes(true);
    let wrong = options.clone().with_root(FilesystemRoot::Index(1));
    assert!(open(&image, &wrong).is_err());
    open(&image, &options).expect("open for changes");
}

#[test]
fn a_container_that_nobody_closed_needs_the_option_for_a_repair() {
    let image = empty("small");
    let fs = open_writable(&image, KIND);
    writer(fs.as_ref()).create_file("file").expect("create");
    writer(fs.as_ref()).sync().expect("sync");
    writer(fs.as_ref()).create_file("lost").expect("create");
    // As after a stop of the system.
    let size = fs.total_size().expect("the size");
    let mut bytes = vec![0; usize::try_from(size).expect("a small image")];
    fsmnt_device::ReadAt::read_exact_at(&image, 0, &mut bytes).expect("read");
    let image = SharedImage::new(bytes);

    let options = FilesystemOpenOptions::new().with_unproven_writes(true);
    assert!(matches!(open(&image, &options), Err(FsError::Format(_))));
    let fs = open(&image, &options.clone().with_repair(true)).expect("repair");
    assert_eq!(fs.notices().len(), 1);
    assert!(fs.try_exists("file").expect("look for the file"));
    assert!(!fs.try_exists("lost").expect("look for the file"));
    drop(fs);
    let fs = open(&image, &options.with_repair(true)).expect("the container is closed");
    assert_eq!(fs.notices(), [] as [String; 0]);
}

#[test]
fn details_attributes_and_links_survive() {
    let image = empty("small");
    let fs = open_writable(&image, KIND);
    let time = |nanoseconds| Some(Utc.timestamp_nanos(nanoseconds));
    let mut new = NewEntry::new(NewKind::File);
    new.details = DetailChange {
        mode: Some(0o4750),
        uid: Some(3),
        gid: Some(4),
    };
    new.metadata.modified = time(77_000_000_123);
    let writes = writer(fs.as_ref());
    let file = writes.create_entry("file", &new).expect("create");
    let file = file.expect("the open file");
    let found = fs.metadata("file").expect("read the metadata");
    assert_eq!(format!("{:?}", file.metadata()), format!("{found:?}"));
    assert_eq!(found.modified, time(77_000_000_123));

    let link = NewEntry::new(NewKind::Symlink {
        target: b"../file",
        is_dir: false,
    });
    writes.create_entry("link", &link).expect("create a link");
    let number = DeviceNumber {
        major: 200,
        minor: 70_000,
    };
    let device = NewEntry::new(NewKind::BlockDevice(number));
    writes.create_entry("device", &device).expect("create");
    writes.rename("file", "moved", false).expect("move");
    // The handle has the old path.
    let file_ref = FileRef::File(&file);
    writes.create_link(file_ref, "second").expect("link");
    let store = |value, write| writes.set_attribute(file_ref, b"user.name", value, write);
    assert!(!store(b"none", AttributeWrite::Replace).expect("store"));
    assert!(store(b"first", AttributeWrite::Create).expect("store"));
    assert!(!store(b"none", AttributeWrite::Create).expect("store"));
    assert!(store(b"a value", AttributeWrite::Replace).expect("store"));
    let result = writes.set_attribute(
        file_ref,
        b"com.apple.fs.symlink",
        b"",
        AttributeWrite::default(),
    );
    assert!(matches!(result, Err(FsError::InvalidArgument)));
    let change = MetadataChange {
        readonly: Some(true),
        created: time(-5),
        ..MetadataChange::default()
    };
    writes.set_metadata("second", &change).expect("change");
    drop(file);
    drop(fs);

    let writable = open_writable(&image, KIND);
    let reader = default_registry().open(Box::new(image.clone()), KIND);
    for fs in [reader.expect("open for reads"), writable] {
        let details = fs.details("moved".into(), DetailMask::all());
        let details = details.expect("details");
        assert_eq!(details.kind, Detail::Known(FileKind::File));
        assert_eq!(details.mode, Detail::Known(0o4550));
        assert_eq!(
            (details.uid, details.gid),
            (Detail::Known(3), Detail::Known(4))
        );
        assert_eq!(details.links, Detail::Known(2));
        let metadata = fs.metadata("second").expect("read the metadata");
        assert!(metadata.readonly);
        assert_eq!(fs.read_link("link").expect("the target"), b"../file");
        let details = fs.details("device".into(), DetailMask::all());
        assert_eq!(details.expect("details").device, Detail::Known(number));
        let mut value = [0; 20];
        let count = fs.read_attribute("second".into(), b"user.name", 2, &mut value);
        assert_eq!(count.expect("read"), Some(5));
        assert_eq!(value[..5], *b"value");
        for name in [&b"com.apple.fs.symlink"[..], b"none"] {
            let size = fs.attribute_size("link".into(), name);
            assert_eq!(size.expect("look"), None);
        }
    }
}
