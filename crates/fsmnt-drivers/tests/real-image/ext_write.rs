//! Changes to ext volumes through the driver.

use std::io::Read as _;
use std::ops::ControlFlow;

use chrono::{TimeZone, Utc};
use flate2::read::GzDecoder;
use fsmnt_device::{DetectedBootSector, ReadAt};
use fsmnt_driver_api::{FilesystemOpenOptions, OpenError};
use fsmnt_drivers::{ExtOpenError, default_registry};
use fsmnt_testkit::{check_listing, fixture_path};
use fsmnt_vfs::{
    AttributeWrite, Detail, DetailChange, DetailMask, DeviceNumber, FileKind, FileRef, FsError,
    MetadataChange, NewEntry, NewKind,
};

use crate::model::{SharedImage, change, open_writable, remove_all, writer};

const KIND: DetectedBootSector = DetectedBootSector::Ext;

/// An empty volume: `ext2` without a journal, or `ext4`.
fn empty(name: &str) -> SharedImage {
    let path = format!("../fsmnt/testdata/ext/{name}.img.gz");
    let bytes = std::fs::read(fixture_path(env!("CARGO_MANIFEST_DIR"), path));
    let mut image = Vec::new();
    GzDecoder::new(bytes.expect("Git tracks this fixture").as_slice())
        .read_to_end(&mut image)
        .expect("unpack an image");
    SharedImage::new(image)
}

fn bytes(image: &SharedImage) -> Vec<u8> {
    let size = image.size().expect("the size");
    let mut bytes = vec![0; usize::try_from(size).expect("a small image")];
    image.read_exact_at(0, &mut bytes).expect("read the image");
    bytes
}

#[test]
fn random_changes_match_the_model() {
    for (seed, name) in [(1, "ext2"), (2, "ext4"), (3, "ext4")] {
        let image = empty(name);
        let free = open_writable(&image, KIND).free_space();
        let model = change(&image, KIND, seed, 12);
        let left = remove_all(&image, KIND, &model);
        // The root directory keeps its blocks.
        assert!(left + 64 * 1024 >= free.expect("the free space"), "{name}");
    }
}

#[test]
fn details_links_and_attributes_survive() {
    for name in ["ext2", "ext4"] {
        let image = empty(name);
        let fs = open_writable(&image, KIND);
        let writes = writer(fs.as_ref());
        let time = |seconds| Utc.timestamp_opt(seconds, 0).single();
        let mut new = NewEntry::new(NewKind::File);
        new.details = DetailChange {
            mode: Some(0o4750),
            uid: Some(3),
            gid: Some(70_000),
        };
        new.metadata.modified = time(77);
        let file = writes.create_entry("file", &new).expect("create");
        let file = file.expect("the open file");
        let found = fs.metadata("file").expect("read the metadata");
        assert_eq!(format!("{:?}", file.metadata()), format!("{found:?}"));
        assert_eq!(found.modified, time(77));
        writes
            .create_link((&file).into(), "second")
            .expect("create a hard link");
        // The file has another name now, and the handle still finds it.
        writes.remove_file("file").expect("remove");
        let change = DetailChange {
            mode: Some(0o640),
            ..DetailChange::default()
        };
        writes
            .set_details((&file).into(), &change)
            .expect("change the mode");
        let stored = writes.set_attribute(
            FileRef::File(&file),
            b"user.comment",
            b"a comment",
            AttributeWrite::Create,
        );
        assert!(stored.expect("store"));

        let device = DeviceNumber {
            major: 8,
            minor: 300,
        };
        let target = &b"../file"[..];
        for (name, kind) in [
            (
                "link",
                NewKind::Symlink {
                    target,
                    is_dir: false,
                },
            ),
            ("pipe", NewKind::Pipe),
            ("disk", NewKind::BlockDevice(device)),
        ] {
            let made = writes.create_entry(name, &NewEntry::new(kind));
            assert!(made.expect("create").is_none());
        }
        writes.set_label("a label").expect("set the label");
        let bad = DetailChange {
            mode: Some(0o10_000),
            ..DetailChange::default()
        };
        let error = writes.set_details("second".into(), &bad);
        assert!(matches!(error, Err(FsError::InvalidArgument)));
        drop((fs, file));

        let fs = default_registry().open(Box::new(image.clone()), KIND);
        let fs = fs.expect("open the volume for reads");
        let details = fs.details("second".into(), DetailMask::all());
        let details = details.expect("read the details");
        assert_eq!(details.mode, Detail::Known(0o640));
        assert_eq!(details.uid, Detail::Known(3));
        assert_eq!(details.gid, Detail::Known(70_000));
        assert_eq!(details.links, Detail::Known(1));
        let mut value = [0; 20];
        let count = fs.read_attribute("second".into(), b"user.comment", 2, &mut value);
        assert_eq!(count.expect("read"), Some(7));
        assert_eq!(&value[..7], b"comment");
        assert_eq!(fs.read_link("link").expect("read the link"), target);
        let disk = fs.details("disk".into(), DetailMask::all());
        let disk = disk.expect("read the details");
        assert_eq!(disk.kind, Detail::Known(FileKind::BlockDevice));
        assert_eq!(disk.device, Detail::Known(device));
        let info = fs.volume_info().expect("read the volume");
        assert_eq!(info.label, Detail::Known("a label".into()));
    }
}

#[test]
fn a_listing_in_parts_has_each_entry_one_time() {
    let fs = open_writable(&empty("ext4"), KIND);
    let writes = writer(fs.as_ref());
    writes.create_directory("d").expect("create");
    for number in 0..200 {
        let path = format!("d/{number} {}", "n".repeat(number % 90));
        writes.create_file(&path).expect("create");
    }
    check_listing(fs.as_ref(), "d");
}

#[test]
fn the_read_only_state_is_in_the_mode() {
    let fs = open_writable(&empty("ext4"), KIND);
    let writes = writer(fs.as_ref());
    writes.create_file("file").expect("create");
    for readonly in [true, false] {
        let change = MetadataChange {
            readonly: Some(readonly),
            ..MetadataChange::default()
        };
        writes.set_metadata("file", &change).expect("change");
        let metadata = fs.metadata("file").expect("read the metadata");
        assert_eq!(metadata.readonly, readonly);
        let opened = writes.open_writable("file");
        assert_eq!(
            matches!(opened, Err(FsError::PermissionDenied(_))),
            readonly
        );
    }
}

#[test]
fn a_volume_that_nobody_closed_needs_the_option_for_a_repair() {
    let image = empty("ext4");
    let fs = open_writable(&image, KIND);
    let writes = writer(fs.as_ref());
    let file = writes.create_file("file").expect("create");
    writes.write_open_file(&file, 0, b"content").expect("write");
    writes.remove_file("file").expect("remove");
    writes.create_file("kept").expect("create");
    writes.sync().expect("sync");
    let crashed = bytes(&image);
    drop((file, fs));

    let open = |image: &SharedImage, repair| {
        let options = FilesystemOpenOptions::default().with_repair(repair);
        default_registry().open_writable(Box::new(image.clone()), KIND, &options)
    };
    let image = SharedImage::new(crashed.clone());
    let Err(FsError::Format(error)) = open(&image, false) else {
        panic!("the volume must not open");
    };
    let error = error.downcast::<ExtOpenError>().expect("the error");
    assert!(matches!(*error, ExtOpenError::NeedsRepair(_)));
    assert!(error.to_string().contains("--repair"));
    assert!(bytes(&image) == crashed, "the refusal changed the volume");

    let fs = open(&image, true).expect("open with a repair");
    let [notice] = &fs.notices()[..] else {
        panic!("one notice: {:?}", fs.notices());
    };
    assert!(notice.contains("freed 1 removed"), "{notice}");
    assert!(fs.try_is_file("kept").expect("look"));
    drop(fs);
    assert!(
        open(&image, false)
            .expect("open again")
            .notices()
            .is_empty()
    );

    let options = FilesystemOpenOptions::default().with_salvage(true);
    let error = default_registry().open_writable(Box::new(image), KIND, &options);
    let Err(FsError::Format(error)) = error else {
        panic!("a salvage cannot write");
    };
    assert!(error.downcast::<OpenError>().is_ok());
}

#[test]
fn an_access_list_goes_through_both_sides() {
    const NAME: &[u8] = b"system.posix_acl_access";

    let fs = open_writable(&empty("ext4"), KIND);
    let writes = writer(fs.as_ref());
    writes.create_file("file").expect("create");
    let mut list = vec![2, 0, 0, 0];
    for (tag, perm, id) in [
        (1, 6, !0),
        (2, 4, 9),
        (4, 4, !0),
        (16, 6, !0),
        (32, 0, !0_u32),
    ] {
        list.extend([tag, 0, perm, 0]);
        list.extend(id.to_le_bytes());
    }
    let stored = writes.set_attribute("file".into(), NAME, &list, AttributeWrite::default());
    assert!(stored.expect("store"));
    let mut value = vec![0; 100];
    let count = fs.read_attribute("file".into(), NAME, 0, &mut value);
    assert_eq!(&value[..count.expect("read").expect("it exists")], list);
    let details = fs.details("file".into(), DetailMask::MODE).expect("read");
    assert_eq!(details.mode, Detail::Known(0o660));
    let mut names = Vec::new();
    fs.list_attributes("file".into(), &mut |entry| {
        names.push((entry.name.to_vec(), entry.size));
        ControlFlow::Continue(())
    })
    .expect("list");
    assert_eq!(names, [(NAME.to_vec(), list.len() as u64)]);
    assert!(
        writes
            .remove_attribute("file".into(), NAME)
            .expect("remove")
    );
    assert!(
        !writes
            .remove_attribute("file".into(), NAME)
            .expect("remove")
    );
}
