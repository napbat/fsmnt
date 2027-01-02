//! Changes to NTFS volumes through the driver.

use std::io::Read as _;
use std::ops::ControlFlow;

use chrono::{TimeZone, Utc};
use flate2::read::GzDecoder;
use fsmnt_device::{DetectedBootSector, ReadAt};
use fsmnt_driver_api::FilesystemOpenOptions;
use fsmnt_drivers::{BitLockerDriver, NtfsOpenError, default_registry, registry_with_bitlocker};
use fsmnt_testkit::{check_changing_listing, check_listing, fixture_path};
use fsmnt_vfs::{
    AttributeWrite, Detail, DetailChange, DetailMask, DeviceNumber, FileKind, FileRef, FsError,
    MetadataChange, NewEntry, NewKind, OpenedTarget, TargetFilesystem,
};

use crate::model::{SharedImage, change, open_writable, remove_all, writer};

const KIND: DetectedBootSector = DetectedBootSector::Ntfs;

fn empty(cluster_size: u32) -> SharedImage {
    let path = format!("../formats/fs-ntfs/testdata/empty-{cluster_size}.gz");
    let bytes = std::fs::read(fixture_path(env!("CARGO_MANIFEST_DIR"), path));
    let mut image = Vec::new();
    GzDecoder::new(bytes.expect("Git tracks this fixture").as_slice())
        .read_to_end(&mut image)
        .expect("unpack an image");
    SharedImage::new(image)
}

fn check(image: &SharedImage) {
    let size = image.size().expect("the size");
    let mut bytes = vec![0; usize::try_from(size).expect("a small image")];
    image.read_exact_at(0, &mut bytes).expect("read the image");
    fsmnt_testkit::ntfs::check(&bytes);
}

#[test]
fn random_changes_match_the_model() {
    for (seed, cluster_size) in [(1, 512), (2, 4096), (3, 65536)] {
        let image = empty(cluster_size);
        let free = open_writable(&image, KIND).free_space();
        let model = change(&image, KIND, seed, 12);
        check(&image);
        let left = remove_all(&image, KIND, &model);
        check(&image);
        // `$MFT` and the root directory keep their clusters.
        let limit = 512 * 1024 + 8 * u64::from(cluster_size);
        assert!(
            left + limit >= free.expect("the free space"),
            "{cluster_size}"
        );
    }
}

#[test]
fn all_attributes_of_a_file_survive() {
    let image = empty(4096);
    let fs = open_writable(&image, KIND);
    let writes = writer(fs.as_ref());
    let time = |seconds| Utc.timestamp_opt(seconds, 0).single();
    let security = fs.security_descriptor("".into()).expect("read");
    let security = security.expect("the root directory has a descriptor");
    let mut new = NewEntry::new(NewKind::File);
    new.details = DetailChange {
        mode: Some(0o4750),
        uid: Some(3),
        gid: Some(70_000),
    };
    new.metadata.modified = time(77);
    new.metadata.hidden = Some(true);
    new.security = Some(&security);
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
    let mode = DetailChange {
        mode: Some(0o640),
        ..DetailChange::default()
    };
    writes
        .set_details((&file).into(), &mode)
        .expect("change the mode");
    let store = |write| writes.set_attribute((&file).into(), b"comment", b"a comment", write);
    assert!(store(AttributeWrite::Create).expect("store"));
    assert!(!store(AttributeWrite::Create).expect("the attribute is there"));
    for bad in [&b"a:b"[..], b""] {
        let error = writes.set_attribute((&file).into(), bad, b"", AttributeWrite::Create);
        assert!(matches!(error, Err(FsError::InvalidArgument)));
    }
    let error = writes.set_security_descriptor("second".into(), b"none");
    assert!(matches!(error, Err(FsError::InvalidArgument)));
    writes
        .set_security_descriptor("second".into(), &security)
        .expect("set the descriptor");

    let stream = writes.open_stream_writable((&file).into(), "zone", true);
    let stream = stream.expect("create a stream");
    writes
        .write_open_file(&stream, 0, b"of the stream")
        .expect("write");
    for (name, create) in [("zone", true), ("other", false), ("", false)] {
        let error = writes.open_stream_writable((&file).into(), name, create);
        assert!(
            matches!(
                error,
                Err(FsError::AlreadyExists(_) | FsError::NotFound(_) | FsError::InvalidPath(_))
            ),
            "{name}"
        );
    }
    writes
        .open_stream_writable("second".into(), "short", true)
        .expect("create a stream");
    writes
        .remove_stream("second".into(), "short")
        .expect("remove a stream");

    writes.set_label("a label").expect("set the label");
    assert!(matches!(
        writes.set_label(&"x".repeat(40)),
        Err(FsError::InvalidArgument)
    ));
    drop((stream, file));
    drop(fs);
    check(&image);

    let fs = default_registry().open(Box::new(image.clone()), KIND);
    let fs = fs.expect("open the volume for reads");
    let details = fs.details("second".into(), DetailMask::all());
    let details = details.expect("read the details");
    assert_eq!(details.mode, Detail::Known(0o640));
    assert_eq!(details.uid, Detail::Known(3));
    assert_eq!(details.gid, Detail::Known(70_000));
    assert_eq!(details.links, Detail::Known(1));
    let mut value = [0; 20];
    let count = fs.read_attribute("second".into(), b"comment", 2, &mut value);
    assert_eq!(count.expect("read"), Some(7));
    let found = fs.security_descriptor("second".into()).expect("read");
    assert_eq!(found.expect("a descriptor").len(), security.len());
    let mut streams = Vec::new();
    fs.list_streams("second".into(), &mut |stream| {
        streams.push((stream.name.to_owned(), stream.size));
        ControlFlow::Continue(())
    })
    .expect("list the streams");
    assert_eq!(streams, [("zone".to_owned(), 13)]);
    let info = fs.volume_info().expect("read the volume");
    assert_eq!(info.label, Detail::Known("a label".into()));
}

#[test]
fn links_and_special_files_survive() {
    let image = empty(4096);
    let fs = open_writable(&image, KIND);
    let writes = writer(fs.as_ref());
    let device = DeviceNumber {
        major: 8,
        minor: 300,
    };
    let links = [
        ("relative", &b"../file"[..]),
        ("absolute", b"/etc/passwd"),
        ("drive", br"C:\a\b"),
        ("bytes", b"a\\b:\xFF"),
    ];
    for (name, target) in links {
        let is_dir = name == "relative";
        let kind = NewKind::Symlink { target, is_dir };
        let made = writes.create_entry(name, &NewEntry::new(kind));
        assert!(made.expect("create").is_none());
    }
    for (path, kind) in [
        ("pipe", NewKind::Pipe),
        ("socket", NewKind::Socket),
        ("disk", NewKind::BlockDevice(device)),
    ] {
        writes
            .create_entry(path, &NewEntry::new(kind))
            .expect("create");
    }
    drop(fs);
    check(&image);

    let fs = default_registry().open(Box::new(image.clone()), KIND);
    let fs = fs.expect("open the volume for reads");
    for (name, target) in links {
        assert_eq!(fs.read_link(name).expect("read the link"), target, "{name}");
    }
    let disk = fs.details("disk".into(), DetailMask::all());
    let disk = disk.expect("read the details");
    assert_eq!(disk.kind, Detail::Known(FileKind::BlockDevice));
    assert_eq!(disk.device, Detail::Known(device));
    drop(fs);

    let fs = open_writable(&image, KIND);
    // A system removes each link as a file, also one to a directory.
    for (name, _) in links {
        writer(fs.as_ref())
            .remove_file(name)
            .expect("remove a link");
    }
    drop(fs);
    check(&image);
}

fn fill(fs: &dyn TargetFilesystem, count: usize) {
    let writes = writer(fs);
    writes.create_directory("d").expect("create");
    for number in 0..count {
        let path = format!("d/{number}-{}", "n".repeat(number % 90));
        writes.create_file(&path).expect("create");
    }
}

#[test]
fn a_listing_in_parts_has_each_entry_one_time() {
    let image = empty(4096);
    let fs = open_writable(&image, KIND);
    fill(fs.as_ref(), 700);
    for path in ["", "d"] {
        check_listing(fs.as_ref(), path);
    }
    drop(fs);
    let fs = default_registry().open(Box::new(image), KIND);
    let fs = fs.expect("open the volume for reads");
    for path in ["", "d"] {
        check_listing(fs.as_ref(), path);
    }
}

#[test]
fn a_listing_continues_while_the_directory_changes() {
    for batch in [1, 7, 64, 100] {
        let fs = open_writable(&empty(4096), KIND);
        fill(fs.as_ref(), 300);
        let writes = writer(fs.as_ref());
        let mut number = 0;
        check_changing_listing(fs.as_ref(), "d", batch, &mut |taken| {
            for name in taken.iter().step_by(2) {
                writes.remove_file(&format!("d/{name}")).expect("remove");
            }
            number += 1;
            // Otherwise, the last name always has one after it.
            if number > 40 {
                return;
            }
            for prefix in ["0", "5", "x"] {
                let path = format!("d/{prefix} new {number}");
                writes.create_file(&path).expect("create");
            }
        });
    }
}

#[test]
fn an_older_position_stays_valid() {
    let fs = open_writable(&empty(4096), KIND);
    fill(fs.as_ref(), 300);
    let writes = writer(fs.as_ref());
    let directory = fs.open("d").and_then(OpenedTarget::into_directory);
    let directory = directory.expect("open the directory");
    let list = |from, limit: usize| {
        let mut found = Vec::new();
        let outcome = fs.list_open_directory(
            &directory,
            from,
            fsmnt_vfs::ListDetail::Names,
            &mut |entry| {
                if found.len() == limit {
                    return ControlFlow::Break(());
                }
                found.push((entry.name.to_owned(), entry.next));
                ControlFlow::Continue(())
            },
        );
        let _ = outcome.expect("list");
        found
    };
    let first = list(fsmnt_vfs::ListPosition::START, 50);
    for (name, _) in &first[..20] {
        writes.remove_file(&format!("d/{name}")).expect("remove");
    }
    // The directory does not change after these positions.
    let second = list(first[49].1, 50);
    let third = list(second[49].1, 50);
    assert_eq!(list(second[30].1, 19), second[31..]);
    assert_eq!(list(third[9].1, 40), third[10..]);
}

#[test]
fn the_time_of_a_write_is_visible_at_once() {
    let fs = open_writable(&empty(4096), KIND);
    let writes = writer(fs.as_ref());
    let file = writes.create_file("file").expect("create");
    writes.write_open_file(&file, 0, &[1; 5000]).expect("write");
    let old = MetadataChange {
        modified: Utc.timestamp_opt(1000, 0).single(),
        ..MetadataChange::default()
    };
    writes.set_metadata("file", &old).expect("set the time");
    writes.write_open_file(&file, 0, &[2; 5000]).expect("write");
    let written = fs.metadata("file").expect("read").modified;
    assert!(written > old.modified);
    let listed = fs.read_dir("").expect("list");
    let listed = listed.iter().find(|entry| entry.name == "file");
    assert_eq!(listed.expect("the file").metadata.modified, written);
    writes.sync().expect("flush");
    assert_eq!(fs.metadata("file").expect("read").modified, written);

    // A program that unpacks an archive sets the time after the last write.
    writes.write_open_file(&file, 0, &[3; 5000]).expect("write");
    writes.set_metadata("file", &old).expect("set the time");
    writes.sync().expect("flush");
    assert_eq!(fs.metadata("file").expect("read").modified, old.modified);
}

#[test]
fn a_volume_that_is_in_use_tells_what_to_do() {
    let image = empty(4096);
    let fs = open_writable(&image, KIND);
    writer(fs.as_ref()).create_file("file").expect("create");
    writer(fs.as_ref()).sync().expect("flush");
    // The mark of the first change is on the volume until the drop.
    let open = |image: &SharedImage| {
        default_registry().open_writable(
            Box::new(image.clone()),
            KIND,
            &FilesystemOpenOptions::default(),
        )
    };
    let Err(FsError::Format(error)) = open(&image) else {
        panic!("the volume must not open");
    };
    let error = error.downcast::<NtfsOpenError>().expect("the error");
    assert!(matches!(*error, NtfsOpenError::Dirty(_)), "{error}");
    assert!(error.to_string().contains("chkdsk /f"), "{error}");
    drop(fs);

    let fs = open(&image).expect("the volume is clean again");
    let writes = writer(fs.as_ref());
    let file = writes.create_file("hiberfil.sys").expect("create");
    writes.write_open_file(&file, 0, b"HIBR").expect("write");
    drop((file, fs));
    let Err(FsError::Format(error)) = open(&image) else {
        panic!("the volume must not open");
    };
    let error = error.downcast::<NtfsOpenError>().expect("the error");
    assert!(matches!(*error, NtfsOpenError::Hibernated(_)), "{error}");
    assert!(error.to_string().contains("shutdown /s"), "{error}");

    // The same volume in a BitLocker volume has the same reason.
    let image = SharedImage::new(fsmnt_testkit::bitlocker::encrypt(&bytes_of(&image)));
    let registry = registry_with_bitlocker(BitLockerDriver::new());
    let error = registry.open_writable(
        Box::new(image),
        DetectedBootSector::BitLocker,
        &FilesystemOpenOptions::default(),
    );
    let Err(FsError::Format(error)) = error else {
        panic!("the volume must not open");
    };
    assert!(matches!(
        error.downcast_ref::<NtfsOpenError>(),
        Some(NtfsOpenError::Hibernated(_))
    ));
}

#[test]
fn a_removed_file_stays_usable_through_its_handle() {
    let fs = open_writable(&empty(4096), KIND);
    let writes = writer(fs.as_ref());
    let file = writes.create_file("file").expect("create");
    writes.remove_file("file").expect("remove");
    writes.write_open_file(&file, 0, b"content").expect("write");
    let details = fs.details(FileRef::File(&file), DetailMask::LINKS);
    assert_eq!(details.expect("details").links, Detail::Known(0));
    assert!(matches!(
        writes.create_link((&file).into(), "again"),
        Err(FsError::NotFound(_))
    ));
    let mut buffer = [0; 10];
    assert_eq!(fs.read_open_file(&file, 0, &mut buffer).expect("read"), 7);
}

fn bytes_of(image: &SharedImage) -> Vec<u8> {
    let size = fsmnt_device::ReadAt::size(image).expect("the size");
    let mut bytes = vec![0; usize::try_from(size).expect("a small image")];
    fsmnt_device::ReadAt::read_exact_at(image, 0, &mut bytes).expect("read");
    bytes
}
