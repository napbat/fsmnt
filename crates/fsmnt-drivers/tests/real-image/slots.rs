//! Listings in parts, details and labels of FAT and exFAT, whose directories are lists of
//! slots.

use std::ops::ControlFlow;

use chrono::{TimeZone, Utc};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::FilesystemOpenOptions;
use fsmnt_drivers::default_registry;
use fsmnt_testkit::exfat::EmptyExFat;
use fsmnt_testkit::fat::EmptyFat;
use fsmnt_testkit::{check_changing_listing, check_listing};
use fsmnt_vfs::{
    CaseRule, Detail, DetailMask, FileKind, FileRef, FsError, ListDetail, ListOutcome,
    ListPosition, MetadataChange, OpenedTarget, TargetFilesystem, VolumeFeatures,
};

use crate::model::{SharedImage, open_writable, writer};

fn images() -> [(SharedImage, DetectedBootSector); 3] {
    let fat = |bits| EmptyFat {
        bits,
        sector_size: 512,
        sectors_per_cluster: 1,
        clusters: 5000,
        root_entries: 2048,
    };
    let exfat = EmptyExFat {
        sector_size: 512,
        sectors_per_cluster: 1,
        clusters: 5000,
    };
    [
        (fat(16).build(), DetectedBootSector::Fat16),
        (fat(32).build(), DetectedBootSector::Fat32),
        (exfat.build(), DetectedBootSector::ExFat),
    ]
    .map(|(image, kind)| (SharedImage::new(image), kind))
}

fn open(image: &SharedImage, kind: DetectedBootSector) -> Box<dyn TargetFilesystem> {
    default_registry()
        .open(Box::new(image.clone()), kind)
        .expect("open the volume")
}

fn name(number: usize) -> String {
    // Names of one slot, and of several ones.
    format!("{number}{}", "-".repeat(number * 7 % 60))
}

#[test]
fn listings_in_parts_have_each_entry() {
    for (image, kind) in images() {
        let volume = open_writable(&image, kind);
        let writes = writer(&*volume);
        check_listing(&*volume, "");
        writes.create_directory("directory").expect("create");
        for directory in ["", "directory/"] {
            for number in 0..150 {
                let path = format!("{directory}{}", name(number));
                drop(writes.create_file(&path).expect("create"));
            }
        }
        for path in ["", "directory"] {
            check_listing(&*volume, path);
        }
        drop(volume);
        let volume = open(&image, kind);
        for path in ["", "directory"] {
            check_listing(&*volume, path);
        }
    }
}

#[test]
fn a_listing_goes_on_while_the_directory_changes() {
    for (image, kind) in images() {
        let volume = open_writable(&image, kind);
        let writes = writer(&*volume);
        writes.create_directory("directory").expect("create");
        let path = |name: &str| format!("directory/{name}");
        for number in 0..300 {
            drop(writes.create_file(&path(&name(number))).expect("create"));
        }
        let mut next = 300;
        check_changing_listing(&*volume, "directory", 7, &mut |taken| {
            // The new names go to the slots of the removed ones.
            for name in &taken[..3] {
                writes.remove_file(&path(name)).expect("remove");
            }
            for _ in 0..2 {
                drop(writes.create_file(&path(&name(next))).expect("create"));
                next += 1;
            }
            let moved = path(&format!("moved {next}"));
            writes
                .rename(&path(&taken[4]), &moved, false)
                .expect("rename");
        });
    }
}

/// The visitor of a listing can use the volume, also for changes.
#[test]
fn a_visitor_can_change_the_volume() {
    for (image, kind) in images() {
        let volume = open_writable(&image, kind);
        let writes = writer(&*volume);
        for number in 0..5 {
            drop(writes.create_file(&name(number)).expect("create"));
        }
        let root = volume.open("").and_then(OpenedTarget::into_directory);
        let outcome = volume.list_open_directory(
            &root.expect("the root"),
            ListPosition::START,
            ListDetail::Names,
            &mut |entry| {
                writes.remove_file(entry.name).expect("remove");
                ControlFlow::Continue(())
            },
        );
        assert_eq!(outcome.expect("list"), ListOutcome::End);
        assert!(volume.read_dir("").expect("list").is_empty());
    }
}

#[test]
fn details_say_what_the_formats_do_not_have() {
    for (image, kind) in images() {
        let volume = open_writable(&image, kind);
        let writes = writer(&*volume);
        writes.create_directory("directory").expect("create");
        let file = writes.create_file("directory/file").expect("create");
        let want = DetailMask::all();
        let details = |file: FileRef<'_>| volume.details(file, want).expect("details");

        let empty = details((&file).into());
        assert_eq!(empty.kind, Detail::Known(FileKind::File));
        assert_eq!(empty.file_id, Detail::Absent, "it has no cluster");
        for absent in [empty.uid, empty.gid] {
            assert_eq!(absent, Detail::Absent);
        }
        assert_eq!((empty.mode, empty.links), (Detail::Absent, Detail::Absent));

        writes.write_open_file(&file, 0, &[1; 2000]).expect("write");
        let by_handle = details((&file).into());
        assert!(by_handle.file_id.known().is_some());
        assert_eq!(by_handle, details("directory/file".into()));
        let listed = volume.read_dir("directory").expect("list");
        assert_eq!(listed[0].file_id, by_handle.file_id.known());

        let directory = volume.open("directory").expect("open");
        assert_eq!(details((&directory).into()), details("directory".into()));
        assert_eq!(
            details((&directory).into()).kind,
            Detail::Known(FileKind::Directory)
        );
        assert_eq!(details("".into()).kind, Detail::Known(FileKind::Directory));
        assert!(matches!(
            volume.details("nothing".into(), want),
            Err(FsError::NotFound(_))
        ));
    }
}

#[test]
fn a_label_and_the_limits_are_in_the_volume_information() {
    for (image, kind) in images() {
        let volume = open_writable(&image, kind);
        let writes = writer(&*volume);
        let label = |volume: &dyn TargetFilesystem| {
            let info = volume.volume_info().expect("the information");
            info.label.known().expect("the formats have labels")
        };
        writes.set_label("SOME LABEL").expect("set");
        assert_eq!(label(&*volume), "SOME LABEL");
        assert!(matches!(
            writes.set_label("more than eleven"),
            Err(FsError::InvalidArgument)
        ));
        assert!(volume.read_dir("").expect("list").is_empty());
        drop(volume);
        let volume = open(&image, kind);
        assert_eq!(label(&*volume), "SOME LABEL");

        let info = volume.volume_info().expect("the information");
        assert_eq!(info.case_rule, Detail::Known(CaseRule::Insensitive));
        assert_eq!(info.name_limit.known().expect("a limit").length, 255);
        assert_eq!(info.has(VolumeFeatures::HARD_LINKS), Some(false));
        assert_eq!(info.has(VolumeFeatures::STABLE_POSITIONS), Some(true));
        drop(volume);
        let volume = open_writable(&image, kind);
        writer(&*volume).set_label("").expect("remove");
        assert_eq!(label(&*volume), "");
    }
}

/// What [`fsmnt_vfs::TimeRule`] promises.
#[test]
fn times_follow_the_rules_of_the_volume() {
    for (image, kind) in images() {
        let volume = open_writable(&image, kind);
        let writes = writer(&*volume);
        drop(writes.create_file("file").expect("create"));
        let info = volume.volume_info().expect("the information");
        let rules = [info.created, info.modified, info.accessed].map(|rule| {
            let rule = rule.known().expect("the formats have these times");
            (rule.first, rule.last, rule.resolution)
        });
        for (time, edge) in [
            (Utc.with_ymd_and_hms(1601, 1, 1, 0, 0, 0), Some(true)),
            (Utc.with_ymd_and_hms(2300, 1, 1, 0, 0, 0), Some(false)),
            (Utc.with_ymd_and_hms(2021, 2, 3, 4, 5, 7), None),
        ] {
            let time = time.unwrap() + chrono::TimeDelta::milliseconds(777);
            let change = MetadataChange {
                created: Some(time),
                modified: Some(time),
                accessed: Some(time),
                ..MetadataChange::default()
            };
            writes.set_metadata("file", &change).expect("change");
            let found = volume.metadata("file").expect("read");
            let found = [found.created, found.modified, found.accessed];
            for (found, (first, last, step)) in found.into_iter().zip(rules) {
                let expected = match edge {
                    Some(true) => first,
                    Some(false) => last,
                    None => {
                        let nanoseconds = time.timestamp_nanos_opt().expect("this century");
                        let step = i64::try_from(step).expect("a small step");
                        Utc.timestamp_nanos(nanoseconds - nanoseconds % step)
                    }
                };
                assert_eq!(found, Some(expected), "{kind:?}");
            }
        }
    }
}

#[test]
fn the_smallest_stage_is_enough_for_each_change() {
    for (image, kind) in images() {
        let options = FilesystemOpenOptions::new().with_stage_bytes(0);
        let volume = default_registry()
            .open_writable(Box::new(image.clone()), kind, &options)
            .expect("open for writes");
        let writes = writer(&*volume);
        writes.create_directory("directory").expect("create");
        for number in 0..200 {
            let path = format!("directory/{}", name(number));
            let file = writes.create_file(&path).expect("create");
            let data = vec![u8::try_from(number).expect("small"); 3000];
            writes.write_open_file(&file, 0, &data).expect("write");
        }
        drop(volume);
        let volume = open(&image, kind);
        for number in 0..200 {
            let content = volume.read(&format!("directory/{}", name(number)));
            let expected = vec![u8::try_from(number).expect("small"); 3000];
            assert!(content.expect("read") == expected, "{number}");
        }
    }
}
