//! Changes volumes on a disk in memory.

use alloc::boxed::Box;

use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions};
use fsmnt_parser_core::memory::try_box;
use fsmnt_vfs::{FsErrorKind, FsResult, TargetFilesystem, WritableFilesystem};

use super::console;
use super::examine::{Limit, Outcome, examine, fails, report};
use super::image::{Disk, Image, image};
use super::locks::LOCKS;
use super::requests::Source;
use super::stack;
use super::volumes::{Case, NUMBERS};
use super::writes;

/// The formats whose driver writes the content of a file without the lock of the
/// metadata. Put a format here when its driver does that.
///
/// `BitLocker` is not here, because the check finds the content by its clear text.
const WRITES_IN_PARALLEL: &[DetectedBootSector] = &[
    DetectedBootSector::Apfs,
    DetectedBootSector::ExFat,
    DetectedBootSector::Ext,
    DetectedBootSector::Fat16,
    DetectedBootSector::Ntfs,
    DetectedBootSector::Qnx6,
];

/// The empty volumes, and what is on them after the changes.
static CASES: [(Image, Case); 8] = [
    (
        image!("apfs-empty"),
        Case::new(
            "APFS after changes",
            DetectedBootSector::Apfs,
            MOVED,
            NUMBERS,
        ),
    ),
    (
        image!("bitlocker-empty"),
        Case::new(
            "BitLocker with exFAT after changes",
            DetectedBootSector::BitLocker,
            MOVED,
            NUMBERS,
        ),
    ),
    (
        image!("exfat-empty"),
        Case::new(
            "exFAT after changes",
            DetectedBootSector::ExFat,
            MOVED,
            NUMBERS,
        ),
    ),
    (
        image!("ext2-empty"),
        Case::new(
            "ext2 after changes",
            DetectedBootSector::Ext,
            MOVED,
            NUMBERS,
        ),
    ),
    (
        image!("ext4-empty"),
        Case::new(
            "ext4 after changes",
            DetectedBootSector::Ext,
            MOVED,
            NUMBERS,
        ),
    ),
    (
        image!("fat-empty"),
        Case::new(
            "FAT after changes",
            DetectedBootSector::Fat16,
            MOVED,
            NUMBERS,
        ),
    ),
    (
        image!("ntfs-empty"),
        Case::new(
            "NTFS after changes",
            DetectedBootSector::Ntfs,
            MOVED,
            NUMBERS,
        ),
    ),
    (
        image!("qnx6-empty"),
        Case::new(
            "QNX6 after changes",
            DetectedBootSector::Qnx6,
            MOVED,
            NUMBERS,
        ),
    ),
];

const CREATED: &str = "/a new file.txt";
const MOVED: &str = "/a directory/numbers.txt";

type Change = fn(&dyn WritableFilesystem) -> FsResult<()>;

const CHANGES: [(&str, Change); 7] = [
    ("create a directory", |writer| {
        writer.create_directory("/a directory")
    }),
    ("create a file", |writer| {
        writer.create_file(CREATED).map(drop)
    }),
    ("write to it", |writer| {
        let file = writer.open_writable(CREATED)?;
        let count = writer.write_open_file(&file, 0, NUMBERS)?;
        assert_eq!(count, NUMBERS.len());
        writer.sync_open_file(&file)
    }),
    ("rename it", |writer| writer.rename(CREATED, MOVED, false)),
    ("create another file", |writer| {
        writer.create_file(CREATED).map(drop)
    }),
    ("make it longer", |writer| {
        writer.set_file_size(CREATED, 10_000)
    }),
    ("remove it", |writer| writer.remove_file(CREATED)),
];

pub(super) fn check(registry: &DriverRegistry) {
    for (image, case) in &CASES {
        console::print(format_args!("changes of {}\n", case.name));
        let disk = Disk::new(*image);
        let open = || {
            let options = FilesystemOpenOptions::new()
                .with_locks(LOCKS)
                .with_unproven_writes(true);
            registry.open_writable(try_box(disk.clone())?, case.format, &options)
        };
        drop(examine("open the volume", Limit::Open, open));
        for (name, change) in CHANGES {
            examine_change(name, change, &disk, || {
                open().expect("open the volume for changes")
            });
        }
        if WRITES_IN_PARALLEL.contains(&case.format) {
            writes::check(registry, case.format, &disk);
        } else {
            console::print(format_args!("  no second request during a write of data\n"));
        }
        case.check(registry, || Ok(try_box(Source(disk.clone()))?));
    }
}

/// Runs `change` on the disk. Before that, each of its allocations fails one time. The
/// volume must then stay usable, so that the same change works.
fn examine_change(
    name: &str,
    change: Change,
    disk: &Disk,
    open: impl Fn() -> Box<dyn TargetFilesystem>,
) {
    let before = disk.copy();
    let mut number = 0;
    loop {
        let volume = open();
        let writer = volume.writer().expect("the volume can change");
        match fails(name, number, || change(writer)) {
            None => break,
            Some(Outcome::Done) => {}
            Some(Outcome::OutOfMemory) => {
                match change(writer) {
                    Ok(()) => {}
                    // The file is there, and only the memory for its handle was not.
                    Err(error) if error.kind() == FsErrorKind::AlreadyExists => {}
                    Err(error) => {
                        panic!("{name}: again after allocation {number} failed: {error}")
                    }
                }
            }
        }
        drop(volume);
        disk.restore(&before);
        number += 1;
    }

    disk.restore(&before);
    let volume = open();
    let writer = volume.writer().expect("the volume can change");
    let (result, depth) = stack::depth(|| change(writer));
    result.unwrap_or_else(|error| panic!("{name}: {error}"));
    report(name, Limit::Request, number, depth);
}
