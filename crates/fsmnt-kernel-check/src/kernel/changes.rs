//! Changes volumes on a disk in memory.

use alloc::boxed::Box;

use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions};
use fsmnt_parser_core::memory::try_box;
use fsmnt_vfs::{FsErrorKind, FsResult, TargetFilesystem, WritableFilesystem};

use super::console;
use super::examine::{Limit, Outcome, fails, report};
use super::image::{Disk, Image, image};
use super::requests::Source;
use super::stack;
use super::volumes::{Case, NUMBERS};

/// The empty volumes, and what is on them after the changes.
static CASES: [(Image, Case); 2] = [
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
        image!("fat-empty"),
        Case::new(
            "FAT after changes",
            DetectedBootSector::Fat16,
            MOVED,
            NUMBERS,
        ),
    ),
];

const CREATED: &str = "/a new file.txt";
const MOVED: &str = "/a directory/numbers.txt";

type Change = fn(&mut dyn WritableFilesystem) -> FsResult<()>;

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
        for (name, change) in CHANGES {
            examine_change(name, change, &disk, || {
                let options = FilesystemOpenOptions::new();
                let device = Box::new(disk.clone());
                registry
                    .open_writable(device, case.format, &options)
                    .expect("open the volume for changes")
            });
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
        let mut volume = open();
        let writer = volume.writer().expect("the volume can change");
        match fails(name, number, || change(writer)) {
            None => break,
            Some(Outcome::Done) => {}
            Some(Outcome::OutOfMemory) => {
                let writer = volume.writer().expect("the volume can change");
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
    let mut volume = open();
    let writer = volume.writer().expect("the volume can change");
    let (result, depth) = stack::depth(|| change(writer));
    result.unwrap_or_else(|error| panic!("{name}: {error}"));
    report(name, Limit::Request, number, depth);
}
