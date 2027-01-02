//! Requests that come while another one is not complete.

use dokan::CreateDisposition;
use fsmnt_vfs::{MountAccess, MountConfig};
use tempfile::TempDir;

use super::{
    CREATE_DIRECTORY, CreateRequest, DokanFs, READ, WRITE, close, create, host, open, read,
};
use crate::paused::{Gate, Paused, Point};

fn volume() -> (TempDir, DokanFs, Gate) {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let (fs, gate) = Paused::new(directory.path());
    let config = MountConfig::new("dir", "test").with_access(MountAccess::ReadWrite);
    (directory, DokanFs::new(Box::new(fs), &config), gate)
}

#[test]
fn a_file_that_opens_during_a_rename_of_its_directory_gets_the_new_path() {
    let (directory, volume, gate) = volume();
    let folder = open(&volume, "folder", &CREATE_DIRECTORY).expect("create a directory");
    create(&volume, "folder/file", b"one");
    let (file, renamed) = gate.overlap(
        Point::HasMetadata,
        || open(&volume, "folder/file", &WRITE),
        || volume.rename(&folder, "moved", false),
    );
    let file = file.expect("open the file");
    assert_eq!(renamed, Ok(()));
    assert_eq!(volume.write(&file, None, b" two", false), Ok(4));
    assert!(volume.nodes().get("folder/file").is_none());
    assert!(volume.nodes().get("moved/file").is_some());
    close(&volume, file);
    assert_eq!(host(&directory, "moved/file"), b"one two");
}

#[test]
fn only_one_of_two_requests_creates_a_file() {
    let (_directory, volume, gate) = volume();
    let request = CreateRequest {
        disposition: CreateDisposition::OverwriteIf,
        ..WRITE
    };
    let create = || {
        let created = volume.create("file".into(), &request);
        created.map(|created| (created.is_new, created.context))
    };
    let (first, second) = gate.overlap(Point::HasMetadata, create, create);
    let (first, second) = (first.expect("the first"), second.expect("the second"));
    assert!(first.0 != second.0, "one of them is new");
    assert_eq!(volume.write(&first.1, Some(0), b"data", false), Ok(4));
    assert_eq!(read(&volume, &second.1), b"data");
}

/// A Windows host refuses this rename while the file in the directory is open.
#[test]
fn a_rename_of_a_directory_waits_for_a_write_in_it() {
    let (directory, volume, gate) = volume();
    let folder = open(&volume, "folder", &CREATE_DIRECTORY).expect("create a directory");
    create(&volume, "folder/file", b"");
    let file = open(&volume, "folder/file", &WRITE).expect("open the file");
    let (written, renamed) = gate.overlap(
        Point::Writes,
        || volume.write(&file, Some(0), b"data", false),
        || volume.rename(&folder, "moved", false),
    );
    assert_eq!((written, renamed), (Ok(4), Ok(())));
    assert_eq!(host(&directory, "moved/file"), b"data");
}

/// Two appends, or an append and a write that makes the file longer, both stay.
#[test]
fn an_append_gets_the_end_of_the_file_alone() {
    let (directory, volume, gate) = volume();
    create(&volume, "file", b"");
    let first = open(&volume, "file", &WRITE).expect("open the file");
    let second = open(&volume, "file", &WRITE).expect("open the file");
    for _ in 0..2 {
        let (one, two) = gate.overlap(
            Point::HasMetadata,
            || volume.write(&first, None, b"1234", false),
            || volume.write(&second, None, b"5678", false),
        );
        assert_eq!((one, two), (Ok(4), Ok(4)));
    }
    assert_eq!(host(&directory, "file"), b"1234567812345678");
}

/// A Windows host tells the size of an open file late.
#[test]
fn a_listing_has_the_size_after_the_last_program_closed_the_file() {
    let (_directory, volume, _gate) = volume();
    let root = open(&volume, "", &READ).expect("open the root");
    let file = open(
        &volume,
        "file",
        &CreateRequest {
            disposition: CreateDisposition::Create,
            ..WRITE
        },
    )
    .expect("create a file");
    assert_eq!(volume.write(&file, Some(0), b"data", false), Ok(4));
    // Windows releases the handle some time after the program closed it.
    file.closed_by_program();
    let mut sizes = Vec::new();
    volume
        .list(&root, |entry| {
            sizes.push(entry.metadata.size);
            true
        })
        .expect("list the root");
    assert_eq!(sizes, [4]);
    volume.release(&file);
}
