//! Requests whose allocations fail.

use fsmnt_testkit::{SharedImage, count_allocations, fail_each_allocation};
use fsmnt_vfs::{FsError, FsErrorKind, FsResult, OpenedFile, TargetFilesystem};

use crate::images::{
    Parts, bytes_of, files, images, open_writable, pattern, snapshot_images, writable_images,
};

fn is_out_of_memory(error: &FsError) -> bool {
    error.kind() == FsErrorKind::OutOfMemory
}

/// Gives the first file whose name has the largest content.
fn file_of(volume: &dyn TargetFilesystem) -> String {
    files(volume).swap_remove(0).path
}

#[test]
fn opening_without_memory_is_an_error() {
    for image in images() {
        let count = fail_each_allocation(
            || image.parts(image.source.clone()),
            Parts::open,
            is_out_of_memory,
        );
        assert_ne!(count, 0, "{}", image.name);
    }
}

fn use_each_read(volume: &dyn TargetFilesystem, path: &str) -> FsResult<()> {
    volume.read_dir("")?;
    volume.metadata(path)?;
    volume.try_exists("/not there")?;
    volume.read(path)?;
    let file = volume.open(path)?.into_file();
    let file = file.expect("the path of a file");
    volume.read_open_file(&file, 100, &mut [0; 5000])?;
    let root = volume.open("/")?.into_directory();
    let root = root.expect("the root is a directory");
    volume.load_open_directory(&root)?;
    Ok(())
}

#[test]
fn reading_without_memory_is_an_error() {
    for image in images() {
        let volume = image.open();
        let path = file_of(&*volume);
        // Without this, the caches of the first run serve the other ones.
        let count = fail_each_allocation(
            || image.open(),
            |volume| use_each_read(&*volume, &path),
            is_out_of_memory,
        );
        assert_ne!(count, 0, "{}", image.name);
    }
}

/// The thread that reads ahead belongs to `std`, whose `spawn` does not survive
/// a failed allocation.
#[cfg(not(feature = "std"))]
#[test]
fn scanning_without_memory_is_an_error() {
    for image in images() {
        fail_each_allocation(
            || image.open(),
            |volume| {
                volume.tree()?;
                match volume.deleted_files(&mut fsmnt_vfs::NoProgress) {
                    Err(FsError::Unsupported(_)) => Ok(Vec::new()),
                    result => result,
                }
            },
            is_out_of_memory,
        );
    }
}

fn change(volume: &dyn TargetFilesystem, data: &[u8]) -> FsResult<()> {
    let writer = volume.writer().expect("the volume can change");
    writer.create_directory("new")?;
    let file = writer.create_file("new/a file with a long name")?;
    writer.write_open_file(&file, 0, data)?;
    writer.sync_open_file(&file)?;
    writer.rename("new/a file with a long name", "moved", false)?;
    writer.set_file_size("moved", 3000)?;
    writer.remove_directory("new")?;
    writer.remove_file("moved")
}

#[test]
fn changing_without_memory_is_an_error() {
    let data = pattern(3, 5000);
    for image in writable_images().into_iter().chain(snapshot_images()) {
        let bytes = bytes_of(&image);
        let count = fail_each_allocation(
            || {
                let copy = SharedImage::new(bytes.clone());
                open_writable(image.kind(), copy).expect("open for writes")
            },
            |volume| change(&*volume, &data),
            is_out_of_memory,
        );
        assert_ne!(count, 0, "{}", image.name);
    }
}

#[test]
fn a_read_of_an_open_file_keeps_its_buffers() {
    for image in images() {
        if image.name.starts_with("Btrfs") {
            // Each read walks the tree of the extents.
            continue;
        }
        let volume = image.open();
        let file = volume.open(&file_of(&*volume)).expect("open").into_file();
        let file: OpenedFile = file.expect("a file");
        let mut buffer = [0; 5000];
        let mut read = |offset| volume.read_open_file(&file, offset, &mut buffer);
        // The first reads make the scratch buffers.
        read(0).expect("read");
        read(100).expect("read");
        let (result, count) = count_allocations(|| read(100));
        result.expect("read");
        assert_eq!(count, 0, "{}", image.name);
    }
}

#[test]
fn a_file_without_a_handle_is_not_created() {
    for image in writable_images().into_iter().chain(snapshot_images()) {
        let bytes = bytes_of(&image);
        fail_each_allocation(
            || {
                let copy = SharedImage::new(bytes.clone());
                open_writable(image.kind(), copy).expect("open for writes")
            },
            |volume| {
                let writer = volume.writer().expect("the volume can change");
                let result = writer.create_file("a new file");
                if result.is_err() {
                    let exists = volume.try_exists("a new file");
                    assert!(!exists.expect("look for the file"), "{}", image.name);
                }
                result
            },
            is_out_of_memory,
        );
    }
}
