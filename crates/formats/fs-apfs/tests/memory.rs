//! Behavior without memory and with a small stack.

use fs_apfs::error::ApfsError;
use fs_apfs::extent::File;
use fs_apfs::{Apfs, Volume};
use fsmnt_testkit::{Cursor, FailingAllocator, fail_each_allocation, stack_depth};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// A kernel has 12 to 24 KiB of stack for all callers together. A build without
/// optimization needs more.
const REQUEST_STACK: usize = if cfg!(debug_assertions) {
    96 * 1024
} else {
    4 * 1024
};
/// The opening of a volume or of a file, and the lookup of a path.
const OPEN_STACK: usize = if cfg!(debug_assertions) {
    96 * 1024
} else {
    6 * 1024
};

const FILE: &str = "/docs/numbers.txt";

fn reader() -> Cursor<Vec<u8>> {
    Cursor::new(fsmnt_testkit::apfs::image(&[7; 10_000]))
}

fn open(reader: &mut Cursor<Vec<u8>>) -> Result<(u32, Volume), ApfsError> {
    let container = Apfs::new(reader)?;
    let volume = Volume::open(&container, reader, 0)?;
    Ok((container.block_size(), volume))
}

#[test]
fn a_volume_without_memory_is_an_error() {
    fail_each_allocation(
        reader,
        |mut reader| open(&mut reader),
        |error| match error {
            ApfsError::OutOfMemory => true,
            ApfsError::Io(error) => fsmnt_testkit::is_out_of_memory(error),
            _ => false,
        },
    );
}

#[test]
fn a_request_needs_a_small_stack() {
    let mut reader = reader();
    let (volume, depth) = stack_depth(|| open(&mut reader));
    let (block_size, volume) = volume.expect("open the volume");
    assert!(depth < OPEN_STACK, "open: {depth}");
    let (id, depth) = stack_depth(|| volume.resolve_path(&mut reader, FILE));
    let id = id.expect("find the file");
    assert!(depth < OPEN_STACK, "resolve: {depth}");
    let (file, depth) = stack_depth(|| File::open(volume.catalog(), &mut reader, id, 10_000));
    let file = file.expect("open the file");
    assert!(depth < OPEN_STACK, "open file: {depth}");
    let mut buffer = vec![0; 9000];
    let (count, depth) = stack_depth(|| file.read_at(&mut reader, block_size, 500, &mut buffer));
    assert_eq!(count.expect("read the file"), buffer.len());
    assert!(depth < REQUEST_STACK, "read: {depth}");
    assert_eq!(buffer, [7; 9000]);
}
