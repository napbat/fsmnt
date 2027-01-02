//! Behavior without memory and with a small stack.

use fs_qnx6::{Qnx6, Qnx6Error};
use fsmnt_testkit::qnx6::{FixtureByteOrder, LONG_NAME, image};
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
/// A volume is opened one time.
const OPEN_STACK: usize = if cfg!(debug_assertions) {
    96 * 1024
} else {
    6 * 1024
};

fn open() -> Qnx6<Cursor<Vec<u8>>> {
    Qnx6::new(Cursor::new(image(FixtureByteOrder::Little, 1, 2))).expect("open the image")
}

/// Uses each operation that reads.
fn walk(volume: &Qnx6<Cursor<Vec<u8>>>) -> Result<(), Qnx6Error> {
    volume.read_directory(&volume.root_inode()?)?;
    volume.resolve_path(LONG_NAME.as_bytes())?;
    let inode = volume.resolve_path(b"indirect.bin")?;
    volume.read_file(&inode)?;
    volume.read_file_range(&inode, 700, &mut [0; 600])?;
    Ok(())
}

#[test]
fn a_volume_without_memory_is_an_error() {
    fail_each_allocation(
        || Cursor::new(image(FixtureByteOrder::Little, 1, 2)),
        Qnx6::new,
        |error| matches!(error, Qnx6Error::AllocationFailed),
    );
    fail_each_allocation(
        open,
        |volume| walk(&volume),
        |error| matches!(error, Qnx6Error::AllocationFailed),
    );
}

#[test]
fn a_request_needs_a_small_stack() {
    let (volume, depth) = stack_depth(open);
    assert!(depth < OPEN_STACK, "open: {depth}");
    let root = volume.root_inode().expect("read the root");
    let (entries, depth) = stack_depth(|| volume.read_directory(&root));
    entries.expect("read the directory");
    assert!(depth < REQUEST_STACK, "directory: {depth}");
    let (inode, depth) = stack_depth(|| volume.resolve_path(LONG_NAME.as_bytes()));
    inode.expect("find the long name");
    assert!(depth < REQUEST_STACK, "resolve: {depth}");
    let inode = volume.resolve_path(b"indirect.bin").expect("find the file");
    let mut buffer = [0; 600];
    let (count, depth) = stack_depth(|| volume.read_file_range(&inode, 700, &mut buffer));
    count.expect("read the file");
    assert!(depth < REQUEST_STACK, "read: {depth}");
}
