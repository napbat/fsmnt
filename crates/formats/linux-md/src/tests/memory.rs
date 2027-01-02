//! What a driver of a kernel needs: a small stack, and an error if there is no
//! memory.

use alloc::vec::Vec;

use fsmnt_testkit::{FailingAllocator, fail_each_allocation, stack_depth};

use super::support::{Superblock, members, read};
use crate::{MdError, volumes};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// The most stack that an operation may use. A build without optimization needs
/// several times more than a driver.
const STACK_LIMIT: usize = if cfg!(debug_assertions) {
    32 * 1024
} else {
    6 * 1024
};

/// The level, the layout and the number of disks of one array for each mapping.
const ARRAYS: [(i32, u32, u32); 6] = [
    (-1, 0, 2),
    (0, 0, 3),
    (1, 0, 2),
    (5, 2, 4),
    (6, 2, 5),
    (10, 0x102, 4),
];

#[test]
fn a_member_without_memory_is_an_error() {
    let image = Superblock::new(5, 2, 4, 1, 8).image();
    let count = fail_each_allocation(
        || (),
        |()| read(&image),
        |error| matches!(error, MdError::OutOfMemory(_)),
    );
    assert!(count >= 2, "{count}");
}

#[test]
fn a_volume_without_memory_is_an_error() {
    for (level, layout, disks) in ARRAYS {
        let members = members(level, layout, disks, 8);
        let count = fail_each_allocation(
            || (),
            |()| volumes(&members),
            |error| matches!(error, MdError::OutOfMemory(_)),
        );
        assert!(count >= 3, "level {level}: {count}");
    }
}

#[test]
fn the_stack_is_small() {
    let image = Superblock::new(6, 2, 5, 1, 8).image();
    let (member, depth) = stack_depth(|| read(&image));
    assert!(member.expect("a superblock").is_some());
    assert!(depth < STACK_LIMIT, "{depth}");

    for (level, layout, disks) in ARRAYS {
        let members: Vec<_> = members(level, layout, disks, 8);
        let (result, depth) = stack_depth(|| volumes(&members));
        result.expect("a volume");
        assert!(depth < STACK_LIMIT, "level {level}: {depth}");
    }
}
