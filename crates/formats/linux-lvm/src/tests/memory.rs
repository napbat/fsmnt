//! What a driver of a kernel needs: a small stack, and an error if there is no
//! memory.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_testkit::{FailingAllocator, fail_each_allocation, stack_depth};

use super::support::{Disk, HIDDEN, VISIBLE, group, linear, members, raid, read, volume};
use crate::{LvmError, Member, unsupported_volumes, volumes};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// The most stack that an operation may use. A build without optimization needs
/// several times more than a driver.
const STACK_LIMIT: usize = if cfg!(debug_assertions) {
    32 * 1024
} else {
    6 * 1024
};

/// Volumes of each kind: stripes, a mirror, two RAIDs, a volume without a map and
/// one that is as deep as the crate follows.
fn logical_volumes() -> String {
    let stripes = "type = \"striped\"\nstripe_count = 2\nstripe_size = 32\n\
                   stripes = [\"pv0\", 0, \"pv1\", 1]";
    let mirror = "type = \"mirror\"\nmirror_count = 2\nmirrors = [\"d0\", 0, \"n\", 0]";
    let mut text = volume("s", VISIBLE, &[(2, stripes), (1, &linear(1, 9))]);
    text += &volume("m", VISIBLE, &[(1, mirror)]);
    text += &volume("t", VISIBLE, &[(1, "type = \"thin\"")]);
    text += &raid("raid6_zr", 2, 4, 1, "stripe_size = 32");
    for depth in 0..6 {
        let next = format!(
            "type = \"striped\"\nstripe_count = 1\nstripes = [\"d{}\", 0]",
            depth + 1
        );
        text += &volume(&format!("d{depth}"), HIDDEN, &[(1, &next)]);
    }
    text + &volume("d6", HIDDEN, &[(1, &linear(2, 5))])
        + &volume("n", HIDDEN, &[(1, &linear(3, 5))])
}

/// The number of volumes with a map and without one.
fn count(members: &[Member]) -> Result<(usize, usize), LvmError> {
    Ok((volumes(members)?.len(), unsupported_volumes(members)?.len()))
}

#[test]
fn a_member_without_memory_is_an_error() {
    // An escape and bytes that are not UTF-8 need memory of their own.
    let text = group(1, 4, &logical_volumes()).replace("\"host\"", r#""a \"host\"""#);
    let image = Disk::new(0, &text).image();
    let count = fail_each_allocation(
        || (),
        |()| read(&image),
        |error| matches!(error, LvmError::OutOfMemory(_)),
    );
    assert!(count > 20, "{count}");
}

#[test]
fn a_volume_without_memory_is_an_error() {
    let members = members(4, &logical_volumes());
    let allocations = fail_each_allocation(
        || (),
        |()| count(&members),
        |error| matches!(error, LvmError::OutOfMemory(_)),
    );
    assert!(allocations > 20, "{allocations}");
    assert_eq!(count(&members).expect("one group"), (3, 1));
}

#[test]
fn the_stack_is_small() {
    let image = Disk::new(0, &group(1, 4, &logical_volumes())).image();
    let (member, depth) = stack_depth(|| read(&image));
    assert!(member.expect("a label").is_some());
    assert!(depth < STACK_LIMIT, "{depth} to read");

    let members: Vec<_> = members(4, &logical_volumes());
    let (result, depth) = stack_depth(|| count(&members));
    result.expect("one group");
    assert!(depth < STACK_LIMIT, "{depth} to map");
}
