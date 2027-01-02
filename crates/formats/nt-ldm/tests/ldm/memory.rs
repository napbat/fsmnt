//! What a driver of a kernel needs: a small stack, and an error if there is no
//! memory.

use fsmnt_testkit::{FailingAllocator, fail_each_allocation, stack_depth};
use nt_ldm::{LdmError, Member, unsupported_volumes, volumes};

use crate::support::{member, read};
use fsmnt_testkit::ldm::{Group, Part, component, disk3, disk4, group3, volume};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// The most stack that an operation may use. A build without optimization needs
/// several times more than a driver.
const STACK_LIMIT: usize = if cfg!(debug_assertions) {
    32 * 1024
} else {
    6 * 1024
};

/// A RAID 5 on three disks, and a volume whose partition is not there.
fn group() -> Group {
    let part = |id, disk, column| Part {
        id,
        component: 11,
        disk,
        start: 65,
        column_offset: 0,
        sectors: 256,
        column,
    };
    Group::new(vec![
        group3(),
        disk3(2),
        disk4(3),
        disk4(4),
        volume(10, "raid5", 1, 512),
        component(11, 10, 3, 3, Some((128, 3))),
        part(12, 2, 0).record(),
        part(13, 3, 1).record(),
        part(14, 4, 2).record(),
        volume(20, "gen", 1, 1000),
        component(21, 20, 1, 1, None),
    ])
}

/// The number of volumes with a map and without one.
fn count(members: &[Member]) -> Result<(usize, usize), LdmError> {
    Ok((volumes(members)?.len(), unsupported_volumes(members)?.len()))
}

#[test]
fn a_member_without_memory_is_an_error() {
    for disk in [group().mbr_disk(2), group().gpt_disk(3)] {
        let count = fail_each_allocation(
            || (),
            |()| read(&disk),
            |error| matches!(error, LdmError::OutOfMemory(_)),
        );
        assert!(count > 10, "{count}");
    }
}

#[test]
fn a_volume_without_memory_is_an_error() {
    let members = [2, 3, 4].map(|seed| member(&group().mbr_disk(seed)));
    let allocations = fail_each_allocation(
        || (),
        |()| count(&members),
        |error| matches!(error, LdmError::OutOfMemory(_)),
    );
    assert!(allocations > 5, "{allocations}");
    assert_eq!(count(&members).expect("one group"), (1, 1));
}

#[test]
fn the_stack_is_small() {
    for disk in [group().mbr_disk(2), group().gpt_disk(3)] {
        let (member, depth) = stack_depth(|| read(&disk));
        assert!(member.expect("a database").is_some());
        assert!(depth < STACK_LIMIT, "{depth} to read");
    }
    let members = [2, 3, 4].map(|seed| member(&group().mbr_disk(seed)));
    let (result, depth) = stack_depth(|| count(&members));
    result.expect("one group");
    assert!(depth < STACK_LIMIT, "{depth} to map");
}
