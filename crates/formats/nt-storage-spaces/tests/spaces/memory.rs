//! What a driver of a kernel needs: a small stack, an error if there is no memory,
//! and values that threads can share.

use std::sync::Arc;

use fsmnt_testkit::{FailingAllocator, fail_each_allocation, stack_depth};
use nt_storage_spaces::{
    Disk, Member, SpacesError, UnsupportedVolume, unsupported_volumes, volumes,
};

use crate::support::disk::Sparse;
use crate::support::log::{lengths, line, slot, stripes};
use crate::support::pool::{Builder, KIB, MIB, mirror, parity, simple};
use crate::support::{open, read_member};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// The most stack that an operation may use. A build without optimization needs
/// several times more than a driver.
const STACK_LIMIT: usize = if cfg!(debug_assertions) {
    32 * 1024
} else {
    4 * 1024
};

/// A parity with a table and a cache, and a virtual disk that has no map.
fn disks() -> Vec<Arc<Sparse>> {
    let mut pool = Builder::new(3);
    let stripe = 128 * KIB;
    let id = pool.add(parity(3, 64 * KIB), 8 * MIB);
    let changes = [stripes(0, 2, &lengths(&[[true; 16], [false; 16]].concat()))];
    pool.add_valid_data(id, (4 * MIB, stripe), &changes);
    let cache = pool.add_cache(id, mirror(2, 1, 64 * KIB), stripe);
    let owner = pool.find(id).guid;
    let some: Vec<bool> = (0..256).map(|sector| sector % 50 < 20).collect();
    let changes = [line(u64::from(stripe), 0, 2, &lengths(&some))];
    pool.write_slot(cache, 1, &slot(owner, 2, &changes));
    let id = pool.add(simple(2, 64 * KIB), 4 * MIB);
    pool.find(id).read_cache = 1;
    pool.finish()
}

/// The number of virtual disks with a map and without one.
fn count(disks: &[Disk<'_>]) -> Result<(usize, usize), SpacesError> {
    Ok((volumes(disks)?.len(), unsupported_volumes(disks)?.len()))
}

#[test]
fn a_member_without_memory_is_an_error() {
    let disks = disks();
    let count = fail_each_allocation(
        || (),
        |()| read_member(&disks[0]),
        |error| matches!(error, SpacesError::OutOfMemory(_)),
    );
    assert!(count > 10, "{count}");
}

#[test]
fn a_volume_without_memory_is_an_error() {
    let opened = open(&disks());
    let disks = opened.without(&[]);
    let allocations = fail_each_allocation(
        || (),
        |()| count(&disks),
        |error| matches!(error, SpacesError::OutOfMemory(_)),
    );
    assert!(allocations > 50, "{allocations}");
    assert_eq!(count(&disks).expect("a good pool"), (1, 1));
}

#[test]
fn the_stack_is_small() {
    let disks = disks();
    // The start of a thread uses 2 KiB, which are not a part of the operation.
    let ((), empty) = stack_depth(|| ());
    let (member, depth) = stack_depth(|| read_member(&disks[0]));
    assert!(member.expect("a good disk").is_some());
    let depth = depth - empty;
    assert!(depth < STACK_LIMIT, "{depth} to read");
    let opened = open(&disks);
    let disks = opened.without(&[]);
    let (result, depth) = stack_depth(|| count(&disks));
    result.expect("a good pool");
    let depth = depth - empty;
    assert!(depth < STACK_LIMIT, "{depth} to map");
}

#[test]
fn threads_can_share_the_values() {
    const fn check<T: Send + Sync>() {}
    check::<Member>();
    check::<Disk<'_>>();
    check::<UnsupportedVolume>();
    check::<SpacesError>();
}
