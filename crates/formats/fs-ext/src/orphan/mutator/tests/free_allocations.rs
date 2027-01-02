//! `free_allocations`: validation, deduplication, and bigalloc clusters.

use super::*;

fn decode_sb_free_blocks_count(sb_host_bytes: &[u8], ext: &Ext) -> u64 {
    let sb_offset = if ext.block_size() > 1024 { 1024 } else { 0 };
    let lo = u32::from_le_bytes(
        sb_host_bytes[sb_offset + 0x0C..sb_offset + 0x10]
            .try_into()
            .unwrap(),
    );
    let hi = if ext.is_64bit {
        u32::from_le_bytes(
            sb_host_bytes[sb_offset + 0x150..sb_offset + 0x154]
                .try_into()
                .unwrap(),
        )
    } else {
        0
    };
    (u64::from(hi) << 32) | u64::from(lo)
}

#[test]
fn free_allocations_non_bigalloc_clears_bits_and_tallies() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");

    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let first_data_block = first_data_block_of_root(&ext, &mut cursor)
        .expect("root inode has at least one data block");

    let runs = [AllocationRun {
        physical_start: first_data_block,
        block_len: 1,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];
    mutator
        .free_allocations(&mut cursor, 2, &runs)
        .expect("free 1 block");

    assert_eq!(mutator.total_clusters_freed, 1);
    let group = u32::try_from(
        (first_data_block - u64::from(ext.first_data_block)) / u64::from(ext.blocks_per_group),
    )
    .expect("the test fixture value fits in u32");
    let tally = mutator.group_tallies.get(&group).expect("group tally");
    assert_eq!(tally.clusters_freed, 1);
}

#[test]
fn free_allocations_non_bigalloc_dedupes_and_is_idempotent() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let first_data_block = first_data_block_of_root(&ext, &mut cursor)
        .expect("root inode has at least one data block");

    let runs = [AllocationRun {
        physical_start: first_data_block,
        block_len: 1,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];
    mutator
        .free_allocations(&mut cursor, 2, &runs)
        .expect("first call");
    mutator
        .free_allocations(&mut cursor, 2, &runs)
        .expect("second call is idempotent");

    // Second call must not double-count.
    assert_eq!(mutator.total_clusters_freed, 1);
}

#[test]
fn free_allocations_bigalloc_detects_logical_cluster_overlap() {
    // Synthetic Ext with blocks_per_cluster = 4 → blocks 0..4 share cluster 0.
    let ext = Ext::dummy_for_test_bigalloc(4);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(ext, &sb_host_block).expect("the mutator");

    let mut dummy_overlay = fsmnt_testkit::Cursor::new(alloc::vec![0u8; 1 << 20]);

    // Two Data runs: physical block 0 from logical cluster 0,
    // physical block 1 from logical cluster 100. Both blocks live in
    // physical cluster 0 (since blocks_per_cluster=4 and first_data_block=0).
    let runs = [
        AllocationRun {
            physical_start: 0,
            block_len: 1,
            kind: AllocationKind::Data {
                logical_cluster_start: 0,
            },
        },
        AllocationRun {
            physical_start: 1,
            block_len: 1,
            kind: AllocationKind::Data {
                logical_cluster_start: 100,
            },
        },
    ];

    match mutator.free_allocations(&mut dummy_overlay, 42, &runs) {
        Err(MutatorError::BigallocClusterOverlap {
            inode,
            cluster,
            first_block,
            second_block,
        }) => {
            assert_eq!(inode, 42);
            assert_eq!(cluster, 0);
            assert_eq!(first_block, 0);
            assert_eq!(second_block, 1);
        }
        other => panic!("expected BigallocClusterOverlap, got {other:?}"),
    }
}

#[test]
fn free_allocations_bigalloc_same_logical_cluster_no_overlap() {
    // Two Data blocks in the same physical cluster, both from the same
    // logical cluster (legitimate bigalloc layout — should NOT trigger overlap).
    // No bitmap clear happens because group_descs is empty in the synthetic Ext;
    // the method bails on the GroupDescriptor lookup. We only want to verify
    // pass 1 didn't trip BigallocClusterOverlap.
    let ext = Ext::dummy_for_test_bigalloc(4);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(ext, &sb_host_block).expect("the mutator");

    let mut dummy_overlay = fsmnt_testkit::Cursor::new(alloc::vec![0u8; 1 << 20]);

    let runs = [
        AllocationRun {
            physical_start: 0,
            block_len: 1,
            kind: AllocationKind::Data {
                logical_cluster_start: 0,
            },
        },
        AllocationRun {
            physical_start: 1,
            block_len: 1,
            kind: AllocationKind::Data {
                logical_cluster_start: 0,
            },
        },
    ];

    // The error MUST NOT be BigallocClusterOverlap.
    let result = mutator.free_allocations(&mut dummy_overlay, 42, &runs);
    match result {
        Err(MutatorError::BigallocClusterOverlap { .. }) => {
            panic!("same-cluster same-logical-cluster runs must NOT overlap");
        }
        // Either pass 2 fails on empty descriptors or short-circuits cleanly.
        Err(MutatorError::Ext(_)) | Ok(()) => {}
    }
}

// physical_start = u64::MAX with block_len = 2 forces physical_start + off (off=1)
// to overflow u64, exercising the checked_add guard in Pass 1.
#[test]
fn free_allocations_rejects_overflow_physical_start_plus_len() {
    let ext = Ext::dummy_for_test_bigalloc(1);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(ext, &sb_host_block).expect("the mutator");
    let mut dummy = fsmnt_testkit::Cursor::new(alloc::vec![0u8; 1 << 20]);
    let runs = [AllocationRun {
        physical_start: u64::MAX,
        block_len: 2,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];
    match mutator.free_allocations(&mut dummy, 42, &runs) {
        Err(MutatorError::Ext(ExtError::BlockOutOfRange { .. })) => {}
        other => panic!("expected BlockOutOfRange, got {other:?}"),
    }
}

#[test]
fn free_allocations_rejects_physical_block_at_blocks_count() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let runs = [AllocationRun {
        physical_start: ext.blocks_count,
        block_len: 1,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];

    match mutator.free_allocations(&mut cursor, 42, &runs) {
        Err(MutatorError::Ext(ExtError::BlockOutOfRange { block })) => {
            assert_eq!(block, ext.blocks_count);
        }
        other => panic!("expected BlockOutOfRange at blocks_count, got {other:?}"),
    }
}

#[test]
fn free_allocations_finalize_updates_superblock_free_count() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");

    let first_data_block = first_data_block_of_root(&ext, &mut cursor)
        .expect("root inode has at least one data block");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let pre_sb_free = decode_sb_free_blocks_count(&sb_host_block, &ext);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let runs = [AllocationRun {
        physical_start: first_data_block,
        block_len: 1,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];
    mutator
        .free_allocations(&mut cursor, 2, &runs)
        .expect("free allocation");

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let sb_override = delta
        .sb_host_override
        .expect("orphan free_allocations updates sb tallies");
    assert_eq!(
        decode_sb_free_blocks_count(&sb_override, &ext),
        pre_sb_free + 1
    );
}
