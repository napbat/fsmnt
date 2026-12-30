use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;

use crate::error::ExtError;
use crate::ext::Ext;
use crate::io::{Seek as _, SeekFrom};
use crate::orphan::Mutator;
use std::io::Write as _;

use super::{ExtentSurgeon, ExtentSurgeryOutcome, RawExtent};

const EXTENT_MAGIC: u16 = 0xF30A;
const TEST_INUM: u32 = 12;

#[test]
fn decodes_initialized_extent() {
    let raw = [
        0x34, 0x12, 0x00, 0x00, // ee_block
        0x08, 0x00, // ee_len
        0x00, 0x00, // ee_start_hi
        0x78, 0x56, 0x34, 0x12, // ee_start_lo
    ];

    let extent = RawExtent::from_on_disk(&raw);

    assert_eq!(extent.ee_block, 0x1234);
    assert_eq!(extent.ee_len, 8);
    assert_eq!(extent.ee_pblk, 0x1234_5678);
    assert!(!extent.unwritten);
}

#[test]
fn decodes_unwritten_extent_len_without_high_bit() {
    let raw = [
        0x01, 0x00, 0x00, 0x00, // ee_block
        0x05, 0x80, // ee_len with unwritten bit
        0x00, 0x00, // ee_start_hi
        0x02, 0x00, 0x00, 0x00, // ee_start_lo
    ];

    let extent = RawExtent::from_on_disk(&raw);

    assert_eq!(extent.ee_block, 1);
    assert_eq!(extent.ee_len, 5);
    assert_eq!(extent.ee_pblk, 2);
    assert!(extent.unwritten);
}

#[test]
fn decodes_initialized_max_len_boundary() {
    let raw = [
        0x02, 0x00, 0x00, 0x00, // ee_block
        0x00, 0x80, // initialized max len, not unwritten
        0x00, 0x00, // ee_start_hi
        0x03, 0x00, 0x00, 0x00, // ee_start_lo
    ];

    let extent = RawExtent::from_on_disk(&raw);

    assert_eq!(extent.ee_len, 32768);
    assert!(!extent.unwritten);
}

#[test]
fn composes_48_bit_physical_block() {
    let raw = [
        0x00, 0x00, 0x00, 0x00, // ee_block
        0x01, 0x00, // ee_len
        0x34, 0x12, // ee_start_hi
        0x78, 0x56, 0x34, 0x12, // ee_start_lo
    ];

    let extent = RawExtent::from_on_disk(&raw);

    assert_eq!(extent.ee_pblk, 0x1234_1234_5678);
}

#[test]
fn add_range_inserts_into_empty_inode_root() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(ext, &mut cursor, &mut mutator, TEST_INUM, leaf_root(&[], 4));

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 4, 100, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM);
    assert_eq!(records, vec![(0, 4, 100, false)]);
}

#[test]
fn add_range_merges_with_left_neighbor_when_all_four_conditions_hold() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 4, 100, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(4, 2, 104, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM);
    assert_eq!(records, vec![(0, 6, 100, false)]);
}

#[test]
fn add_range_does_not_merge_when_unwritten_flag_differs() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 4, 100, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(4, 2, 104, true))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM);
    assert_eq!(records, vec![(0, 4, 100, false), (4, 2, 104, true)]);
}

#[test]
fn add_range_grows_full_inode_root_into_index_root_with_new_leaf() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[
                raw_extent(0, 1, 100, false),
                raw_extent(10, 1, 110, false),
                raw_extent(20, 1, 120, false),
                raw_extent(30, 1, 130, false),
            ],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(40, 1, 200, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    assert_eq!(
        u16::from_le_bytes(root[6..8].try_into().unwrap()),
        1,
        "depth"
    );
    assert_eq!(
        u16::from_le_bytes(root[2..4].try_into().unwrap()),
        1,
        "entries"
    );
    let child = index_root_first_child(root);
    assert!(
        finalized_block_bitmap_bit(&delta.blocks, ext, child),
        "new leaf block bitmap bit set"
    );
    assert_eq!(
        finalized_extent_block_records(&delta.blocks, child),
        vec![
            (0, 1, 100, false),
            (10, 1, 110, false),
            (20, 1, 120, false),
            (30, 1, 130, false),
            (40, 1, 200, false),
        ]
    );
    assert!(
        verify_finalized_extent_block(&delta.blocks, ext, TEST_INUM, child),
        "new leaf checksum valid"
    );
}

#[test]
fn add_range_splits_full_external_leaf_when_parent_has_room() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let leaf_block = 220;
    mutator
        .mark_block_range_allocated(&mut cursor, leaf_block, 1)
        .expect("allocate leaf block");
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(
            ext,
            &[
                raw_extent(0, 1, 100, false),
                raw_extent(10, 1, 110, false),
                raw_extent(20, 1, 120, false),
                raw_extent(30, 1, 130, false),
            ],
            4,
            0,
        ),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(40, 1, 200, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    assert_eq!(
        u16::from_le_bytes(root[2..4].try_into().unwrap()),
        2,
        "entries"
    );
    let mut all = finalized_extent_block_records(&delta.blocks, leaf_block);
    let new_leaf = index_root_second_child(root);
    all.extend(finalized_extent_block_records(&delta.blocks, new_leaf));
    assert_eq!(
        all,
        vec![
            (0, 1, 100, false),
            (10, 1, 110, false),
            (20, 1, 120, false),
            (30, 1, 130, false),
            (40, 1, 200, false),
        ]
    );
    assert!(finalized_block_bitmap_bit(&delta.blocks, ext, new_leaf));
    assert!(verify_finalized_extent_block(
        &delta.blocks,
        ext,
        TEST_INUM,
        new_leaf
    ));
}

#[test]
fn add_range_splits_index_node_when_parent_index_also_full() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let leaves: [u64; 4] = [221, 222, 223, 224];
    let index_block = 225;
    for &block in &leaves {
        mutator
            .mark_block_range_allocated(&mut cursor, block, 1)
            .expect("allocate leaf");
    }
    mutator
        .mark_block_range_allocated(&mut cursor, index_block, 1)
        .expect("allocate index");
    for (idx, &block) in leaves.iter().enumerate() {
        let base = (u32::try_from(idx).expect("the test fixture value fits in u32")) * 10;
        stage_extent_block(
            ext,
            &mut cursor,
            &mut mutator,
            TEST_INUM,
            block,
            leaf_block_bytes(
                ext,
                &[
                    raw_extent(base, 1, 1000 + u64::from(base), false),
                    raw_extent(base + 2, 1, 1002 + u64::from(base), false),
                    raw_extent(base + 4, 1, 1004 + u64::from(base), false),
                    raw_extent(base + 6, 1, 1006 + u64::from(base), false),
                ],
                4,
                0,
            ),
        );
    }
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_block,
        index_block_bytes(
            ext,
            &[
                (0, leaves[0]),
                (10, leaves[1]),
                (20, leaves[2]),
                (30, leaves[3]),
            ],
            4,
            1,
        ),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, index_block)], 4, 2),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(1, 1, 1900, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_all_leaf_records(&delta.blocks, ext, TEST_INUM, &mut cursor);
    assert!(records.contains(&(1, 1, 1900, false)), "new extent present");
    assert_eq!(records.len(), 17, "16 original + 1 new extent");
    assert!(records.windows(2).all(|w| w[0].0 < w[1].0), "sorted");
}

#[test]
fn add_range_leaf_split_is_cluster_aligned_under_bigalloc() {
    let (ext, mut cursor, mut mutator) = fixture_bigalloc_mutator(4);
    let leaf_block = 228;
    // Free a low cluster so the metadata-block allocator finds a slot
    // within the bigalloc fixture's cluster-bitmap window.
    mutator
        .mark_block_range_free(&mut cursor, 400, 4)
        .expect("free cluster");
    mutator
        .mark_block_range_allocated(&mut cursor, leaf_block, 1)
        .expect("allocate leaf");
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(
            ext,
            &[
                raw_extent(0, 1, 100, false),
                raw_extent(10, 1, 200, false),
                raw_extent(20, 1, 300, false),
                raw_extent(30, 1, 400, false),
            ],
            4,
            0,
        ),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(40, 1, 500, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    let new_leaf = index_root_second_child(root);
    assert!(
        new_leaf.is_multiple_of(u64::from(ext.blocks_per_cluster)),
        "allocated metadata block must be cluster-aligned: {new_leaf}"
    );
}

#[test]
fn add_range_returns_requires_metadata_allocation_when_depth_would_exceed_max() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    // depth-5 inline root index -> depth-4..depth-1 external index nodes,
    // each full (4 entries), down to a full leaf. A leaf split must cascade
    // up through every full index node and try to grow the depth-5 root,
    // which would push depth to 6.
    let leaf_block = 240u64;
    let spine: [u64; 4] = [241, 242, 243, 244];
    for &block in spine.iter().chain(core::iter::once(&leaf_block)) {
        mutator
            .mark_block_range_allocated(&mut cursor, block, 1)
            .expect("allocate spine block");
    }
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(
            ext,
            &[
                raw_extent(0, 1, 300, false),
                raw_extent(2, 1, 302, false),
                raw_extent(4, 1, 304, false),
                raw_extent(6, 1, 306, false),
            ],
            4,
            0,
        ),
    );
    // spine[0] is depth-4; spine[3] is depth-1 (children are leaves). Each
    // node's filler entries occupy a per-level numeric band so that keys
    // propagated upward by a split never collide with a parent's keys.
    let stubs = |band: u32| [(band + 1, 300u64), (band + 2, 301u64), (band + 3, 302u64)];
    for (level, &block) in spine.iter().enumerate() {
        let depth = u16::try_from(4 - level).expect("the test fixture value fits in u16");
        let child = if level + 1 < spine.len() {
            spine[level + 1]
        } else {
            leaf_block
        };
        let band = stubs(
            ((u32::try_from(level).expect("the test fixture value fits in u32")) + 1) * 1_000_000,
        );
        stage_extent_block(
            ext,
            &mut cursor,
            &mut mutator,
            TEST_INUM,
            block,
            index_block_bytes(ext, &[(0, child), band[0], band[1], band[2]], 4, depth),
        );
    }
    let root_band = stubs(9_000_000);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(
            &[(0, spine[0]), root_band[0], root_band[1], root_band[2]],
            4,
            5,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(1, 1, 500, false))
            .expect("add range")
    };

    // The grow cascade allocated several metadata blocks before reaching
    // the depth-5 root and giving up. `apply.rs::stop_current_tx` rolls
    // those back by dropping the per-transaction mutator, so this outcome
    // never leaves orphan metadata blocks behind.
    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::RequiresMetadataAllocation
    ));
}

#[test]
fn del_range_leaf_split_when_punch_overflows_external_leaf() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    let leaf_block = 230;
    mutator
        .mark_block_range_allocated(&mut cursor, leaf_block, 1)
        .expect("allocate leaf");
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(
            ext,
            &[
                raw_extent(0, 2, old_pblk, false),
                raw_extent(10, 2, old_pblk + 10, false),
                raw_extent(20, 10, old_pblk + 20, false),
                raw_extent(40, 2, old_pblk + 40, false),
            ],
            4,
            0,
        ),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 24, 25).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::AppliedNeedsShrink { .. }
    ));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_all_leaf_records(&delta.blocks, ext, TEST_INUM, &mut cursor);
    assert_eq!(
        records,
        vec![
            (0, 2, old_pblk, false),
            (10, 2, old_pblk + 10, false),
            (20, 4, old_pblk + 20, false),
            (26, 4, old_pblk + 26, false),
            (40, 2, old_pblk + 40, false),
        ]
    );
}

#[test]
fn add_range_remap_to_different_pblk_frees_old_physical_and_updates_extent() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    let new_pblk = old_pblk + 32;
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 1, old_pblk, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 1, new_pblk, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM);
    assert_eq!(records, vec![(0, 1, new_pblk, false)]);
    assert!(!finalized_block_bitmap_bit(&delta.blocks, ext, old_pblk));
}

#[test]
fn add_range_flag_flip_in_place() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 4, 100, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 4, 100, true))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM);
    assert_eq!(records, vec![(0, 4, 100, true)]);
}

#[test]
fn add_range_noop_when_already_matches() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 4, 100, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 4, 100, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM);
    assert_eq!(records, vec![(0, 4, 100, false)]);
    assert_eq!(delta.blocks.len(), 1);
}

#[test]
fn add_range_rejects_misaligned_pblk_under_bigalloc() {
    let ext = Ext::dummy_for_test_bigalloc(4);
    let mut cursor = fsmnt_testkit::Cursor::new(Vec::<u8>::new());
    let sb_host_block = vec![0u8; ext.block_size() as usize].into_boxed_slice();
    let mut mutator = Mutator::new(ext, &sb_host_block);
    let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);

    let outcome = surgeon
        .add_range(TEST_INUM, raw_extent(0, 1, 2, false))
        .expect("add range");

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::BigallocPblkNotClusterAligned)
    ));
}

#[test]
fn add_range_external_leaf_insert_updates_parent_index_key() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let leaf_block = 200;
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(ext, &[raw_extent(10, 2, 110, false)], 4, 0),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 2, 100, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    assert_eq!(u32::from_le_bytes(root[12..16].try_into().unwrap()), 0);
    assert_eq!(
        finalized_extent_block_records(&delta.blocks, leaf_block),
        vec![(0, 2, 100, false), (10, 2, 110, false)]
    );
}

#[test]
fn add_range_external_leaf_flag_flip_patches_extent_block() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let leaf_block = 201;
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(ext, &[raw_extent(10, 2, 110, false)], 4, 0),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(10, 2, 110, true))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_extent_block_records(&delta.blocks, leaf_block),
        vec![(10, 2, 110, true)]
    );
}

#[test]
fn add_range_rejects_child_depth_mismatch() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let child_block = 202;
    let grandchild_block = 203;
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        grandchild_block,
        leaf_block_bytes(ext, &[], 4, 0),
    );
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        child_block,
        index_block_bytes(ext, &[(0, grandchild_block)], 4, 1),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, child_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 1, 100, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}

#[test]
fn add_range_rejects_overlapping_leaf_entries() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[raw_extent(10, 4, 110, false), raw_extent(12, 2, 120, false)],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(20, 1, 200, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}

#[test]
fn add_range_rejects_unsorted_leaf_entries() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[raw_extent(20, 1, 120, false), raw_extent(10, 1, 110, false)],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(30, 1, 130, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}

#[test]
fn add_range_returns_requires_metadata_allocation_when_unmapped_crosses_next_leaf_bound() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let left_leaf = 204;
    let right_leaf = 205;
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        left_leaf,
        leaf_block_bytes(ext, &[raw_extent(10, 2, 110, false)], 4, 0),
    );
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        right_leaf,
        leaf_block_bytes(ext, &[raw_extent(20, 2, 120, false)], 4, 0),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, left_leaf), (20, right_leaf)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(15, 10, 200, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::RequiresMetadataAllocation
    ));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_extent_block_records(&delta.blocks, left_leaf),
        vec![(10, 2, 110, false)]
    );
}

#[test]
fn add_range_partial_remap_splits_extent_and_frees_only_target_old_physical() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    let new_pblk = old_pblk + 32;
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 10, old_pblk, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(3, 2, new_pblk, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![
            (0, 3, old_pblk, false),
            (3, 2, new_pblk, false),
            (5, 5, old_pblk + 5, false),
        ]
    );
    assert!(!finalized_block_bitmap_bit(
        &delta.blocks,
        ext,
        old_pblk + 3
    ));
    assert!(!finalized_block_bitmap_bit(
        &delta.blocks,
        ext,
        old_pblk + 4
    ));
}

#[test]
fn add_range_partial_flag_flip_splits_extent_without_freeing_physical() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 10, 100, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(3, 2, 103, true))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(0, 3, 100, false), (3, 2, 103, true), (5, 5, 105, false),]
    );
    assert_eq!(delta.blocks.len(), 1);
}

#[test]
fn add_range_partial_update_grows_tree_when_split_overflows_full_leaf() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 10, 100, false)], 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(3, 2, 103, true))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_all_leaf_records(&delta.blocks, ext, TEST_INUM, &mut cursor);
    assert_eq!(
        records,
        vec![(0, 3, 100, false), (3, 2, 103, true), (5, 5, 105, false)]
    );
}

#[test]
fn add_range_maps_checksum_failure_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    assert!(
        ext.checksum_seed().is_some(),
        "ext4.img fixture must exercise metadata checksums"
    );
    let leaf_block = 206;
    write_disk_block(
        ext,
        &mut cursor,
        leaf_block,
        &leaf_block_bytes(ext, &[raw_extent(10, 2, 110, false)], 4, 0),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(10, 2, 110, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentBlockChecksumInvalid)
    ));
}

#[test]
fn add_range_maps_child_out_of_range_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, ext.blocks_count)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 1, 100, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::SiblingBlockOutOfRange)
    ));
}

#[test]
fn add_range_maps_malformed_root_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let mut root = leaf_root(&[], 4);
    root[0..2].copy_from_slice(&0xBEEFu16.to_le_bytes());
    stage_inode_root(ext, &mut cursor, &mut mutator, TEST_INUM, root);

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 1, 100, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}

#[test]
fn add_range_rejects_pblk_before_first_data_block() {
    let (ext, mut cursor, mut mutator) = fixture_mutator_with_first_data_block(10);

    let err = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 1, 1, false))
            .expect_err("pblk before first_data_block must be rejected")
    };

    assert!(matches!(err, ExtError::BlockOutOfRange { block: 1 }));
}

#[test]
fn del_range_removes_logical_range_and_frees_physical() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[
                raw_extent(0, 2, old_pblk, false),
                raw_extent(10, 2, old_pblk + 10, false),
            ],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 0, 1).expect("delete range")
    };

    assert_del_range_applied_needs_shrink(&outcome, 12);
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(10, 2, old_pblk + 10, false)]
    );
    assert!(!finalized_block_bitmap_bit(&delta.blocks, ext, old_pblk));
    assert!(!finalized_block_bitmap_bit(
        &delta.blocks,
        ext,
        old_pblk + 1
    ));
}

#[test]
fn del_range_partial_overlap_splits_extent() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 10, old_pblk, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 3, 4).expect("delete range")
    };

    assert_del_range_applied_needs_shrink(&outcome, 10);
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(0, 3, old_pblk, false), (5, 5, old_pblk + 5, false),]
    );
    assert!(!finalized_block_bitmap_bit(
        &delta.blocks,
        ext,
        old_pblk + 3
    ));
    assert!(!finalized_block_bitmap_bit(
        &delta.blocks,
        ext,
        old_pblk + 4
    ));
}

#[test]
fn del_range_collapses_emptied_leaf_and_frees_index_block() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    let index_block = 210;
    let leaf_block = 211;
    mutator
        .mark_block_range_allocated(&mut cursor, index_block, 1)
        .expect("allocate index block");
    mutator
        .mark_block_range_allocated(&mut cursor, leaf_block, 1)
        .expect("allocate leaf block");
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(ext, &[raw_extent(0, 2, old_pblk, false)], 4, 0),
    );
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_block,
        index_block_bytes(ext, &[(0, leaf_block)], 4, 1),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, index_block)], 4, 2),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 0, 1).expect("delete range")
    };

    assert_del_range_applied_needs_shrink(&outcome, 0);
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    assert_eq!(u16::from_le_bytes(root[2..4].try_into().unwrap()), 0);
    assert_eq!(u16::from_le_bytes(root[6..8].try_into().unwrap()), 0);
    assert!(!finalized_block_bitmap_bit(&delta.blocks, ext, old_pblk));
    assert!(!finalized_block_bitmap_bit(
        &delta.blocks,
        ext,
        old_pblk + 1
    ));
    assert!(!finalized_block_bitmap_bit(&delta.blocks, ext, index_block));
    assert!(!finalized_block_bitmap_bit(&delta.blocks, ext, leaf_block));
}

#[test]
fn del_range_returns_logical_range_invalid_for_overflow_lblk() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 2, 100, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .del_range(TEST_INUM, u32::MAX, u32::MAX)
            .expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::LogicalRangeInvalid {
            lblk: u32::MAX,
            len: 1
        }
    ));
}

#[test]
fn del_range_returns_explicit_shrink_followup_for_task22() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 2, 100, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 1, 1).expect("delete range")
    };

    assert_del_range_applied_needs_shrink(&outcome, 1);
}

#[test]
fn shrink_inode_lowers_i_size_when_extent_end_is_below() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 5, old_pblk, false)], 4),
    );
    stage_inode_size(
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        u64::from(ext.block_size()) * 8,
    );

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        let outcome = surgeon.del_range(TEST_INUM, 3, 4).expect("delete range");
        let end_block_exclusive = shrink_end_block_exclusive(&outcome);
        surgeon
            .shrink_inode(TEST_INUM, end_block_exclusive)
            .expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(0, 3, old_pblk, false)]
    );
    assert_eq!(
        finalized_inode_size(&delta.blocks, ext, TEST_INUM),
        u64::from(ext.block_size()) * 3
    );
}

#[test]
fn shrink_inode_all_extents_deleted_lowers_i_size_to_zero() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 2, old_pblk, false)], 4),
    );
    stage_inode_size(
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        u64::from(ext.block_size()) * 2,
    );

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        let outcome = surgeon.del_range(TEST_INUM, 0, 1).expect("delete range");
        let end_block_exclusive = shrink_end_block_exclusive(&outcome);
        assert_eq!(end_block_exclusive, 0);
        surgeon
            .shrink_inode(TEST_INUM, end_block_exclusive)
            .expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![]
    );
    assert_eq!(finalized_inode_size(&delta.blocks, ext, TEST_INUM), 0);
}

#[test]
fn shrink_inode_noop_does_not_create_inode_table_patch() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .shrink_inode(TEST_INUM, u32::MAX)
            .expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(
        delta.blocks.is_empty(),
        "no-op shrink must not stage an inode-table patch"
    );
}

#[test]
fn shrink_inode_truncates_high_i_size_bits() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 2, old_pblk, false)], 4),
    );
    stage_inode_size(&mut cursor, &mut mutator, TEST_INUM, 5 * 1024 * 1024 * 1024);

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.shrink_inode(TEST_INUM, 2).expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_size(&delta.blocks, ext, TEST_INUM),
        u64::from(ext.block_size()) * 2
    );
}

#[test]
fn shrink_inode_middle_delete_uses_furthest_extent_end() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    let original_size = u64::from(ext.block_size()) * 10;
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 10, old_pblk, false)], 4),
    );
    stage_inode_size(&mut cursor, &mut mutator, TEST_INUM, original_size);

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        let outcome = surgeon.del_range(TEST_INUM, 3, 4).expect("delete range");
        let end_block_exclusive = shrink_end_block_exclusive(&outcome);
        assert_eq!(end_block_exclusive, 10);
        surgeon
            .shrink_inode(TEST_INUM, end_block_exclusive)
            .expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(0, 3, old_pblk, false), (5, 5, old_pblk + 5, false)]
    );
    assert_eq!(
        finalized_inode_size(&delta.blocks, ext, TEST_INUM),
        original_size
    );
}

#[test]
fn del_range_external_leaf_suffix_updates_parent_index_key() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    let leaf_block = 212;
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(
            ext,
            &[
                raw_extent(10, 4, old_pblk, false),
                raw_extent(20, 2, old_pblk + 20, false),
            ],
            4,
            0,
        ),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 10, 11).expect("delete range")
    };

    assert_del_range_applied_needs_shrink(&outcome, 22);
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    assert_eq!(u32::from_le_bytes(root[12..16].try_into().unwrap()), 12);
    assert_eq!(
        finalized_extent_block_records(&delta.blocks, leaf_block),
        vec![(12, 2, old_pblk + 2, false), (20, 2, old_pblk + 20, false)]
    );
    assert!(!finalized_block_bitmap_bit(&delta.blocks, ext, old_pblk));
    assert!(!finalized_block_bitmap_bit(
        &delta.blocks,
        ext,
        old_pblk + 1
    ));
}

#[test]
fn del_range_middle_split_grows_tree_when_punch_overflows_full_leaf() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 10, old_pblk, false)], 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 3, 4).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::AppliedNeedsShrink { .. }
    ));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_all_leaf_records(&delta.blocks, ext, TEST_INUM, &mut cursor);
    assert_eq!(
        records,
        vec![(0, 3, old_pblk, false), (5, 5, old_pblk + 5, false)]
    );
}

#[test]
fn del_range_spans_external_leaves_and_frees_each_overlap() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    let second_pblk = old_pblk + 32;
    mutator
        .mark_block_range_allocated(&mut cursor, second_pblk, 3)
        .expect("allocate second data run");
    let left_leaf = 213;
    let right_leaf = 214;
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        left_leaf,
        leaf_block_bytes(ext, &[raw_extent(10, 3, old_pblk, false)], 4, 0),
    );
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        right_leaf,
        leaf_block_bytes(ext, &[raw_extent(20, 3, second_pblk, false)], 4, 0),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, left_leaf), (20, right_leaf)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 12, 20).expect("delete range")
    };

    assert_del_range_applied_needs_shrink(&outcome, 23);
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    assert_eq!(u32::from_le_bytes(root[12..16].try_into().unwrap()), 10);
    assert_eq!(u32::from_le_bytes(root[24..28].try_into().unwrap()), 21);
    assert_eq!(
        finalized_extent_block_records(&delta.blocks, left_leaf),
        vec![(10, 2, old_pblk, false)]
    );
    assert_eq!(
        finalized_extent_block_records(&delta.blocks, right_leaf),
        vec![(21, 2, second_pblk + 1, false)]
    );
    assert!(!finalized_block_bitmap_bit(
        &delta.blocks,
        ext,
        old_pblk + 2
    ));
    assert!(!finalized_block_bitmap_bit(&delta.blocks, ext, second_pblk));
}

#[test]
fn del_range_maps_checksum_failure_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    assert!(
        ext.checksum_seed().is_some(),
        "ext4.img fixture must exercise metadata checksums"
    );
    let leaf_block = 215;
    write_disk_block(
        ext,
        &mut cursor,
        leaf_block,
        &leaf_block_bytes(ext, &[raw_extent(10, 2, 110, false)], 4, 0),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 10, 11).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentBlockChecksumInvalid)
    ));
}

#[test]
fn del_range_maps_child_out_of_range_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, ext.blocks_count)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 0, 1).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::SiblingBlockOutOfRange)
    ));
}

#[test]
fn del_range_rejects_overlapping_leaf_entries() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[raw_extent(10, 4, 110, false), raw_extent(12, 2, 120, false)],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 11, 11).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}

#[test]
fn del_range_free_failure_does_not_patch_extent_tree_scratch() {
    let (ext, mut cursor, mut mutator) = fixture_mutator_with_first_data_block(10);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 2, 1, false)], 4),
    );

    let err = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .del_range(TEST_INUM, 0, 1)
            .expect_err("free below first_data_block must fail")
    };

    assert!(matches!(err, ExtError::BlockOutOfRange { block: 1 }));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(0, 2, 1, false)]
    );
}

#[test]
fn del_range_bigalloc_rejects_prefix_partial_cluster_without_dirtying() {
    assert_bigalloc_partial_cluster_delete_rejected_without_dirtying(0, 0);
}

#[test]
fn del_range_bigalloc_rejects_suffix_partial_cluster_without_dirtying() {
    assert_bigalloc_partial_cluster_delete_rejected_without_dirtying(3, 3);
}

#[test]
fn del_range_bigalloc_rejects_middle_partial_cluster_without_dirtying() {
    assert_bigalloc_partial_cluster_delete_rejected_without_dirtying(1, 2);
}

#[test]
fn del_range_bigalloc_full_cluster_delete_succeeds() {
    let (ext, mut cursor, mut mutator) = fixture_bigalloc_mutator(4);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 4, 100, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 0, 3).expect("delete range")
    };

    assert_del_range_applied_needs_shrink(&outcome, 0);
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![]
    );
    assert!(!finalized_block_bitmap_bit(&delta.blocks, ext, 100));
}

#[test]
fn del_range_bigalloc_rejects_full_cluster_delete_with_same_cluster_survivor() {
    let (ext, mut cursor, mut mutator) = fixture_bigalloc_mutator(4);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[raw_extent(0, 4, 100, false), raw_extent(10, 1, 102, false)],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 0, 3).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::BigallocPartialClusterDelRange)
    ));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(0, 4, 100, false), (10, 1, 102, false)]
    );
}

#[test]
fn extent_len_encoding_boundaries_match_ext4_encoding() {
    assert_eq!(
        super::encode_extent_len(32768, false, TEST_INUM).expect("initialized max"),
        32768
    );
    assert_eq!(
        super::encode_extent_len(32767, true, TEST_INUM).expect("unwritten max"),
        65535
    );
    assert!(matches!(
        super::encode_extent_len(32768, true, TEST_INUM),
        Err(ExtError::InvalidExtentHeader { inode: TEST_INUM })
    ));
}

fn fixture_mutator() -> (
    &'static Ext,
    fsmnt_testkit::Cursor<Vec<u8>>,
    Mutator<'static>,
) {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let ext = Box::leak(Box::new(ext));
    let mutator = Mutator::new(ext, &sb_host_block);
    (ext, cursor, mutator)
}

fn fixture_mutator_with_first_data_block(
    first_data_block: u32,
) -> (
    &'static Ext,
    fsmnt_testkit::Cursor<Vec<u8>>,
    Mutator<'static>,
) {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let mut ext = Ext::new(&mut cursor).expect("open ext4.img");
    ext.first_data_block = first_data_block;
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let ext = Box::leak(Box::new(ext));
    let mutator = Mutator::new(ext, &sb_host_block);
    (ext, cursor, mutator)
}

fn fixture_bigalloc_mutator(
    blocks_per_cluster: u32,
) -> (
    &'static Ext,
    fsmnt_testkit::Cursor<Vec<u8>>,
    Mutator<'static>,
) {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let mut ext = Ext::new(&mut cursor).expect("open ext4.img");
    ext.ro_compat
        .insert(crate::feature_flags::RoCompatFeatures::BIGALLOC);
    ext.blocks_per_cluster = blocks_per_cluster;
    ext.cluster_size = ext.block_size * blocks_per_cluster;
    ext.clusters_per_group = ext.blocks_per_group / blocks_per_cluster;
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let ext = Box::leak(Box::new(ext));
    let mutator = Mutator::new(ext, &sb_host_block);
    (ext, cursor, mutator)
}

fn assert_del_range_applied_needs_shrink(
    outcome: &ExtentSurgeryOutcome,
    expected_end_block_exclusive: u32,
) {
    assert_eq!(
        shrink_end_block_exclusive(outcome),
        expected_end_block_exclusive
    );
}

fn shrink_end_block_exclusive(outcome: &ExtentSurgeryOutcome) -> u32 {
    let ExtentSurgeryOutcome::AppliedNeedsShrink {
        end_block_exclusive,
    } = outcome
    else {
        panic!("unexpected outcome: {outcome:?}");
    };
    *end_block_exclusive
}

fn assert_bigalloc_partial_cluster_delete_rejected_without_dirtying(
    lblk_start: u32,
    lblk_end_inclusive: u32,
) {
    let (ext, mut cursor, mut mutator) = fixture_bigalloc_mutator(4);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 4, 100, false)], 4),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .del_range(TEST_INUM, lblk_start, lblk_end_inclusive)
            .expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::BigallocPartialClusterDelRange)
    ));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(0, 4, 100, false)]
    );
    assert!(
        !delta.blocks.contains_key(&ext.group_descs[0].block_bitmap),
        "partial-cluster failure must happen before bitmap scratch is staged"
    );
}

fn raw_extent(ee_block: u32, ee_len: u16, ee_pblk: u64, unwritten: bool) -> RawExtent {
    RawExtent {
        ee_block,
        ee_len,
        ee_pblk,
        unwritten,
    }
}

fn leaf_root(extents: &[RawExtent], max: u16) -> [u8; 60] {
    let mut root = [0u8; 60];
    root[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    root[2..4].copy_from_slice(
        &(u16::try_from(extents.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    root[4..6].copy_from_slice(&max.to_le_bytes());
    for (idx, extent) in extents.iter().enumerate() {
        write_extent_record(&mut root, 12 + idx * 12, *extent);
    }
    root
}

fn index_root(entries: &[(u32, u64)], max: u16, depth: u16) -> [u8; 60] {
    let mut root = [0u8; 60];
    root[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    root[2..4].copy_from_slice(
        &(u16::try_from(entries.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    root[4..6].copy_from_slice(&max.to_le_bytes());
    root[6..8].copy_from_slice(&depth.to_le_bytes());
    for (idx, &(logical, child)) in entries.iter().enumerate() {
        write_index_record(&mut root, 12 + idx * 12, logical, child);
    }
    root
}

fn leaf_block_bytes(ext: &Ext, extents: &[RawExtent], max: u16, depth: u16) -> Vec<u8> {
    let mut block = vec![0u8; ext.block_size() as usize];
    block[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    block[2..4].copy_from_slice(
        &(u16::try_from(extents.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    block[4..6].copy_from_slice(&max.to_le_bytes());
    block[6..8].copy_from_slice(&depth.to_le_bytes());
    for (idx, extent) in extents.iter().enumerate() {
        write_extent_record(&mut block, 12 + idx * 12, *extent);
    }
    block
}

fn index_block_bytes(ext: &Ext, entries: &[(u32, u64)], max: u16, depth: u16) -> Vec<u8> {
    let mut block = vec![0u8; ext.block_size() as usize];
    block[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    block[2..4].copy_from_slice(
        &(u16::try_from(entries.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    block[4..6].copy_from_slice(&max.to_le_bytes());
    block[6..8].copy_from_slice(&depth.to_le_bytes());
    for (idx, &(logical, child)) in entries.iter().enumerate() {
        write_index_record(&mut block, 12 + idx * 12, logical, child);
    }
    block
}

fn write_extent_record(buf: &mut [u8], offset: usize, extent: RawExtent) {
    buf[offset..offset + 4].copy_from_slice(&extent.ee_block.to_le_bytes());
    buf[offset + 4..offset + 6].copy_from_slice(&encoded_len(extent).to_le_bytes());
    buf[offset + 6..offset + 8].copy_from_slice(
        &(u16::try_from(extent.ee_pblk >> 32).expect("the test fixture value fits in u16"))
            .to_le_bytes(),
    );
    buf[offset + 8..offset + 12].copy_from_slice(
        &(u32::try_from(extent.ee_pblk).expect("the test fixture value fits in u32")).to_le_bytes(),
    );
}

fn write_index_record(buf: &mut [u8], offset: usize, logical: u32, child: u64) {
    buf[offset..offset + 4].copy_from_slice(&logical.to_le_bytes());
    buf[offset + 4..offset + 8].copy_from_slice(
        &(u32::try_from(child).expect("the test fixture value fits in u32")).to_le_bytes(),
    );
    buf[offset + 8..offset + 10].copy_from_slice(
        &(u16::try_from(child >> 32).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
}

fn encoded_len(extent: RawExtent) -> u16 {
    if extent.unwritten {
        extent.ee_len + 32768
    } else {
        extent.ee_len
    }
}

fn stage_inode_root<T: crate::io::Read + crate::io::Seek>(
    ext: &Ext,
    cursor: &mut T,
    mutator: &mut Mutator<'_>,
    inum: u32,
    root: [u8; 60],
) {
    assert!(inum <= ext.inodes_count);
    mutator
        .patch_inode_scratch(cursor, inum, |inode_bytes| {
            inode_bytes[0x00..0x02].copy_from_slice(&0x81A4u16.to_le_bytes());
            let flags = u32::from_le_bytes(inode_bytes[0x20..0x24].try_into().unwrap())
                | crate::inode::InodeFlags::EXTENTS_FL.bits();
            inode_bytes[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
            inode_bytes[0x28..0x28 + 60].copy_from_slice(&root);
            Ok(())
        })
        .expect("stage inode root");
}

fn stage_inode_size<T: crate::io::Read + crate::io::Seek>(
    cursor: &mut T,
    mutator: &mut Mutator<'_>,
    inum: u32,
    size: u64,
) {
    mutator
        .patch_inode_scratch(cursor, inum, |inode_bytes| {
            let size_bytes = size.to_le_bytes();
            inode_bytes[0x04..0x08].copy_from_slice(&size_bytes[..4]);
            inode_bytes[0x6C..0x70].copy_from_slice(&size_bytes[4..]);
            Ok(())
        })
        .expect("stage inode size");
}

fn stage_extent_block<T: crate::io::Read + crate::io::Seek>(
    ext: &Ext,
    cursor: &mut T,
    mutator: &mut Mutator<'_>,
    inum: u32,
    block: u64,
    content: impl AsRef<[u8]>,
) {
    let content = content.as_ref();
    assert_eq!(content.len(), ext.block_size() as usize);
    mutator
        .patch_extent_block(cursor, block, inum, 0, |block_bytes| {
            block_bytes.copy_from_slice(content);
            Ok(())
        })
        .expect("stage extent block");
}

fn write_disk_block(
    ext: &Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    block: u64,
    content: &[u8],
) {
    assert_eq!(content.len(), ext.block_size() as usize);
    cursor
        .seek(SeekFrom::Start(block * u64::from(ext.block_size())))
        .expect("seek disk block");
    cursor.write_all(content).expect("write disk block");
}

fn finalized_inode_extent_root<'a>(
    blocks: &'a BTreeMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
) -> &'a [u8] {
    let inode_bytes = finalized_inode_bytes(blocks, ext, inum);
    &inode_bytes[0x28..0x28 + 60]
}

fn finalized_inode_extent_records(
    blocks: &BTreeMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
) -> Vec<(u32, u16, u64, bool)> {
    let inode_bytes = finalized_inode_bytes(blocks, ext, inum);
    let root = &inode_bytes[0x28..0x28 + 60];
    let entries = u16::from_le_bytes(root[2..4].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    for idx in 0..entries {
        let off = 12 + idx * 12;
        let ee_block = u32::from_le_bytes(root[off..off + 4].try_into().unwrap());
        let ee_len_raw = u16::from_le_bytes(root[off + 4..off + 6].try_into().unwrap());
        let unwritten = ee_len_raw > 32768;
        let ee_len = if unwritten {
            ee_len_raw - 32768
        } else {
            ee_len_raw
        };
        let hi = u16::from_le_bytes(root[off + 6..off + 8].try_into().unwrap());
        let lo = u32::from_le_bytes(root[off + 8..off + 12].try_into().unwrap());
        let pblk = (u64::from(hi) << 32) | u64::from(lo);
        out.push((ee_block, ee_len, pblk, unwritten));
    }
    out
}

fn finalized_inode_size(blocks: &BTreeMap<u64, Box<[u8]>>, ext: &Ext, inum: u32) -> u64 {
    let inode_bytes = finalized_inode_bytes(blocks, ext, inum);
    let lo = u32::from_le_bytes(inode_bytes[0x04..0x08].try_into().unwrap());
    let hi = u32::from_le_bytes(inode_bytes[0x6C..0x70].try_into().unwrap());
    u64::from(lo) | (u64::from(hi) << 32)
}

fn finalized_inode_bytes<'a>(
    blocks: &'a BTreeMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
) -> &'a [u8] {
    let (block, offset, size) = inode_table_slot(ext, inum);
    let block_bytes = blocks.get(&block).expect("inode table block finalized");
    &block_bytes[offset..offset + size]
}

fn inode_table_slot(ext: &Ext, inum: u32) -> (u64, usize, usize) {
    let group = (inum - 1) / ext.inodes_per_group;
    let index_in_group = u64::from((inum - 1) % ext.inodes_per_group);
    let inode_size = u64::from(ext.inode_size());
    let byte_in_table = index_in_group * inode_size;
    let block_size = u64::from(ext.block_size());
    let table_block = ext.group_descs[group as usize].inode_table;
    let block = table_block + byte_in_table / block_size;
    let offset =
        usize::try_from(byte_in_table % block_size).expect("the test fixture value fits in usize");
    (
        block,
        offset,
        usize::try_from(inode_size).expect("the test fixture value fits in usize"),
    )
}

fn finalized_block_bitmap_bit(blocks: &BTreeMap<u64, Box<[u8]>>, ext: &Ext, pblk: u64) -> bool {
    let group =
        usize::try_from((pblk - u64::from(ext.first_data_block)) / u64::from(ext.blocks_per_group))
            .expect("the test fixture value fits in usize");
    let bitmap_block = ext.group_descs[group].block_bitmap;
    let bitmap = blocks.get(&bitmap_block).expect("bitmap block finalized");
    let block_in_group = (pblk - u64::from(ext.first_data_block)) % u64::from(ext.blocks_per_group);
    let alloc_unit = block_in_group / u64::from(ext.blocks_per_cluster);
    let byte = (alloc_unit / 8) as usize;
    let bit = (alloc_unit % 8) as u8;
    bitmap[byte] & (1u8 << bit) != 0
}

fn finalized_extent_block_records(
    blocks: &BTreeMap<u64, Box<[u8]>>,
    block: u64,
) -> Vec<(u32, u16, u64, bool)> {
    let block_bytes = blocks.get(&block).expect("extent block finalized");
    decoded_extent_records(block_bytes)
}

fn index_child(node: &[u8], idx: usize) -> u64 {
    let off = 12 + idx * 12;
    let lo = u32::from_le_bytes(node[off + 4..off + 8].try_into().unwrap());
    let hi = u16::from_le_bytes(node[off + 8..off + 10].try_into().unwrap());
    (u64::from(hi) << 32) | u64::from(lo)
}

fn index_root_first_child(root: &[u8]) -> u64 {
    index_child(root, 0)
}

fn index_root_second_child(root: &[u8]) -> u64 {
    index_child(root, 1)
}

fn verify_finalized_extent_block(
    blocks: &BTreeMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
    block: u64,
) -> bool {
    let Some(seed) = ext.checksum_seed() else {
        return true;
    };
    let block_bytes = blocks.get(&block).expect("extent block finalized");
    crate::checksum::verify_extent_block(seed, inum, 0, block_bytes)
        == crate::checksum::ChecksumState::Valid
}

/// Walk the finalized extent tree (inode root + external blocks) and
/// collect every leaf extent record, sorted by logical block.
fn finalized_all_leaf_records<T: crate::io::Read + crate::io::Seek>(
    blocks: &BTreeMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
    cursor: &mut T,
) -> Vec<(u32, u16, u64, bool)> {
    let root = finalized_inode_extent_root(blocks, ext, inum).to_vec();
    let mut out = Vec::new();
    collect_leaf_records(blocks, ext, &root, cursor, &mut out);
    out.sort_by_key(|record| record.0);
    out
}

fn collect_leaf_records<T: crate::io::Read + crate::io::Seek>(
    blocks: &BTreeMap<u64, Box<[u8]>>,
    ext: &Ext,
    node: &[u8],
    cursor: &mut T,
    out: &mut Vec<(u32, u16, u64, bool)>,
) {
    let depth = u16::from_le_bytes(node[6..8].try_into().unwrap());
    let entries = u16::from_le_bytes(node[2..4].try_into().unwrap()) as usize;
    if depth == 0 {
        out.extend(decoded_extent_records(node));
        return;
    }
    for idx in 0..entries {
        let child = index_child(node, idx);
        let child_bytes = blocks.get(&child).cloned().unwrap_or_else(|| {
            let mut buf = vec![0u8; ext.block_size() as usize];
            cursor
                .seek(SeekFrom::Start(child * u64::from(ext.block_size())))
                .expect("seek child");
            cursor.read_exact(&mut buf).expect("read child");
            buf.into_boxed_slice()
        });
        collect_leaf_records(blocks, ext, &child_bytes, cursor, out);
    }
}

fn decoded_extent_records(node: &[u8]) -> Vec<(u32, u16, u64, bool)> {
    let entries = u16::from_le_bytes(node[2..4].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    for idx in 0..entries {
        let off = 12 + idx * 12;
        let ee_block = u32::from_le_bytes(node[off..off + 4].try_into().unwrap());
        let ee_len_raw = u16::from_le_bytes(node[off + 4..off + 6].try_into().unwrap());
        let unwritten = ee_len_raw > 32768;
        let ee_len = if unwritten {
            ee_len_raw - 32768
        } else {
            ee_len_raw
        };
        let hi = u16::from_le_bytes(node[off + 6..off + 8].try_into().unwrap());
        let lo = u32::from_le_bytes(node[off + 8..off + 12].try_into().unwrap());
        let pblk = (u64::from(hi) << 32) | u64::from(lo);
        out.push((ee_block, ee_len, pblk, unwritten));
    }
    out
}

fn first_root_data_block<T: crate::io::Read + crate::io::Seek>(ext: &Ext, cursor: &mut T) -> u64 {
    let inode = ext.inode(cursor, 2).expect("root inode");
    let i_block = inode.i_block();
    crate::extent::resolve_extent(ext, cursor, 2, inode.generation(), &i_block, 0)
        .expect("resolve root extent")
        .expect("root extent")
        .physical_block
}

fn read_sb_block<T: crate::io::Read + crate::io::Seek>(ext: &Ext, fs: &mut T) -> Box<[u8]> {
    let sb_host_block_num: u64 = u64::from(ext.block_size() <= 1024);
    let mut sb_bytes = vec![0u8; ext.block_size() as usize].into_boxed_slice();
    fs.seek(SeekFrom::Start(
        sb_host_block_num * u64::from(ext.block_size()),
    ))
    .expect("seek sb host");
    fs.read_exact(&mut sb_bytes).expect("read sb host");
    sb_bytes
}
