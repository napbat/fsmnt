//! `del_range`: removal, extent splits, and freed blocks.

use super::*;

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
