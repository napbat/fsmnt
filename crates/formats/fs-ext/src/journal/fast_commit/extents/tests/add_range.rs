//! `add_range` in a tree with room: insert, merge, remap, and flag changes.

use super::*;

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
    let mut mutator = Mutator::new(ext, &sb_host_block).expect("the mutator");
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
