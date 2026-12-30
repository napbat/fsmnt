//! `del_range` with bigalloc: only full clusters can go.

use super::*;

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
