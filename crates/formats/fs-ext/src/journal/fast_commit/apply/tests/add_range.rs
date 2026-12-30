//! `ADD_RANGE` records: extent insertion, bad targets, and rollback.

use super::*;
use crate::journal::ExtentReplayReason;

#[test]
fn apply_add_range_inserts_extent_and_records_modified_inode() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 12;
    let old_pblk = first_root_data_block(&ext, &mut cursor);
    let new_pblk = old_pblk + 32;
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &composed, inum);
    set_inode_extent_root(&mut raw, leaf_root(&[raw_extent(0, 1, old_pblk, false)], 4));
    set_inode_size(&mut raw, u64::from(BS));

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .inode(inum, &raw)
        .add_range(inum, 0, 1, new_pblk, false)
        .build();
    let state = apply_single_tx(&ext, &mut cursor, tx);

    assert_eq!(state.plan.transactions_replayed, 1);
    assert!(state.plan.stop.is_none());
    assert_eq!(state.plan.tag_counts.inode, 1);
    assert_eq!(state.plan.tag_counts.add_range, 1);
    assert_eq!(state.plan.allocation_units_marked_free, 1);
    assert!(state.modified_inodes.contains(&inum));
    assert_eq!(
        inode_extent_records(&ext, &mut cursor, &state.composed_overlay, inum),
        vec![(0, 1, new_pblk, false)]
    );
    assert!(!overlay_block_bitmap_bit(
        &ext,
        &mut cursor,
        &state.composed_overlay,
        old_pblk
    ));
}

#[test]
fn apply_add_range_with_oor_inum_emits_warning() {
    let (ext, mut cursor) = fixture_ext();
    let oor_inum = ext.inodes_count + 1;
    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .add_range(oor_inum, 0, 1, 100, false)
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 1);
    assert!(state.plan.stop.is_none());
    assert_eq!(state.plan.tag_counts.add_range, 1);
    assert_eq!(state.plan.warnings.len(), 1);
    assert_eq!(
        state.plan.warnings[0].kind,
        FastCommitWarningKind::InodeOutOfRange { inum: oor_inum }
    );
    assert!(state.modified_inodes.is_empty());
}

#[test]
fn apply_add_range_with_oor_pblk_emits_physical_block_out_of_range_warning() {
    let (ext, mut cursor) = fixture_ext();
    let inum = 12;
    let pblk = ext.blocks_count;
    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .add_range(inum, 0, 1, pblk, false)
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 1);
    assert!(state.plan.stop.is_none());
    assert_eq!(state.plan.tag_counts.add_range, 1);
    assert_eq!(state.plan.warnings.len(), 1);
    assert_eq!(
        state.plan.warnings[0].kind,
        FastCommitWarningKind::PhysicalBlockOutOfRange { inum, pblk, len: 1 }
    );
    assert!(state.modified_inodes.is_empty());
}

#[test]
fn apply_add_range_grows_full_inode_root_instead_of_halting() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 12;
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &composed, inum);
    set_inode_extent_root(
        &mut raw,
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
    set_inode_size(&mut raw, u64::from(BS));

    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .inode(inum, &raw)
            .add_range(inum, 40, 1, 200, false)
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 1);
    assert!(state.plan.stop.is_none());
    assert_eq!(state.plan.tag_counts.add_range, 1);
    assert!(state.modified_inodes.contains(&inum));
    assert_eq!(state.plan.allocation_units_marked_allocated, 1);
}

#[test]
fn apply_add_range_failed_extent_surgery_rolls_back_and_halts() {
    let (mut ext, mut cursor) = fixture_ext();
    ext.blocks_per_cluster = 4;
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 12;
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &composed, inum);
    set_inode_extent_root(&mut raw, leaf_root(&[], 4));
    set_inode_size(&mut raw, u64::from(BS));

    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .inode(inum, &raw)
            .add_range(inum, 0, 1, 101, false)
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 0);
    assert!(state.composed_overlay.blocks.is_empty());
    assert!(state.modified_inodes.is_empty());
    assert_eq!(state.plan.tag_counts.add_range, 0);
    assert!(matches!(
        state.plan.stop.as_ref().map(|s| &s.reason),
        Some(FastCommitStopReason::ExtentReplayFailed {
            inum: stopped,
            reason: ExtentReplayReason::BigallocPblkNotClusterAligned,
        }) if *stopped == inum
    ));
}
