//! `DEL_RANGE` records: extent removal, sparse holes, and overflow.

use super::*;

fn inode_size_from_overlay(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    overlay: &BlockOverlay,
    inum: u32,
) -> u64 {
    let inode = raw_inode_from_overlay(ext, cursor, overlay, inum);
    let lo = u32::from_le_bytes(inode[0x04..0x08].try_into().unwrap());
    let hi = u32::from_le_bytes(inode[0x6C..0x70].try_into().unwrap());
    u64::from(lo) | (u64::from(hi) << 32)
}

#[test]
fn apply_del_range_removes_logical_and_frees_physical() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 12;
    let old_pblk = first_root_data_block(&ext, &mut cursor);
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &composed, inum);
    set_inode_extent_root(&mut raw, leaf_root(&[raw_extent(0, 1, old_pblk, false)], 4));
    set_inode_size(&mut raw, u64::from(BS));

    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .inode(inum, &raw)
            .del_range(inum, 0, 1)
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 1);
    assert!(state.plan.stop.is_none());
    assert_eq!(state.plan.tag_counts.inode, 1);
    assert_eq!(state.plan.tag_counts.del_range, 1);
    assert_eq!(state.plan.allocation_units_marked_free, 1);
    assert!(state.modified_inodes.contains(&inum));
    assert_eq!(
        inode_extent_records(&ext, &mut cursor, &state.composed_overlay, inum),
        Vec::<(u32, u16, u64, bool)>::new()
    );
    assert_eq!(
        inode_size_from_overlay(&ext, &mut cursor, &state.composed_overlay, inum),
        0
    );
    assert!(!overlay_block_bitmap_bit(
        &ext,
        &mut cursor,
        &state.composed_overlay,
        old_pblk
    ));
}

#[test]
fn apply_del_range_inside_sparse_hole_does_not_shrink_or_mark_modified() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 12;
    let old_pblk = first_root_data_block(&ext, &mut cursor);
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &composed, inum);
    set_inode_extent_root(&mut raw, leaf_root(&[raw_extent(0, 1, old_pblk, false)], 4));
    set_inode_size(&mut raw, u64::from(BS) * 10);
    write_raw_inode_to_image(&ext, &mut cursor, inum, &raw);

    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID).head(0).del_range(inum, 5, 2).build(),
    );

    assert_eq!(state.plan.transactions_replayed, 1);
    assert!(state.plan.stop.is_none());
    assert_eq!(state.plan.tag_counts.inode, 0);
    assert_eq!(state.plan.tag_counts.del_range, 1);
    assert_eq!(state.plan.allocation_units_marked_free, 0);
    assert!(
        !state.modified_inodes.contains(&inum),
        "no-op hole delete must not add a modified inode solely for DEL_RANGE"
    );
    assert_eq!(
        inode_extent_records(&ext, &mut cursor, &state.composed_overlay, inum),
        vec![(0, 1, old_pblk, false)]
    );
    assert_eq!(
        inode_size_from_overlay(&ext, &mut cursor, &state.composed_overlay, inum),
        u64::from(BS) * 10
    );
}

#[test]
fn apply_del_range_with_logical_overflow_emits_logical_range_invalid_warning() {
    let (ext, mut cursor) = fixture_ext();
    let inum = 12;
    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .del_range(inum, u32::MAX, 2)
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 1);
    assert!(state.plan.stop.is_none());
    assert_eq!(state.plan.tag_counts.del_range, 1);
    assert_eq!(state.plan.warnings.len(), 1);
    assert_eq!(
        state.plan.warnings[0].kind,
        FastCommitWarningKind::LogicalRangeInvalid {
            inum,
            lblk: u32::MAX,
            len: 2,
        }
    );
    assert!(state.modified_inodes.is_empty());
}
