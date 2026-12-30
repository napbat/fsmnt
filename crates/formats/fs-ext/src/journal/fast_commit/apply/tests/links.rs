//! `CREAT`, `LINK`, and `UNLINK` records: directory entries and link counts.

use super::*;
use crate::journal::DirectoryReplayReason;

fn read_links_count_from_overlay(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    overlay: &BlockOverlay,
    inum: u32,
) -> u16 {
    let inode = raw_inode_from_overlay(ext, cursor, overlay, inum);
    u16::from_le_bytes(inode[0x1A..0x1C].try_into().unwrap())
}

fn set_links_count_in_image(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    inum: u32,
    links_count: u16,
) {
    let offset = inode_byte_offset(ext, inum, 0x1A);
    cursor.get_mut()[offset..offset + 2].copy_from_slice(&links_count.to_le_bytes());
}

fn inode_table_block(ext: &crate::Ext, inum: u32) -> u64 {
    let group = (inum - 1) / ext.inodes_per_group;
    let index = (inum - 1) % ext.inodes_per_group;
    let table_block = ext.group_descs[group as usize].inode_table;
    table_block + (u64::from(index) * u64::from(ext.inode_size())) / u64::from(ext.block_size())
}

fn raw_dir_entry_from_overlay(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    overlay: &BlockOverlay,
    parent: u32,
    name: &[u8],
) -> Option<(u32, u8)> {
    let mut reader = compose_reader(cursor, overlay);
    let mut dir = ext.directory_at(parent);
    let mut iter = dir.raw_entries(&mut reader).expect("raw directory entries");
    while let Some(entry) = iter.try_next(&mut reader).expect("read raw dir entry") {
        if entry.name_bytes() == name {
            return Some((entry.inode_number(), entry.file_type()));
        }
    }
    None
}

#[test]
fn apply_creat_appends_dir_entry_and_increments_links() {
    let (ext, mut cursor) = fixture_ext();
    let parent = 2;
    let child = 20;
    let name = b"fc-created";
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let before_links = read_links_count_from_overlay(&ext, &mut cursor, &composed, child);

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .creat(parent, child, name)
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);

    let state = apply_pass(
        &ext,
        &mut cursor,
        composed,
        &block_refs,
        BS,
        FC_FIRST,
        &scan,
    )
    .expect("apply");

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.creat, 1);
    assert!(state.plan.warnings.is_empty());
    assert_eq!(
        read_links_count_from_overlay(&ext, &mut cursor, &state.composed_overlay, child),
        before_links + 1
    );
    assert_eq!(
        raw_dir_entry_from_overlay(&ext, &mut cursor, &state.composed_overlay, parent, name),
        Some((child, 1))
    );
    assert!(state.modified_inodes.contains(&parent));
    assert!(state.modified_inodes.contains(&child));
}

#[test]
fn apply_creat_with_htree_parent_maintains_index_without_warning() {
    // A CREAT into an htree-indexed parent (inode 21, /htree_dir)
    // goes through the dx-tree. It does not emit a
    // DirectoryReplayFailed { HtreeNotMaintained } warning.
    let (ext, mut cursor) = fixture_ext();
    let parent = 21;
    let child = 20;
    let name = b"fc-htree-add";
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let before_links = read_links_count_from_overlay(&ext, &mut cursor, &composed, child);

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .creat(parent, child, name)
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);

    let state = apply_pass(
        &ext,
        &mut cursor,
        composed,
        &block_refs,
        BS,
        FC_FIRST,
        &scan,
    )
    .expect("apply");

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.creat, 1);
    assert!(
        state.plan.warnings.is_empty(),
        "htree CREAT must not emit a DirectoryReplayFailed warning"
    );
    assert_eq!(
        read_links_count_from_overlay(&ext, &mut cursor, &state.composed_overlay, child),
        before_links + 1
    );
    assert_eq!(
        raw_dir_entry_from_overlay(&ext, &mut cursor, &state.composed_overlay, parent, name),
        Some((child, 1)),
        "the new dentry must be present in the htree parent"
    );
    assert!(
        state.modified_inodes.contains(&parent),
        "the htree parent is now a modified inode"
    );
    assert!(state.modified_inodes.contains(&child));
}

#[test]
fn apply_unlink_with_htree_parent_maintains_index_without_warning() {
    // An UNLINK from an htree-indexed parent removes the
    // dentry through the dx-tree. file_002.txt is inode 23.
    let (ext, mut cursor) = fixture_ext();
    let parent = 21;
    let child = 23;
    let name = b"file_002.txt";

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .unlink(parent, child, name)
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);

    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let state = apply_pass(
        &ext,
        &mut cursor,
        composed,
        &block_refs,
        BS,
        FC_FIRST,
        &scan,
    )
    .expect("apply");

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.unlink, 1);
    assert!(
        state.plan.warnings.is_empty(),
        "htree UNLINK must not emit a DirectoryReplayFailed warning"
    );
    assert_eq!(
        raw_dir_entry_from_overlay(&ext, &mut cursor, &state.composed_overlay, parent, name),
        None,
        "the unlinked dentry must be gone from the htree parent"
    );
    assert!(state.modified_inodes.contains(&parent));
}

#[test]
fn apply_creat_with_missing_parent_emits_directory_replay_failed_warning_with_parent_inode_missing()
{
    let (ext, mut cursor) = fixture_ext();
    let parent = ext.inodes_count + 1;
    let child = 20;

    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .creat(parent, child, b"fc-missing-parent")
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.creat, 1);
    assert_eq!(
        state.plan.warnings[0].kind,
        FastCommitWarningKind::DirectoryReplayFailed {
            parent_inum: parent,
            reason: DirectoryReplayReason::ParentInodeMissing,
        }
    );
    assert!(!state.modified_inodes.contains(&child));
}

#[test]
fn apply_creat_with_link_count_overflow_rolls_back_tx_and_halts() {
    let (ext, mut cursor) = fixture_ext();
    let child = 20;
    set_links_count_in_image(&ext, &mut cursor, child, u16::MAX);
    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .creat(2, child, b"fc-overflow")
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 0);
    assert!(state.composed_overlay.blocks.is_empty());
    assert!(matches!(
        state.plan.stop.as_ref().map(|s| &s.reason),
        Some(FastCommitStopReason::LinkCountOverflow {
            inum,
            current: u16::MAX,
            delta: 1
        }) if *inum == child
    ));
}

#[test]
fn apply_link_increments_link_count_and_appends_entry() {
    let (ext, mut cursor) = fixture_ext();
    let parent = 2;
    let child = 20;
    let name = b"hello-hardlink";
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let before_links = read_links_count_from_overlay(&ext, &mut cursor, &composed, child);

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .link(parent, child, name)
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);

    let state = apply_pass(
        &ext,
        &mut cursor,
        composed,
        &block_refs,
        BS,
        FC_FIRST,
        &scan,
    )
    .expect("apply");

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.link, 1);
    assert_eq!(
        read_links_count_from_overlay(&ext, &mut cursor, &state.composed_overlay, child),
        before_links + 1
    );
    assert_eq!(
        raw_dir_entry_from_overlay(&ext, &mut cursor, &state.composed_overlay, parent, name),
        Some((child, 1))
    );
}

#[test]
fn apply_unlink_removes_entry_and_decrements_links() {
    let (ext, mut cursor) = fixture_ext();
    let parent = 2;
    let child = 20;
    let name = b"hello.txt";
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let before_links = read_links_count_from_overlay(&ext, &mut cursor, &composed, child);

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .unlink(parent, child, name)
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);

    let state = apply_pass(
        &ext,
        &mut cursor,
        composed,
        &block_refs,
        BS,
        FC_FIRST,
        &scan,
    )
    .expect("apply");

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.unlink, 1);
    assert_eq!(
        read_links_count_from_overlay(&ext, &mut cursor, &state.composed_overlay, child),
        before_links - 1
    );
    assert_eq!(
        raw_dir_entry_from_overlay(&ext, &mut cursor, &state.composed_overlay, parent, name),
        None
    );
    assert!(state.modified_inodes.contains(&parent));
    assert!(state.modified_inodes.contains(&child));
}

#[test]
fn apply_unlink_with_target_missing_emits_unlink_target_missing_warning() {
    let (ext, mut cursor) = fixture_ext();
    let child = 20;
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let before_links = read_links_count_from_overlay(&ext, &mut cursor, &composed, child);

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .unlink(2, child, b"missing-link")
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);

    let state = apply_pass(
        &ext,
        &mut cursor,
        composed,
        &block_refs,
        BS,
        FC_FIRST,
        &scan,
    )
    .expect("apply");

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.unlink, 1);
    assert_eq!(
        state.plan.warnings[0].kind,
        FastCommitWarningKind::UnlinkTargetMissing {
            parent_inum: 2,
            child_inum: child,
        }
    );
    assert_eq!(
        read_links_count_from_overlay(&ext, &mut cursor, &state.composed_overlay, child),
        before_links
    );
    assert!(!state.modified_inodes.contains(&child));
}

#[test]
fn apply_unlink_with_target_missing_prunes_net_neutral_inode_scratch() {
    let (ext, mut cursor) = fixture_ext();
    let child = 20;
    let inode_block = inode_table_block(&ext, child);

    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .unlink(2, child, b"missing-link")
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.unlink, 1);
    assert_eq!(
        state.plan.warnings[0].kind,
        FastCommitWarningKind::UnlinkTargetMissing {
            parent_inum: 2,
            child_inum: child,
        }
    );
    assert!(
        !state.composed_overlay.blocks.contains_key(&inode_block),
        "net-neutral rollback must not emit the inode-table scratch block"
    );
}

#[test]
fn apply_creat_uses_child_mode_from_in_flight_inode_scratch_for_file_type() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let child = 20;
    let name = b"fc-symlink-type";
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &composed, child);
    set_inode_mode(&mut raw, 0xA000 | 0o777);

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .inode(child, &raw)
        .creat(2, child, name)
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);
    let state = apply_pass(
        &ext,
        &mut cursor,
        composed,
        &block_refs,
        BS,
        FC_FIRST,
        &scan,
    )
    .expect("apply");

    assert_eq!(
        raw_dir_entry_from_overlay(&ext, &mut cursor, &state.composed_overlay, 2, name),
        Some((child, 7))
    );
    assert_eq!(state.plan.tag_counts.creat, 1);
}

#[test]
fn apply_creat_parent_precheck_observes_in_flight_inode_scratch_mode() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let parent = 2;
    let child = 20;
    let name = b"fc-parent-now-file";
    let before_links = read_links_count_from_overlay(&ext, &mut cursor, &composed, child);
    let mut raw_parent = raw_inode_from_overlay(&ext, &mut cursor, &composed, parent);
    set_inode_mode(&mut raw_parent, 0x8000 | 0o644);

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .inode(parent, &raw_parent)
        .creat(parent, child, name)
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);
    let state = apply_pass(
        &ext,
        &mut cursor,
        composed,
        &block_refs,
        BS,
        FC_FIRST,
        &scan,
    )
    .expect("apply");

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.inode, 1);
    assert_eq!(state.plan.tag_counts.creat, 1);
    assert_eq!(
        state.plan.warnings[0].kind,
        FastCommitWarningKind::DirectoryReplayFailed {
            parent_inum: parent,
            reason: DirectoryReplayReason::ParentNotADirectory,
        }
    );
    assert_eq!(
        read_links_count_from_overlay(&ext, &mut cursor, &state.composed_overlay, child),
        before_links
    );
    assert!(!state.modified_inodes.contains(&child));
}

#[test]
fn apply_unlink_with_link_count_underflow_rolls_back_tx_and_halts() {
    let (ext, mut cursor) = fixture_ext();
    let child = 20;
    set_links_count_in_image(&ext, &mut cursor, child, 0);
    let state = apply_single_tx(
        &ext,
        &mut cursor,
        FcTxBuilder::new(TID)
            .head(0)
            .unlink(2, child, b"hello.txt")
            .build(),
    );

    assert_eq!(state.plan.transactions_replayed, 0);
    assert!(state.composed_overlay.blocks.is_empty());
    assert!(matches!(
        state.plan.stop.as_ref().map(|s| &s.reason),
        Some(FastCommitStopReason::LinkCountOverflow {
            inum,
            current: 0,
            delta: -1
        }) if *inum == child
    ));
}
