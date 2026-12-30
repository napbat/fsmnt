//! `INODE` records: raw inode writes and malformed records.

use super::*;
use crate::journal::fast_commit::tlv::FC_TAG_INODE;

fn split_tx_across_blocks(tx: &[u8], block_size: usize) -> Vec<Vec<u8>> {
    tx.chunks(block_size).map(<[u8]>::to_vec).collect()
}

#[test]
fn apply_inode_record_overwrites_inode_bytes() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 2;
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &composed, inum);
    raw[0] ^= 0xFF;
    raw[1] ^= 0x0F;
    raw[40..48].copy_from_slice(b"fcinode!");

    let tx = FcTxBuilder::new(TID).head(0).inode(inum, &raw).build();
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
    let after = raw_inode_from_overlay(&ext, &mut cursor, &state.composed_overlay, inum);

    assert_eq!(&after[0..2], &raw[0..2]);
    assert_eq!(&after[40..48], b"fcinode!");
    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.inode, 1);
    assert_eq!(state.plan.inodes_modified, 1);
    assert!(state.modified_inodes.contains(&inum));
}

#[test]
fn apply_inode_record_preserves_tail_bytes_when_record_is_128_and_inode_size_is_256() {
    let (ext, mut cursor) = fixture_ext();
    assert_eq!(ext.inode_size(), 256);
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 2;
    let before = raw_inode_from_overlay(&ext, &mut cursor, &composed, inum);
    let mut raw = before[..128].to_vec();
    raw[0] ^= 0xFF;
    raw[40..48].copy_from_slice(b"prefix!!");

    let tx = FcTxBuilder::new(TID).head(0).inode(inum, &raw).build();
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
    let after = raw_inode_from_overlay(&ext, &mut cursor, &state.composed_overlay, inum);

    assert_eq!(&after[0..1], &raw[0..1]);
    assert_eq!(&after[40..48], b"prefix!!");
    assert_eq!(&after[128..130], &before[128..130]);
    assert_eq!(&after[132..], &before[132..]);
}

#[test]
fn apply_inode_record_with_oor_inum_emits_warning_and_continues() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let oor_inum = ext.inodes_count + 1;

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .inode(oor_inum, &[0xA5; 128])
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
    assert_eq!(state.plan.warnings.len(), 1);
    assert_eq!(state.plan.warnings[0].current_tid, Some(TID));
    assert_eq!(
        state.plan.warnings[0].kind,
        FastCommitWarningKind::InodeOutOfRange { inum: oor_inum }
    );
    assert!(state.modified_inodes.is_empty());
}

#[test]
fn apply_inode_record_with_invalid_length_emits_malformed_record_stop() {
    let (ext, mut cursor) = fixture_ext();
    assert_eq!(ext.inode_size(), 256);
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);

    let tx = FcTxBuilder::new(TID).head(0).inode(2, &[0xCC; 512]).build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);
    assert!(scan.stop.is_none());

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

    assert_eq!(state.plan.transactions_replayed, 0);
    assert!(state.composed_overlay.blocks.is_empty());
    assert!(matches!(
        state.plan.stop.as_ref().map(|s| &s.reason),
        Some(FastCommitStopReason::MalformedRecord {
            tag: FC_TAG_INODE,
            fc_len: 516,
            reason: "inode raw_inode length out of [128, s_inode_size]",
        })
    ));
}

#[test]
fn apply_inode_record_crossing_block_boundary_commits() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 2;
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &composed, inum);
    raw[0] ^= 0xFF;
    raw[40..48].copy_from_slice(b"crossing");

    let tx = FcTxBuilder::new(TID).head(0).inode(inum, &raw).build();
    let blocks = split_tx_across_blocks(&tx, 80);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, 80, FC_FIRST, TID);
    assert!(scan.stop.is_none());

    let state = apply_pass(
        &ext,
        &mut cursor,
        composed,
        &block_refs,
        80,
        FC_FIRST,
        &scan,
    )
    .expect("apply");
    let after = raw_inode_from_overlay(&ext, &mut cursor, &state.composed_overlay, inum);

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.tag_counts.inode, 1);
    assert_eq!(&after[0..1], &raw[0..1]);
    assert_eq!(&after[40..48], b"crossing");
}

#[test]
fn apply_inode_record_with_oor_inum_and_invalid_length_stops_malformed() {
    let (ext, mut cursor) = fixture_ext();
    assert_eq!(ext.inode_size(), 256);
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);
    let oor_inum = ext.inodes_count + 1;

    let tx = FcTxBuilder::new(TID)
        .head(0)
        .inode(oor_inum, &[0xDD; 512])
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);
    assert!(scan.stop.is_none());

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

    assert_eq!(state.plan.transactions_replayed, 0);
    assert!(state.plan.warnings.is_empty());
    assert!(matches!(
        state.plan.stop.as_ref().map(|s| &s.reason),
        Some(FastCommitStopReason::MalformedRecord {
            tag: FC_TAG_INODE,
            fc_len: 516,
            reason: "inode raw_inode length out of [128, s_inode_size]",
        })
    ));
}
