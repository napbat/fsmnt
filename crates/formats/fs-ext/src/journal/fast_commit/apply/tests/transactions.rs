//! Transaction counts and scan stops.

use super::*;

#[test]
fn apply_head_tail_only_increments_transactions_replayed() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);

    let tx = FcTxBuilder::new(TID).head(0).build();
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

    assert_eq!(state.plan.transactions_replayed, 1);
    assert_eq!(state.plan.last_committed_tid, Some(TID));
    assert!(state.plan.stop.is_none());
    assert!(state.modified_inodes.is_empty());
    assert!(state.composed_overlay.blocks.is_empty());
}

#[test]
fn apply_pass_propagates_scan_stop_after_committing_prior_txs() {
    let (ext, mut cursor) = fixture_ext();
    let composed = classic_overlay_for_fixture(&ext, &mut cursor);

    let tx1 = FcTxBuilder::new(TID).head(0).build();
    let tx2 = FcTxBuilder::new(TID).head(0).build();
    let tx3 = FcTxBuilder::new(TID).head(0).build_with_bad_crc();
    let blocks = fc_region(alloc::vec![tx1, tx2, tx3], 8, BS);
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

    assert_eq!(state.plan.transactions_replayed, 2);
    assert!(matches!(
        state.plan.stop.as_ref().map(|s| &s.reason),
        Some(FastCommitStopReason::TailChecksumInvalid { .. }),
    ));
}
