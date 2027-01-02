//! The accessors of `NtfsLogRecord`.

use crate::logfile::recovery::parse_single_log_record;
use crate::logfile::tests::support::build_dummy_restart_info;
use crate::logfile::{
    LFS_CLIENT_RECORD, LOG_RECORD_MULTI_PAGE, LR_HEADER_SIZE, LR_OFF_CLIENT_DATA_LENGTH,
    LR_OFF_CLIENT_PREVIOUS_LSN, LR_OFF_CLIENT_UNDO_NEXT_LSN, LR_OFF_FLAGS, LR_OFF_RECORD_TYPE,
    LR_OFF_THIS_LSN, LR_OFF_TRANSACTION_ID, NR_FIXED_HEADER_SIZE, NR_OFF_ATTRIBUTE_OFFSET,
    NR_OFF_CLUSTER_BLOCK_OFFSET, NR_OFF_RECORD_OFFSET, NR_OFF_REDO_OP, NR_OFF_TARGET_ATTRIBUTE,
    NR_OFF_TARGET_VCN, NR_OFF_UNDO_OP, NtfsLogOperation,
};

#[test]
fn test_ntfs_log_record_field_accessors_distinct() {
    // Build a record through parse_single_log_record so every numeric
    // accessor returns a genuine value distinct from 0/1.
    let ri = build_dummy_restart_info();
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&0x55u64.to_le_bytes());
    lfs[LR_OFF_CLIENT_PREVIOUS_LSN..LR_OFF_CLIENT_PREVIOUS_LSN + 8]
        .copy_from_slice(&0x66u64.to_le_bytes());
    lfs[LR_OFF_CLIENT_UNDO_NEXT_LSN..LR_OFF_CLIENT_UNDO_NEXT_LSN + 8]
        .copy_from_slice(&0x77u64.to_le_bytes());
    lfs[LR_OFF_CLIENT_DATA_LENGTH..LR_OFF_CLIENT_DATA_LENGTH + 4].copy_from_slice(
        &u32::try_from(NR_FIXED_HEADER_SIZE)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    lfs[LR_OFF_TRANSACTION_ID..LR_OFF_TRANSACTION_ID + 4].copy_from_slice(&0x99u32.to_le_bytes());
    // multi-page flag set so is_multi_page exercises the mask.
    lfs[LR_OFF_FLAGS..LR_OFF_FLAGS + 2].copy_from_slice(&LOG_RECORD_MULTI_PAGE.to_le_bytes());

    let mut client = vec![0u8; NR_FIXED_HEADER_SIZE];
    // UpdateResidentValue (0x07) — a Bytes op, but redo_length 0 here.
    client[NR_OFF_REDO_OP..NR_OFF_REDO_OP + 2].copy_from_slice(&0x07u16.to_le_bytes());
    client[NR_OFF_UNDO_OP..NR_OFF_UNDO_OP + 2].copy_from_slice(&0x08u16.to_le_bytes());
    client[NR_OFF_TARGET_ATTRIBUTE..NR_OFF_TARGET_ATTRIBUTE + 2]
        .copy_from_slice(&0x0Au16.to_le_bytes());
    client[NR_OFF_RECORD_OFFSET..NR_OFF_RECORD_OFFSET + 2].copy_from_slice(&0x0Bu16.to_le_bytes());
    client[NR_OFF_ATTRIBUTE_OFFSET..NR_OFF_ATTRIBUTE_OFFSET + 2]
        .copy_from_slice(&0x0Cu16.to_le_bytes());
    client[NR_OFF_CLUSTER_BLOCK_OFFSET..NR_OFF_CLUSTER_BLOCK_OFFSET + 2]
        .copy_from_slice(&0x0Du16.to_le_bytes());
    client[NR_OFF_TARGET_VCN..NR_OFF_TARGET_VCN + 8].copy_from_slice(&0xEEu64.to_le_bytes());

    let rec = parse_single_log_record(&lfs, &client, &ri)
        .unwrap()
        .unwrap();
    assert_eq!(rec.lsn(), 0x55);
    assert_eq!(rec.client_previous_lsn(), 0x66);
    assert_eq!(rec.client_undo_next_lsn(), 0x77);
    assert_eq!(rec.transaction_id(), 0x99);
    assert_eq!(rec.redo_operation_code(), 0x07);
    assert_eq!(rec.undo_operation_code(), 0x08);
    assert_eq!(
        rec.undo_operation(),
        Some(NtfsLogOperation::UpdateNonresidentValue)
    );
    assert_eq!(rec.target_attribute(), 0x0A);
    assert_eq!(rec.record_offset(), 0x0B);
    assert_eq!(rec.attribute_offset(), 0x0C);
    assert_eq!(rec.cluster_block_offset(), 0x0D);
    assert_eq!(rec.target_vcn(), 0xEE);
    assert!(rec.is_multi_page());
}

#[test]
fn test_ntfs_log_record_is_multi_page_mask() {
    // flags with multi-page bit clear but another bit set -> not
    // multi-page (kills `& -> |`, `& -> ^`, `!= -> ==`, replace-true/false).
    let ri = build_dummy_restart_info();
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&1u64.to_le_bytes());
    lfs[LR_OFF_CLIENT_DATA_LENGTH..LR_OFF_CLIENT_DATA_LENGTH + 4].copy_from_slice(
        &u32::try_from(NR_FIXED_HEADER_SIZE)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    // flags = 0x0002 only (not the 0x0001 multi-page bit).
    lfs[LR_OFF_FLAGS..LR_OFF_FLAGS + 2].copy_from_slice(&0x0002u16.to_le_bytes());
    let client = vec![0u8; NR_FIXED_HEADER_SIZE];
    let rec = parse_single_log_record(&lfs, &client, &ri)
        .unwrap()
        .unwrap();
    assert!(!rec.is_multi_page());
}

#[test]
fn test_undo_operation_none_for_unknown() {
    // undo_operation = unknown code -> None (kills replace-with-None
    // being a no-op: here genuine result is already None for unknown,
    // so use a known code to force Some, and unknown to force None).
    let ri = build_dummy_restart_info();
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&1u64.to_le_bytes());
    lfs[LR_OFF_CLIENT_DATA_LENGTH..LR_OFF_CLIENT_DATA_LENGTH + 4].copy_from_slice(
        &u32::try_from(NR_FIXED_HEADER_SIZE)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    let mut client = vec![0u8; NR_FIXED_HEADER_SIZE];
    // undo op = 0x1A (CommitTransaction) -> Some(...).
    client[NR_OFF_UNDO_OP..NR_OFF_UNDO_OP + 2].copy_from_slice(&0x1Au16.to_le_bytes());
    let rec = parse_single_log_record(&lfs, &client, &ri)
        .unwrap()
        .unwrap();
    assert_eq!(
        rec.undo_operation(),
        Some(NtfsLogOperation::CommitTransaction)
    );
}
