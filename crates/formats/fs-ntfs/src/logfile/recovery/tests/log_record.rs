//! One log record.

use crate::logfile::recovery::parse_single_log_record;
use crate::logfile::tests::support::build_dummy_restart_info;
use crate::logfile::{
    LFS_CLIENT_RECORD, LFS_CLIENT_RESTART, LR_HEADER_SIZE, LR_OFF_CLIENT_DATA_LENGTH,
    LR_OFF_RECORD_TYPE, LR_OFF_THIS_LSN, LogRecordType, NR_FIXED_HEADER_SIZE,
    NR_OFF_LCNS_TO_FOLLOW, NR_OFF_REDO_LENGTH, NR_OFF_REDO_OFFSET, NR_OFF_REDO_OP,
    NR_OFF_UNDO_LENGTH, NR_OFF_UNDO_OFFSET, NR_OFF_UNDO_OP, NtfsLogOperationData,
};

#[test]
fn test_parse_single_log_record_header_size_boundary() {
    // lfs_header shorter than LR_HEADER_SIZE -> None. `< -> ==/<=/>`
    // flips: exactly LR_HEADER_SIZE must be accepted (here we pass a
    // full client restart so it returns Some without client data).
    let ri = build_dummy_restart_info();
    let short = vec![0u8; LR_HEADER_SIZE - 1];
    assert!(parse_single_log_record(&short, &[], &ri).unwrap().is_none());

    // Exactly LR_HEADER_SIZE + ClientRestart record_type -> Some.
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&42u64.to_le_bytes());
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RESTART.to_le_bytes());
    let rec = parse_single_log_record(&lfs, &[1, 2, 3], &ri)
        .unwrap()
        .unwrap();
    assert_eq!(rec.lsn(), 42);
    assert_eq!(rec.record_type(), LogRecordType::ClientRestart);
    // ClientRestart wraps client_data as Raw.
    assert!(matches!(rec.redo_data(), NtfsLogOperationData::Raw { .. }));
}

#[test]
fn test_parse_single_log_record_type_arms() {
    // record_type_raw == LFS_CLIENT_RECORD vs LFS_CLIENT_RESTART vs
    // unknown. Deleting either arm or flipping `==` changes the result.
    let ri = build_dummy_restart_info();
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&1u64.to_le_bytes());
    lfs[LR_OFF_CLIENT_DATA_LENGTH..LR_OFF_CLIENT_DATA_LENGTH + 4].copy_from_slice(
        &u32::try_from(NR_FIXED_HEADER_SIZE)
            .expect("test value fits u32")
            .to_le_bytes(),
    );

    // ClientRecord (0x01)
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    let client = vec![0u8; NR_FIXED_HEADER_SIZE];
    let rec = parse_single_log_record(&lfs, &client, &ri)
        .unwrap()
        .unwrap();
    assert_eq!(rec.record_type(), LogRecordType::ClientRecord);

    // Unknown record type -> None.
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4].copy_from_slice(&99u32.to_le_bytes());
    assert!(
        parse_single_log_record(&lfs, &client, &ri)
            .unwrap()
            .is_none()
    );
}

#[test]
fn test_parse_single_log_record_client_data_min() {
    // client_data.len() < NR_FIXED_HEADER_SIZE -> None for a
    // ClientRecord. Exactly NR_FIXED_HEADER_SIZE -> Some.
    let ri = build_dummy_restart_info();
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&1u64.to_le_bytes());
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    let short = vec![0u8; NR_FIXED_HEADER_SIZE - 1];
    assert!(
        parse_single_log_record(&lfs, &short, &ri)
            .unwrap()
            .is_none()
    );
    let exact = vec![0u8; NR_FIXED_HEADER_SIZE];
    assert!(
        parse_single_log_record(&lfs, &exact, &ri)
            .unwrap()
            .is_some()
    );
}

#[test]
fn test_parse_single_log_record_redo_undo_payload_offsets() {
    // Drive both redo and undo payload extraction so the
    // data_start = NR_FIXED_HEADER_SIZE + lcns_to_follow*8 and the
    // start/end (`+`, `<=`) arithmetic is exercised with distinct,
    // verifiable payload bytes.
    let ri = build_dummy_restart_info();
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&1u64.to_le_bytes());
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());

    // redo = UpdateResidentValue (Bytes), undo = HotFix (Bytes).
    // lcns_to_follow = 1 -> data_start = NR_FIXED_HEADER_SIZE + 8.
    let lcns = 1usize;
    let redo = b"REDO!!";
    let undo = b"UNDO";
    let data_start = NR_FIXED_HEADER_SIZE + lcns * 8;
    let redo_off = 0usize;
    let undo_off = redo.len();
    let mut client = vec![0u8; data_start + redo.len() + undo.len()];
    client[NR_OFF_REDO_OP..NR_OFF_REDO_OP + 2].copy_from_slice(&0x07u16.to_le_bytes());
    client[NR_OFF_UNDO_OP..NR_OFF_UNDO_OP + 2].copy_from_slice(&0x17u16.to_le_bytes());
    client[NR_OFF_REDO_OFFSET..NR_OFF_REDO_OFFSET + 2].copy_from_slice(
        &u16::try_from(redo_off)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    client[NR_OFF_REDO_LENGTH..NR_OFF_REDO_LENGTH + 2].copy_from_slice(
        &u16::try_from(redo.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    client[NR_OFF_UNDO_OFFSET..NR_OFF_UNDO_OFFSET + 2].copy_from_slice(
        &u16::try_from(undo_off)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    client[NR_OFF_UNDO_LENGTH..NR_OFF_UNDO_LENGTH + 2].copy_from_slice(
        &u16::try_from(undo.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    client[NR_OFF_LCNS_TO_FOLLOW..NR_OFF_LCNS_TO_FOLLOW + 2].copy_from_slice(
        &u16::try_from(lcns)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    client[data_start + redo_off..data_start + redo_off + redo.len()].copy_from_slice(redo);
    client[data_start + undo_off..data_start + undo_off + undo.len()].copy_from_slice(undo);

    let rec = parse_single_log_record(&lfs, &client, &ri)
        .unwrap()
        .unwrap();
    assert_eq!(rec.redo_data().bytes(), Some(&redo[..]));
    assert_eq!(rec.undo_data().bytes(), Some(&undo[..]));
}

#[test]
fn test_parse_single_log_record_payload_overrun_is_empty() {
    // redo_length set so start+redo_length > client_data.len() ->
    // redo_data Empty (kills `<= -> >` and the `+` arithmetic).
    let ri = build_dummy_restart_info();
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&1u64.to_le_bytes());
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    let mut client = vec![0u8; NR_FIXED_HEADER_SIZE];
    client[NR_OFF_REDO_OP..NR_OFF_REDO_OP + 2].copy_from_slice(&0x07u16.to_le_bytes());
    // redo_length huge but no payload bytes present.
    client[NR_OFF_REDO_LENGTH..NR_OFF_REDO_LENGTH + 2].copy_from_slice(&100u16.to_le_bytes());
    let rec = parse_single_log_record(&lfs, &client, &ri)
        .unwrap()
        .unwrap();
    assert!(matches!(rec.redo_data(), NtfsLogOperationData::Empty));
}

#[test]
fn test_parse_single_log_record_redo_offset_nonzero() {
    // redo_offset > 0 so `start = data_start + redo_offset` (the `+`)
    // is pinned; a `-` would read the wrong bytes. Also redo_length 0
    // for undo so the `> 0` path is exercised: undo Empty.
    let ri = build_dummy_restart_info();
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&1u64.to_le_bytes());
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());

    // No LCNs. redo at offset 3 in the data area, length 4.
    let redo_off = 3usize;
    let redo = b"WXYZ";
    let data_start = NR_FIXED_HEADER_SIZE; // lcns 0
    let mut client = vec![0u8; data_start + redo_off + redo.len()];
    client[NR_OFF_REDO_OP..NR_OFF_REDO_OP + 2].copy_from_slice(&0x07u16.to_le_bytes());
    client[NR_OFF_REDO_OFFSET..NR_OFF_REDO_OFFSET + 2].copy_from_slice(
        &u16::try_from(redo_off)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    client[NR_OFF_REDO_LENGTH..NR_OFF_REDO_LENGTH + 2].copy_from_slice(
        &u16::try_from(redo.len())
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    // undo_length stays 0 -> undo Empty.
    client[data_start + redo_off..data_start + redo_off + redo.len()].copy_from_slice(redo);

    let rec = parse_single_log_record(&lfs, &client, &ri)
        .unwrap()
        .unwrap();
    assert_eq!(rec.redo_data().bytes(), Some(&redo[..]));
    assert!(matches!(rec.undo_data(), NtfsLogOperationData::Empty));
}

#[test]
fn test_parse_single_log_record_redo_length_zero_is_empty() {
    // redo_length == 0 -> Empty (kills `> -> >=`). Use a UNIT
    // redo op (CommitTransaction 0x1A): genuine path => Empty, but a
    // `>=` flip would call parse_operation_data with an empty slice =>
    // Unit, which is observably different.
    let ri = build_dummy_restart_info();
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&1u64.to_le_bytes());
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    let mut client = vec![0u8; NR_FIXED_HEADER_SIZE];
    client[NR_OFF_REDO_OP..NR_OFF_REDO_OP + 2].copy_from_slice(&0x1Au16.to_le_bytes());
    // redo_length = 0 (default).
    let rec = parse_single_log_record(&lfs, &client, &ri)
        .unwrap()
        .unwrap();
    assert!(matches!(rec.redo_data(), NtfsLogOperationData::Empty));

    // undo_length == 0 with unit undo op -> Empty (kills `>=`).
    let mut client = vec![0u8; NR_FIXED_HEADER_SIZE];
    client[NR_OFF_UNDO_OP..NR_OFF_UNDO_OP + 2].copy_from_slice(&0x1Au16.to_le_bytes());
    let rec = parse_single_log_record(&lfs, &client, &ri)
        .unwrap()
        .unwrap();
    assert!(matches!(rec.undo_data(), NtfsLogOperationData::Empty));
}
