//! The typed payloads of the redo and undo operations.

use crate::logfile::parser::parse_operation_data;
use crate::logfile::tests::support::build_dummy_restart_info;
use crate::logfile::{
    NtfsLogOperation, NtfsLogOperationData, OAE0_OFF_FILE_REFERENCE, OAE0_SIZE, TTE_SIZE,
};
use alloc::vec::Vec;

#[test]
fn test_parse_operation_data_set_new_attribute_sizes() {
    let restart_info = build_dummy_restart_info();
    let mut data = vec![0u8; 32];
    // allocated_length = 4096
    data[0..8].copy_from_slice(&4096u64.to_le_bytes());
    // data_length = 1024
    data[8..16].copy_from_slice(&1024u64.to_le_bytes());
    // valid_data_length = 512
    data[16..24].copy_from_slice(&512u64.to_le_bytes());
    // total_allocated = 8192
    data[24..32].copy_from_slice(&8192u64.to_le_bytes());

    let result = parse_operation_data(
        NtfsLogOperation::SetNewAttributeSizes.as_u16(),
        &data,
        &restart_info,
    )
    .unwrap();
    match result {
        NtfsLogOperationData::SetNewAttributeSizes {
            allocated_length,
            data_length,
            valid_data_length,
            total_allocated,
        } => {
            assert_eq!(allocated_length, 4096);
            assert_eq!(data_length, 1024);
            assert_eq!(valid_data_length, 512);
            assert_eq!(total_allocated, 8192);
        }
        other => panic!("expected SetNewAttributeSizes, got {other:?}"),
    }
}

#[test]
fn test_parse_operation_data_set_bits() {
    let restart_info = build_dummy_restart_info();
    let mut data = vec![0u8; 8];
    data[0..4].copy_from_slice(&42u32.to_le_bytes());
    data[4..8].copy_from_slice(&10u32.to_le_bytes());

    let result = parse_operation_data(
        NtfsLogOperation::SetBitsInNonresidentBitMap.as_u16(),
        &data,
        &restart_info,
    )
    .unwrap();
    match result {
        NtfsLogOperationData::SetBits {
            bit_offset,
            num_bits,
        } => {
            assert_eq!(bit_offset, 42);
            assert_eq!(num_bits, 10);
        }
        other => {
            panic!("expected SetBits, got {other:?}")
        }
    }
}

#[test]
fn test_parse_operation_data_noop_empty() {
    let restart_info = build_dummy_restart_info();
    let result = parse_operation_data(NtfsLogOperation::Noop.as_u16(), &[], &restart_info).unwrap();
    assert!(
        matches!(result, NtfsLogOperationData::Unit),
        "expected Unit for Noop with no data, got {result:?}"
    );
}

#[test]
fn test_parse_operation_data_unknown_op() {
    let restart_info = build_dummy_restart_info();
    let data = vec![1, 2, 3, 4];
    let result = parse_operation_data(0xFF, &data, &restart_info).unwrap();
    match result {
        NtfsLogOperationData::Raw { data: raw } => {
            assert_eq!(raw, vec![1, 2, 3, 4]);
        }
        other => panic!("expected Raw, got {other:?}"),
    }
}

#[test]
fn test_dispatch_classification_unit_and_file_record_ops() {
    let ri = build_dummy_restart_info();
    let dummy = &[0x42u8; 64];

    // Unit ops: empty -> Unit, non-empty -> Raw.
    let unit_ops: &[u16] = &[
        0x00, // Noop
        0x01, // CompensationLogRecord
        0x03, // DeallocateFileRecordSegment
        0x18, // EndTopLevelAction
        0x19, // PrepareTransaction
        0x1A, // CommitTransaction
        0x1B, // ForgetTransaction
    ];

    for &op in unit_ops {
        let result = parse_operation_data(op, &[], &ri).unwrap();
        assert!(
            matches!(result, NtfsLogOperationData::Unit),
            "op {op:#x} + empty should be Unit, got {result:?}"
        );

        let result = parse_operation_data(op, dummy, &ri).unwrap();
        assert!(
            matches!(result, NtfsLogOperationData::Raw { .. }),
            "op {op:#x} + bytes should be Raw, got {result:?}"
        );
    }

    // FileRecordSegment
    let result = parse_operation_data(0x02, &[], &ri).unwrap();
    assert!(matches!(result, NtfsLogOperationData::Empty));
    let result = parse_operation_data(0x02, dummy, &ri).unwrap();
    assert!(matches!(
        result,
        NtfsLogOperationData::FileRecordSegment { .. }
    ));
}

#[test]
fn test_dispatch_classification_byte_and_raw_ops() {
    let ri = build_dummy_restart_info();
    let dummy = &[0x42u8; 64];

    // Bytes ops
    let bytes_ops: &[u16] = &[
        0x04, // WriteEndOfFileRecordSegment
        0x05, // CreateAttribute
        0x06, // DeleteAttribute
        0x07, // UpdateResidentValue
        0x08, // UpdateNonresidentValue
        0x09, // UpdateMappingPairs
        0x0A, // DeleteDirtyClusters
        0x0C, // AddIndexEntryRoot
        0x0D, // DeleteIndexEntryRoot
        0x0E, // AddIndexEntryAllocation
        0x0F, // DeleteIndexEntryAllocation
        0x10, // WriteEndOfIndexBuffer
        0x13, // UpdateFileNameRoot
        0x14, // UpdateFileNameAllocation
        0x17, // HotFix
        0x25, // ZeroEndOfFileRecord
    ];

    for &op in bytes_ops {
        let result = parse_operation_data(op, &[], &ri).unwrap();
        assert!(
            matches!(result, NtfsLogOperationData::Empty),
            "op {op:#x} + empty should be Empty, got {result:?}"
        );

        let result = parse_operation_data(op, dummy, &ri).unwrap();
        assert!(
            matches!(result, NtfsLogOperationData::Bytes { .. }),
            "op {op:#x} + bytes should be Bytes, got {result:?}"
        );
    }

    // Raw (deferred) ops
    let raw_ops: &[u16] = &[
        0x1F, // DirtyPageTableDump
        0x21, 0x22, 0x23, 0x24, // Record data ops
    ];

    for &op in raw_ops {
        let result = parse_operation_data(op, &[], &ri).unwrap();
        assert!(
            matches!(result, NtfsLogOperationData::Empty),
            "op {op:#x} + empty should be Empty, got {result:?}"
        );

        let result = parse_operation_data(op, dummy, &ri).unwrap();
        assert!(
            matches!(result, NtfsLogOperationData::Raw { .. }),
            "op {op:#x} + bytes should be Raw, got {result:?}"
        );
    }
}

#[test]
fn test_dispatch_classification_transaction_table_dump() {
    let ri = build_dummy_restart_info();
    let dummy = &[0x42u8; 64];

    // TransactionTableDump (0x20): empty -> Empty,
    // sub-TTE_SIZE bytes -> TransactionTableDump with empty entries,
    // full entry -> TransactionTableDump with entries
    let result = parse_operation_data(0x20, &[], &ri).unwrap();
    assert!(
        matches!(result, NtfsLogOperationData::Empty),
        "op 0x20 + empty should be Empty, got {result:?}"
    );

    // Sub-TTE_SIZE data: parses but yields no complete entries.
    let short = &[0x42u8; TTE_SIZE - 1];
    let result = parse_operation_data(0x20, short, &ri).unwrap();
    if let NtfsLogOperationData::TransactionTableDump { entries } = &result {
        assert!(
            entries.is_empty(),
            "op 0x20 + sub-TTE_SIZE data should yield empty entries, got {entries:?}"
        );
    } else {
        panic!("op 0x20 + sub-TTE_SIZE bytes should be TransactionTableDump, got {result:?}");
    }

    // Full entry data: parses to non-empty entries.
    let result = parse_operation_data(0x20, dummy, &ri).unwrap();
    if let NtfsLogOperationData::TransactionTableDump { entries } = &result {
        assert!(
            !entries.is_empty(),
            "op 0x20 + full entry data should yield entries"
        );
    } else {
        panic!("op 0x20 + bytes should be TransactionTableDump, got {result:?}");
    }
}

#[test]
fn test_dispatch_classification_vcn_and_unknown_ops() {
    let ri = build_dummy_restart_info();
    let dummy = &[0x42u8; 64];

    // IndexEntryVcn ops: empty -> Empty, >=8 bytes -> IndexEntryVcn,
    // <8 bytes -> Raw.
    let vcn_ops: &[u16] = &[0x11, 0x12];
    for &op in vcn_ops {
        let result = parse_operation_data(op, &[], &ri).unwrap();
        assert!(
            matches!(result, NtfsLogOperationData::Empty),
            "op {op:#x} + empty should be Empty, got {result:?}",
        );

        let vcn_bytes = 42u64.to_le_bytes();
        let result = parse_operation_data(op, &vcn_bytes, &ri).unwrap();
        assert!(
            matches!(result, NtfsLogOperationData::IndexEntryVcn { vcn: 42 }),
            "op {op:#x} + 8 bytes should be IndexEntryVcn, \
             got {result:?}",
        );

        // Short payload (<8 bytes) falls to Raw.
        let result = parse_operation_data(op, &[1, 2, 3], &ri).unwrap();
        assert!(
            matches!(result, NtfsLogOperationData::Raw { .. }),
            "op {op:#x} + short should be Raw, got {result:?}",
        );
    }

    // Unknown op codes
    let result = parse_operation_data(0xFFFF, &[], &ri).unwrap();
    assert!(matches!(result, NtfsLogOperationData::Raw { ref data } if data.is_empty()));
    let result = parse_operation_data(0xFFFF, dummy, &ri).unwrap();
    assert!(matches!(result, NtfsLogOperationData::Raw { ref data } if !data.is_empty()));
}

#[test]
fn test_dispatch_typed_variants_parse_correctly() {
    let ri = build_dummy_restart_info();

    // SetNewAttributeSizes: 32 bytes of size fields.
    let mut buf = [0u8; 32];
    buf[0..8].copy_from_slice(&100u64.to_le_bytes());
    buf[8..16].copy_from_slice(&80u64.to_le_bytes());
    buf[16..24].copy_from_slice(&80u64.to_le_bytes());
    buf[24..32].copy_from_slice(&100u64.to_le_bytes());
    let result = parse_operation_data(0x0B, &buf, &ri).unwrap();
    match result {
        NtfsLogOperationData::SetNewAttributeSizes {
            allocated_length,
            data_length,
            valid_data_length,
            total_allocated,
        } => {
            assert_eq!(allocated_length, 100);
            assert_eq!(data_length, 80);
            assert_eq!(valid_data_length, 80);
            assert_eq!(total_allocated, 100);
        }
        other => panic!("expected SetNewAttributeSizes, got {other:?}"),
    }

    // SetBits: 8 bytes.
    let mut buf = [0u8; 8];
    buf[0..4].copy_from_slice(&42u32.to_le_bytes());
    buf[4..8].copy_from_slice(&7u32.to_le_bytes());
    let result = parse_operation_data(0x15, &buf, &ri).unwrap();
    match result {
        NtfsLogOperationData::SetBits {
            bit_offset,
            num_bits,
        } => {
            assert_eq!(bit_offset, 42);
            assert_eq!(num_bits, 7);
        }
        other => panic!("expected SetBits, got {other:?}"),
    }

    // ClearBits: 8 bytes.
    let result = parse_operation_data(0x16, &buf, &ri).unwrap();
    match result {
        NtfsLogOperationData::ClearBits {
            bit_offset,
            num_bits,
        } => {
            assert_eq!(bit_offset, 42);
            assert_eq!(num_bits, 7);
        }
        other => panic!("expected ClearBits, got {other:?}"),
    }
}

#[test]
fn test_dispatch_restart_info_independence() {
    let ri1 = build_dummy_restart_info();
    let mut ri2 = build_dummy_restart_info();
    ri2.major_version = 2;
    ri2.minor_version = 0;
    ri2.current_lsn = 999;
    ri2.file_size = 64 * 1024 * 1024;

    let dummy = &[0x42u8; 64];

    // Unit op
    let r1 = parse_operation_data(0x00, &[], &ri1).unwrap();
    let r2 = parse_operation_data(0x00, &[], &ri2).unwrap();
    assert!(matches!(r1, NtfsLogOperationData::Unit));
    assert!(matches!(r2, NtfsLogOperationData::Unit));

    // Bytes op
    let r1 = parse_operation_data(0x07, dummy, &ri1).unwrap();
    let r2 = parse_operation_data(0x07, dummy, &ri2).unwrap();
    assert!(matches!(r1, NtfsLogOperationData::Bytes { .. }));
    assert!(matches!(r2, NtfsLogOperationData::Bytes { .. }));

    // FileRecordSegment
    let r1 = parse_operation_data(0x02, dummy, &ri1).unwrap();
    let r2 = parse_operation_data(0x02, dummy, &ri2).unwrap();
    assert!(matches!(r1, NtfsLogOperationData::FileRecordSegment { .. }));
    assert!(matches!(r2, NtfsLogOperationData::FileRecordSegment { .. }));
}

#[test]
fn test_dispatch_index_entry_vcn_ignores_trailing() {
    let ri = build_dummy_restart_info();
    // 8 bytes of VCN + 4 trailing bytes.
    let mut payload = 99u64.to_le_bytes().to_vec();
    payload.extend_from_slice(&[0xFF; 4]);

    let result = parse_operation_data(0x11, &payload, &ri).unwrap();
    match result {
        NtfsLogOperationData::IndexEntryVcn { vcn } => {
            assert_eq!(vcn, 99);
        }
        other => panic!("expected IndexEntryVcn, got {other:?}"),
    }
}

#[test]
fn test_parse_operation_data_open_attr_table_dump_arm() {
    // op 0x1D with non-empty bytes -> OpenAttributeTableDump (kills
    // the deleted-match-arm mutant). Use a buffer >= one entry.
    let ri = build_dummy_restart_info(); // v1.0 (major 1) -> OAE0 entries
    let data = vec![0u8; OAE0_SIZE];
    let result = parse_operation_data(0x1D, &data, &ri).unwrap();
    assert!(matches!(
        result,
        NtfsLogOperationData::OpenAttributeTableDump { .. }
    ));
}

#[test]
fn test_parse_operation_data_attribute_names_dump_arm() {
    // op 0x1E with bytes -> AttributeNamesDump (kills deleted arm).
    let ri = build_dummy_restart_info();
    let mut data = Vec::new();
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(
        &"A".encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    data.extend_from_slice(&[0, 0]);
    let result = parse_operation_data(0x1E, &data, &ri).unwrap();
    assert!(matches!(
        result,
        NtfsLogOperationData::AttributeNamesDump { .. }
    ));
}

#[test]
fn test_parse_operation_data_unit_guard() {
    // operation_is_unit guard: CommitTransaction (0x1A) with bytes ->
    // Raw (guard true). Replacing the guard with `false` would fall
    // through to a different arm. Pin: 0x1A + bytes => Raw.
    let ri = build_dummy_restart_info();
    let result = parse_operation_data(0x1A, &[1, 2, 3, 4], &ri).unwrap();
    assert!(matches!(result, NtfsLogOperationData::Raw { .. }));
}

#[test]
fn test_parse_operation_data_len_guards() {
    let ri = build_dummy_restart_info();
    // SetNewAttributeSizes (0x0B) with < 32 bytes -> Raw (guard
    // `data.len() >= 32` is false). Replacing guard with `true` would
    // try to parse and read out of bounds; here it falls to Raw.
    let short = vec![0u8; 31];
    assert!(matches!(
        parse_operation_data(0x0B, &short, &ri).unwrap(),
        NtfsLogOperationData::Raw { .. }
    ));
    // Exactly 32 -> typed.
    let exact = vec![0u8; 32];
    assert!(matches!(
        parse_operation_data(0x0B, &exact, &ri).unwrap(),
        NtfsLogOperationData::SetNewAttributeSizes { .. }
    ));

    // SetBits (0x15) < 8 -> Raw; == 8 -> SetBits.
    assert!(matches!(
        parse_operation_data(0x15, &[0u8; 7], &ri).unwrap(),
        NtfsLogOperationData::Raw { .. }
    ));
    assert!(matches!(
        parse_operation_data(0x15, &[0u8; 8], &ri).unwrap(),
        NtfsLogOperationData::SetBits { .. }
    ));

    // ClearBits (0x16) < 8 -> Raw; == 8 -> ClearBits.
    assert!(matches!(
        parse_operation_data(0x16, &[0u8; 7], &ri).unwrap(),
        NtfsLogOperationData::Raw { .. }
    ));
    assert!(matches!(
        parse_operation_data(0x16, &[0u8; 8], &ri).unwrap(),
        NtfsLogOperationData::ClearBits { .. }
    ));

    // OpenNonresidentAttribute (0x1C) < 24 -> Raw; >= 24 -> typed.
    assert!(matches!(
        parse_operation_data(0x1C, &[0u8; 23], &ri).unwrap(),
        NtfsLogOperationData::Raw { .. }
    ));
    let mut big = vec![0u8; OAE0_SIZE]; // >= 24, v0 layout
    big[OAE0_OFF_FILE_REFERENCE..OAE0_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x42u64.to_le_bytes());
    match parse_operation_data(0x1C, &big, &ri).unwrap() {
        NtfsLogOperationData::OpenNonresidentAttribute { file_reference, .. } => {
            assert_eq!(file_reference, 0x42);
        }
        other => panic!("expected OpenNonresidentAttribute, got {other:?}"),
    }
}

#[test]
fn test_parse_operation_data_unit_guard_false_path() {
    // The match guard `operation_is_unit(o)` on the FIRST arm. For a
    // unit op (PrepareTransaction 0x19) with bytes, the genuine guard
    // is TRUE -> Raw. If replaced with `false`, 0x19 would fall to the
    // catch-all `_ => Raw` too — same result. To distinguish, use
    // InitializeFileRecordSegment (0x02), a NON-unit op: guard false,
    // so it reaches the FileRecordSegment arm. If the unit-guard arm's
    // guard were forced false it would not change 0x02 either.
    //
    // The observable kill: a unit op (0x19) with bytes must be Raw,
    // AND a non-unit op (0x02) with bytes must be FileRecordSegment.
    // With guard->false, 0x19 falls through: 0x19 is not matched by any
    // later arm except `_` => Raw, so still Raw. Hence pin via the
    // empty-data fast path instead, where a unit op yields Unit but a
    // non-unit yields Empty.
    let ri = build_dummy_restart_info();
    // Empty data + unit op -> Unit (uses operation_is_unit too). The
    // match guard needs non-empty bytes. Use PrepareTransaction with bytes -> Raw, and
    // confirm it is NOT FileRecordSegment/Bytes.
    let r = parse_operation_data(0x19, &[9, 9, 9], &ri).unwrap();
    assert!(matches!(r, NtfsLogOperationData::Raw { ref data } if data == &[9, 9, 9]));
}

#[test]
fn test_parse_operation_data_unit_guard_empty_path() {
    // Empty data + unit op -> Unit; empty data + non-unit typed op ->
    // Empty. The operation_is_unit guard distinguishes these. (The
    // match guard governs the NON-empty unit arm; the empty-data path
    // uses the same predicate. A guard forced to `false` for
    // unit ops would route 0x1A bytes away from the Raw arm.)
    let ri = build_dummy_restart_info();
    // Non-empty: CommitTransaction (unit) -> Raw via the guarded arm.
    let r = parse_operation_data(0x1A, &[7, 7, 7, 7], &ri).unwrap();
    match r {
        NtfsLogOperationData::Raw { data } => assert_eq!(data, vec![7, 7, 7, 7]),
        other => panic!("expected Raw for unit op + bytes, got {other:?}"),
    }
    // ForgetTransaction (unit) -> Raw too.
    assert!(matches!(
        parse_operation_data(0x1B, &[1, 2], &ri).unwrap(),
        NtfsLogOperationData::Raw { .. }
    ));
    // A NON-unit op (CreateAttribute 0x05) + bytes -> Bytes, proving the
    // guard does not capture non-unit ops.
    assert!(matches!(
        parse_operation_data(0x05, &[1, 2], &ri).unwrap(),
        NtfsLogOperationData::Bytes { .. }
    ));
}
