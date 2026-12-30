//! The accessors of the restart, table and patch records.

use crate::logfile::recovery::{build_transaction_states, parse_open_attribute_table_dump};
use crate::logfile::tests::support::{
    build_dummy_restart_info, build_ncr_bytes, build_txn_record, parse_ncr,
};
use crate::logfile::{
    NtfsLogOperation, NtfsLogOperationData, OAE1_OFF_ATTR_TYPE, OAE1_OFF_BYTES_PER_INDEX,
    OAE1_OFF_FILE_REFERENCE, OAE1_OFF_LSN_OF_OPEN, OAE1_SIZE, RESTART_CLEAN_DISMOUNT,
    ResidentDataPatch, ResidentDataValue,
};

#[test]
fn test_resident_data_value_accessors() {
    let val = ResidentDataValue {
        instance: 42,
        name_offset: 0x18,
        name_length: 3,
        value_offset_in_record: 0x100,
        data: vec![0xDE, 0xAD],
    };
    assert_eq!(val.instance(), 42);
    assert_eq!(val.name_offset(), 0x18);
    assert_eq!(val.name_length(), 3);
    assert_eq!(val.value_offset_in_record(), 0x100);
    assert_eq!(val.data(), &[0xDE, 0xAD]);
    assert!(val.is_named());
}

#[test]
fn test_resident_data_value_unnamed() {
    let val = ResidentDataValue {
        instance: 1,
        name_offset: 0,
        name_length: 0,
        value_offset_in_record: 0x50,
        data: vec![],
    };
    assert!(!val.is_named());
    assert_eq!(val.name_length(), 0);
    assert_eq!(val.data(), []);
}

#[test]
fn test_resident_data_patch_accessors() {
    let payload = vec![0x01, 0x02, 0x03];
    let patch = ResidentDataPatch {
        file_reference: 0x0005_0000_0000_002A,
        target_attribute: 3,
        value_offset: 16,
        patch_bytes: &payload,
    };
    assert_eq!(patch.file_reference(), 0x0005_0000_0000_002A,);
    assert_eq!(patch.target_attribute(), 3);
    assert_eq!(patch.value_offset(), 16);
    assert_eq!(patch.patch_bytes(), &[1, 2, 3]);
    assert_eq!(patch.mft_record_number(), 0x2A);
}

#[test]
fn test_ncr_accessors_distinct_values() {
    // All fields distinct and != 0/1 so replace-with-0/1 mutants flip.
    let buf = build_ncr_bytes(
        2,                     // major
        7,                     // minor
        0x1111_2222_3333_4444, // checkpoint
        0x2222_0000_0000_00AA, // oat
        0x3333_0000_0000_00BB, // names
        0x4444_0000_0000_00CC, // dpt
        0x5555_0000_0000_00DD, // txn
    );
    let ncr = parse_ncr(&buf);
    assert_eq!(ncr.major_version(), 2);
    assert_eq!(ncr.minor_version(), 7);
    assert_eq!(ncr.start_of_checkpoint_lsn(), 0x1111_2222_3333_4444);
    assert_eq!(ncr.open_attribute_table_lsn(), 0x2222_0000_0000_00AA);
    assert_eq!(ncr.attribute_names_lsn(), 0x3333_0000_0000_00BB);
    assert_eq!(ncr.dirty_page_table_lsn(), 0x4444_0000_0000_00CC);
    assert_eq!(ncr.transaction_table_lsn(), 0x5555_0000_0000_00DD);
}

#[test]
fn test_lfs_restart_info_version_and_dismount_accessors() {
    // Build with clean-dismount clear, distinct versions.
    let mut info = build_dummy_restart_info();
    info.major_version = 2;
    info.minor_version = 5;
    info.flags = 0; // not clean
    assert_eq!(info.major_version(), 2);
    assert_eq!(info.minor_version(), 5);
    assert!(!info.is_clean_dismount());

    // Set the clean-dismount bit alongside an unrelated bit so the
    // `&`-vs-`|` mutant flips (| would report true even when other
    // bits are set; here we toggle the actual flag).
    info.flags = RESTART_CLEAN_DISMOUNT;
    assert!(info.is_clean_dismount());

    // Only an unrelated bit set: `&` -> false, `|` -> true.
    info.flags = 0x0004;
    assert!(!info.is_clean_dismount());
}

#[test]
fn test_open_attribute_entry_accessors_distinct() {
    // Build a v1.0 (LFS v2.0) open-attribute-table dump entry and
    // parse it, asserting every getter is the genuine value.
    let mut buf = vec![0u8; OAE1_SIZE];
    buf[OAE1_OFF_BYTES_PER_INDEX..OAE1_OFF_BYTES_PER_INDEX + 4]
        .copy_from_slice(&4096u32.to_le_bytes());
    buf[OAE1_OFF_ATTR_TYPE..OAE1_OFF_ATTR_TYPE + 4].copy_from_slice(&0x80u32.to_le_bytes());
    buf[OAE1_OFF_FILE_REFERENCE..OAE1_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x0007_0000_0000_002Au64.to_le_bytes());
    buf[OAE1_OFF_LSN_OF_OPEN..OAE1_OFF_LSN_OF_OPEN + 8]
        .copy_from_slice(&0x1234_5678_9ABCu64.to_le_bytes());

    let ri = build_dummy_restart_info(); // major_version == 1 -> v1.0 entries
    let mut ri = ri;
    ri.major_version = 2; // selects OAE1 layout
    let entries = parse_open_attribute_table_dump(&buf, &ri);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.file_reference(), 0x0007_0000_0000_002A);
    assert_eq!(e.lsn_of_open_record(), 0x1234_5678_9ABC);
    assert_eq!(e.attribute_type_code(), 0x80);
    assert_eq!(e.bytes_per_index_buffer(), 4096);
}

#[test]
fn test_transaction_entry_bool_accessors() {
    // Drive saw_commit/saw_forget/recycled to false via a scan that
    // does NOT commit/forget, so replace-with-true mutants flip.
    let records = vec![build_txn_record(
        0,
        100,
        NtfsLogOperation::UpdateResidentValue,
        NtfsLogOperationData::Bytes { data: vec![1] },
    )];
    let states = build_transaction_states(&[], &records, 0);
    let e = &states[&0];
    assert_eq!(e.transaction_id(), 0);
    assert!(!e.saw_commit());
    assert!(!e.saw_forget());
    assert!(!e.recycled());

    // A distinct transaction_id != 0/1 so the getter replacement flips.
    let records = vec![build_txn_record(
        7,
        100,
        NtfsLogOperation::UpdateResidentValue,
        NtfsLogOperationData::Bytes { data: vec![1] },
    )];
    let states = build_transaction_states(&[], &records, 0);
    assert_eq!(states[&7].transaction_id(), 7);
}
