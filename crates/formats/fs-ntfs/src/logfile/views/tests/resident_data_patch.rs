//! `NtfsLogRecord::resident_data_patch`.

use super::build_test_log_record;
use crate::logfile::{ATTR_TYPE_DATA, NtfsLogOperation, NtfsLogOperationData, OpenAttributeEntry};
use alloc::vec::Vec;

fn build_test_oat() -> Vec<OpenAttributeEntry> {
    vec![
        // Index 0: $DATA on file 5
        OpenAttributeEntry {
            file_reference: 0x0001_0000_0000_0005,
            lsn_of_open_record: 50,
            attribute_type: ATTR_TYPE_DATA,
            bytes_per_index_buffer: 0,
        },
        // Index 1: $FILE_NAME on file 5
        OpenAttributeEntry {
            file_reference: 0x0001_0000_0000_0005,
            lsn_of_open_record: 51,
            attribute_type: 0x30, // $FILE_NAME
            bytes_per_index_buffer: 0,
        },
        // Index 2: $DATA on file 10
        OpenAttributeEntry {
            file_reference: 0x0002_0000_0000_000A,
            lsn_of_open_record: 52,
            attribute_type: ATTR_TYPE_DATA,
            bytes_per_index_buffer: 0,
        },
    ]
}

#[test]
fn test_patch_none_wrong_op() {
    let record = build_test_log_record(NtfsLogOperation::Noop, 0, 0, NtfsLogOperationData::Unit);
    let oat = build_test_oat();
    assert!(record.resident_data_patch(&oat).is_none());
}

#[test]
fn test_patch_none_not_data_attr() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateResidentValue,
        1, // OAT index 1 = $FILE_NAME
        0,
        NtfsLogOperationData::Bytes {
            data: vec![1, 2, 3],
        },
    );
    let oat = build_test_oat();
    assert!(record.resident_data_patch(&oat).is_none());
}

#[test]
fn test_patch_none_unit_payload() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateResidentValue,
        0, // OAT index 0 = $DATA
        0,
        NtfsLogOperationData::Unit,
    );
    let oat = build_test_oat();
    assert!(record.resident_data_patch(&oat).is_none());
}

#[test]
fn test_patch_err_oat_oob() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateResidentValue,
        99, // out of bounds
        0,
        NtfsLogOperationData::Bytes {
            data: vec![1, 2, 3],
        },
    );
    let oat = build_test_oat();
    let result = record.resident_data_patch(&oat);
    assert!(result.is_some());
    let err = result.unwrap().unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("target_attr_oat_oob"), "{msg}");
}

#[test]
fn test_patch_err_empty_payload() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateResidentValue,
        0,
        0,
        NtfsLogOperationData::Empty,
    );
    let oat = build_test_oat();
    let result = record.resident_data_patch(&oat);
    assert!(result.is_some());
    let err = result.unwrap().unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("redo_data_empty"), "{msg}");
}

#[test]
fn test_patch_err_empty_bytes() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateResidentValue,
        0,
        0,
        NtfsLogOperationData::Bytes { data: vec![] },
    );
    let oat = build_test_oat();
    let result = record.resident_data_patch(&oat);
    assert!(result.is_some());
    let err = result.unwrap().unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("redo_bytes_empty"), "{msg}");
}

#[test]
fn test_patch_err_raw_payload() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateResidentValue,
        0,
        0,
        NtfsLogOperationData::Raw {
            data: vec![1, 2, 3],
        },
    );
    let oat = build_test_oat();
    let result = record.resident_data_patch(&oat);
    assert!(result.is_some());
    let err = result.unwrap().unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("unexpected_raw_payload"), "{msg}");
}

#[test]
fn test_patch_err_mismatched_typed_variant() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateResidentValue,
        0,
        0,
        NtfsLogOperationData::SetBits {
            bit_offset: 0,
            num_bits: 0,
        },
    );
    let oat = build_test_oat();
    let result = record.resident_data_patch(&oat);
    assert!(result.is_some());
    let err = result.unwrap().unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("unexpected_payload_variant"), "{msg}");
}

#[test]
fn test_patch_ok_valid() {
    let patch_data = vec![0xAB, 0xCD, 0xEF];
    let record = build_test_log_record(
        NtfsLogOperation::UpdateResidentValue,
        0,  // OAT index 0 = $DATA on file 5
        24, // attribute_offset
        NtfsLogOperationData::Bytes {
            data: patch_data.clone(),
        },
    );
    let oat = build_test_oat();
    let result = record.resident_data_patch(&oat);
    let patch = result.unwrap().unwrap();
    assert_eq!(patch.file_reference(), 0x0001_0000_0000_0005,);
    assert_eq!(patch.target_attribute(), 0);
    assert_eq!(patch.value_offset(), 24);
    assert_eq!(patch.patch_bytes(), &[0xAB, 0xCD, 0xEF]);
    assert_eq!(patch.mft_record_number(), 5);
}

#[test]
fn test_patch_ok_different_oat_entry() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateResidentValue,
        2, // OAT index 2 = $DATA on file 10
        0,
        NtfsLogOperationData::Bytes { data: vec![0x01] },
    );
    let oat = build_test_oat();
    let patch = record.resident_data_patch(&oat).unwrap().unwrap();
    assert_eq!(patch.mft_record_number(), 10);
    assert_eq!(patch.file_reference(), 0x0002_0000_0000_000A,);
}
