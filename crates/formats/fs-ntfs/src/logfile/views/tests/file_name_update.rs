//! `NtfsLogRecord::filename_update_view`.

use super::build_test_log_record;
use crate::logfile::tests::support::build_file_name_blob;
use crate::logfile::{FN_FIXED_SIZE, FN_OFF_NAME_LENGTH, NtfsLogOperation, NtfsLogOperationData};
use alloc::vec::Vec;

#[test]
fn test_filename_update_view_none_wrong_op() {
    let record = build_test_log_record(NtfsLogOperation::Noop, 0, 0, NtfsLogOperationData::Unit);
    assert!(record.filename_update_view().is_none());
}

#[test]
fn test_filename_update_view_ok() {
    let name: Vec<u16> = "updated.txt".encode_utf16().collect();
    let blob = build_file_name_blob(0x0001_0000_0000_0005, &name, 1);
    let record = build_test_log_record(
        NtfsLogOperation::UpdateFileNameRoot,
        0,
        0,
        NtfsLogOperationData::Bytes { data: blob },
    );
    let fields = record.filename_update_view().unwrap().unwrap();
    assert_eq!(fields.name_string().unwrap(), "updated.txt");
    assert_eq!(fields.parent_mft_record_number(), 5);
}

#[test]
fn test_filename_update_view_ok_alloc() {
    let name: Vec<u16> = "alloc.txt".encode_utf16().collect();
    let blob = build_file_name_blob(7, &name, 1);
    let record = build_test_log_record(
        NtfsLogOperation::UpdateFileNameAllocation,
        0,
        0,
        NtfsLogOperationData::Bytes { data: blob },
    );
    let fields = record.filename_update_view().unwrap().unwrap();
    assert_eq!(fields.name_string().unwrap(), "alloc.txt");
}

#[test]
fn test_filename_update_view_err_truncated() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateFileNameRoot,
        0,
        0,
        NtfsLogOperationData::Bytes {
            data: vec![0u8; 10],
        },
    );
    let err = record.filename_update_view().unwrap().unwrap_err();
    assert!(err.to_string().contains("filename_update_truncated"));
}

#[test]
fn test_filename_update_view_err_empty() {
    let record = build_test_log_record(
        NtfsLogOperation::UpdateFileNameRoot,
        0,
        0,
        NtfsLogOperationData::Empty,
    );
    let err = record.filename_update_view().unwrap().unwrap_err();
    assert!(err.to_string().contains("filename_update_truncated"));
}

#[test]
fn test_filename_update_view_err_name_length_zero() {
    let mut blob = vec![0u8; FN_FIXED_SIZE + 2];
    blob[FN_OFF_NAME_LENGTH] = 0;
    let record = build_test_log_record(
        NtfsLogOperation::UpdateFileNameRoot,
        0,
        0,
        NtfsLogOperationData::Bytes { data: blob },
    );
    let err = record.filename_update_view().unwrap().unwrap_err();
    assert!(err.to_string().contains("filename_update_name_length_zero"));
}

#[test]
fn test_filename_update_view_err_name_exceeds() {
    let mut blob = vec![0u8; FN_FIXED_SIZE + 4];
    blob[FN_OFF_NAME_LENGTH] = 100;
    let record = build_test_log_record(
        NtfsLogOperation::UpdateFileNameRoot,
        0,
        0,
        NtfsLogOperationData::Bytes { data: blob },
    );
    let err = record.filename_update_view().unwrap().unwrap_err();
    assert!(err.to_string().contains("filename_update_name_exceeds"));
}
