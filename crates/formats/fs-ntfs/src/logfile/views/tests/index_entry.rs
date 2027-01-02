//! `LogIndexEntryView`.

use super::build_test_log_record;
use crate::logfile::tests::support::build_file_name_blob;
use crate::logfile::{
    IE_FLAG_HAS_SUBNODE, IE_FLAG_LAST_ENTRY, IE_HEADER_SIZE, IE_OFF_FILE_REFERENCE, IE_OFF_FLAGS,
    IE_OFF_INDEX_ENTRY_LENGTH, IE_OFF_KEY_LENGTH, LogIndexEntryView, NtfsLogOperation,
    NtfsLogOperationData,
};
use alloc::vec::Vec;

fn build_index_entry(file_ref: u64, key: &[u8], flags: u16, subnode_vcn: Option<u64>) -> Vec<u8> {
    let key_length = u16::try_from(key.len()).expect("test value fits u16");
    let mut entry_length = IE_HEADER_SIZE + key.len();
    if subnode_vcn.is_some() {
        entry_length = (entry_length + 7) & !7;
        entry_length += 8;
    }
    let actual_flags = if subnode_vcn.is_some() {
        flags | IE_FLAG_HAS_SUBNODE
    } else {
        flags
    };
    let mut buf = vec![0u8; entry_length];
    buf[IE_OFF_FILE_REFERENCE..IE_OFF_FILE_REFERENCE + 8].copy_from_slice(&file_ref.to_le_bytes());
    buf[IE_OFF_INDEX_ENTRY_LENGTH..IE_OFF_INDEX_ENTRY_LENGTH + 2].copy_from_slice(
        &u16::try_from(entry_length)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    buf[IE_OFF_KEY_LENGTH..IE_OFF_KEY_LENGTH + 2].copy_from_slice(&key_length.to_le_bytes());
    buf[IE_OFF_FLAGS..IE_OFF_FLAGS + 2].copy_from_slice(&actual_flags.to_le_bytes());
    buf[IE_HEADER_SIZE..IE_HEADER_SIZE + key.len()].copy_from_slice(key);
    if let Some(vcn) = subnode_vcn {
        let vcn_off = entry_length - 8;
        buf[vcn_off..vcn_off + 8].copy_from_slice(&vcn.to_le_bytes());
    }
    buf
}

#[test]
fn test_index_entry_view_valid_no_subnode() {
    let name: Vec<u16> = "hello.txt".encode_utf16().collect();
    let key = build_file_name_blob(0x0001_0000_0000_0005, &name, 1);
    let entry = build_index_entry(0x0001_0000_0000_000A, &key, 0, None);
    let view = LogIndexEntryView::new(&entry).unwrap();
    assert_eq!(view.file_reference(), 0x0001_0000_0000_000A,);
    assert_eq!(view.mft_record_number(), 0x0A);
    assert_eq!(
        view.key_length(),
        u16::try_from(key.len()).expect("test value fits u16")
    );
    assert!(!view.has_subnode());
    assert!(!view.is_last_entry());
    assert!(view.subnode_vcn().is_none());
    assert_eq!(view.key_data().unwrap(), &key);
    let fields = view.parse_file_name().unwrap().unwrap();
    assert_eq!(fields.name_string().unwrap(), "hello.txt");
}

#[test]
fn test_index_entry_view_with_subnode() {
    let name: Vec<u16> = "sub.dat".encode_utf16().collect();
    let key = build_file_name_blob(0x0001_0000_0000_0005, &name, 1);
    let entry = build_index_entry(0x0001_0000_0000_000B, &key, 0, Some(42));
    let view = LogIndexEntryView::new(&entry).unwrap();
    assert!(view.has_subnode());
    assert_eq!(view.subnode_vcn(), Some(42));
}

#[test]
fn test_index_entry_view_last_entry() {
    let entry = build_index_entry(0, &[], IE_FLAG_LAST_ENTRY, None);
    let view = LogIndexEntryView::new(&entry).unwrap();
    assert!(view.is_last_entry());
    assert!(view.key_data().is_none());
    assert!(view.parse_file_name().is_none());
}

#[test]
fn test_index_entry_view_flags_u16() {
    let entry = build_index_entry(0, &[], 0x0102, None);
    let view = LogIndexEntryView::new(&entry).unwrap();
    assert_eq!(view.flags(), 0x0102);
    assert!(!view.has_subnode());
    assert!(view.is_last_entry());
}

#[test]
fn test_index_entry_view_truncated() {
    let buf = vec![0u8; IE_HEADER_SIZE - 1];
    let err = LogIndexEntryView::new(&buf).unwrap_err();
    assert!(err.to_string().contains("index_entry_truncated"),);
}

#[test]
fn test_index_entry_view_entry_length_too_small() {
    let mut buf = vec![0u8; IE_HEADER_SIZE];
    buf[IE_OFF_INDEX_ENTRY_LENGTH..IE_OFF_INDEX_ENTRY_LENGTH + 2]
        .copy_from_slice(&8u16.to_le_bytes());
    let err = LogIndexEntryView::new(&buf).unwrap_err();
    assert!(err.to_string().contains("index_entry_length_invalid"));
}

#[test]
fn test_index_entry_view_entry_length_exceeds_payload() {
    let mut buf = vec![0u8; IE_HEADER_SIZE];
    buf[IE_OFF_INDEX_ENTRY_LENGTH..IE_OFF_INDEX_ENTRY_LENGTH + 2]
        .copy_from_slice(&256u16.to_le_bytes());
    let err = LogIndexEntryView::new(&buf).unwrap_err();
    assert!(err.to_string().contains("index_entry_length_invalid"));
}

#[test]
fn test_index_entry_view_key_exceeds_entry() {
    let mut buf = vec![0u8; IE_HEADER_SIZE + 4];
    let len = u16::try_from(buf.len()).expect("test value fits u16");
    buf[IE_OFF_INDEX_ENTRY_LENGTH..IE_OFF_INDEX_ENTRY_LENGTH + 2]
        .copy_from_slice(&len.to_le_bytes());
    buf[IE_OFF_KEY_LENGTH..IE_OFF_KEY_LENGTH + 2].copy_from_slice(&100u16.to_le_bytes());
    let err = LogIndexEntryView::new(&buf).unwrap_err();
    assert!(err.to_string().contains("key_exceeds_entry"),);
}

#[test]
fn test_index_entry_view_subnode_no_room() {
    let mut buf = vec![0u8; IE_HEADER_SIZE];
    let len = u16::try_from(buf.len()).expect("test value fits u16");
    buf[IE_OFF_INDEX_ENTRY_LENGTH..IE_OFF_INDEX_ENTRY_LENGTH + 2]
        .copy_from_slice(&len.to_le_bytes());
    buf[IE_OFF_FLAGS..IE_OFF_FLAGS + 2].copy_from_slice(&IE_FLAG_HAS_SUBNODE.to_le_bytes());
    let err = LogIndexEntryView::new(&buf).unwrap_err();
    assert!(err.to_string().contains("subnode_vcn_no_room"),);
}

#[test]
fn test_index_entry_view_none_wrong_op() {
    let record = build_test_log_record(NtfsLogOperation::Noop, 0, 0, NtfsLogOperationData::Unit);
    assert!(record.index_entry_view().is_none());
}

#[test]
fn test_index_entry_view_err_empty() {
    let record = build_test_log_record(
        NtfsLogOperation::AddIndexEntryRoot,
        0,
        0,
        NtfsLogOperationData::Empty,
    );
    assert!(record.index_entry_view().unwrap().is_err());
}

#[test]
fn test_index_entry_view_ok_add_root() {
    let name: Vec<u16> = "root.txt".encode_utf16().collect();
    let key = build_file_name_blob(5, &name, 1);
    let entry = build_index_entry(10, &key, 0, None);
    let record = build_test_log_record(
        NtfsLogOperation::AddIndexEntryRoot,
        0,
        0,
        NtfsLogOperationData::Bytes { data: entry },
    );
    let view = record.index_entry_view().unwrap().unwrap();
    assert_eq!(view.mft_record_number(), 10);
    let fields = view.parse_file_name().unwrap().unwrap();
    assert_eq!(fields.name_string().unwrap(), "root.txt");
}

#[test]
fn test_index_entry_view_ok_delete_alloc() {
    let name: Vec<u16> = "del.dat".encode_utf16().collect();
    let key = build_file_name_blob(5, &name, 1);
    let entry = build_index_entry(20, &key, 0, None);
    let record = build_test_log_record(
        NtfsLogOperation::DeleteIndexEntryAllocation,
        0,
        0,
        NtfsLogOperationData::Bytes { data: entry },
    );
    let view = record.index_entry_view().unwrap().unwrap();
    assert_eq!(view.mft_record_number(), 20);
}

#[test]
fn test_index_entry_view_err_truncated() {
    let record = build_test_log_record(
        NtfsLogOperation::AddIndexEntryAllocation,
        0,
        0,
        NtfsLogOperationData::Bytes {
            data: vec![1, 2, 3],
        },
    );
    assert!(record.index_entry_view().unwrap().is_err());
}

#[test]
fn test_log_index_entry_view_data_accessor() {
    // data() returns the genuine entry bytes, not empty/[0]/[1].
    let entry = build_index_entry(0x0001_0000_0000_000A, &[0xAA, 0xBB], 0, None);
    let view = LogIndexEntryView::new(&entry).unwrap();
    assert_eq!(view.data(), &entry[..]);
    assert_eq!(view.data()[0], entry[0]);
    assert!(view.data().len() > 1);
}
