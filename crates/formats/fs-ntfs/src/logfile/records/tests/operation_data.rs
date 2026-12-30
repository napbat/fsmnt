//! The accessors of `NtfsLogOperationData`.

use crate::logfile::NtfsLogOperationData;
use alloc::vec::Vec;

#[test]
fn test_index_entry_vcn_accessor() {
    let data = NtfsLogOperationData::IndexEntryVcn { vcn: 7 };
    assert_eq!(data.index_entry_vcn(), Some(7));

    let data = NtfsLogOperationData::Bytes {
        data: vec![1, 2, 3],
    };
    assert_eq!(data.index_entry_vcn(), None);
}

#[test]
fn test_operation_data_convenience_methods() {
    // Unit
    let d = NtfsLogOperationData::Unit;
    assert!(d.is_unit());
    assert!(d.bytes().is_none());
    assert!(d.file_record_bytes().is_none());
    assert!(d.file_record_view().is_none());

    // Empty
    let d = NtfsLogOperationData::Empty;
    assert!(!d.is_unit());
    assert!(d.bytes().is_none());
    assert!(d.file_record_bytes().is_none());
    assert!(d.file_record_view().is_none());

    // FileRecordSegment
    let d = NtfsLogOperationData::FileRecordSegment {
        data: vec![0x46, 0x49, 0x4C, 0x45],
    };
    assert!(!d.is_unit());
    assert_eq!(d.bytes().unwrap(), &[0x46, 0x49, 0x4C, 0x45]);
    assert_eq!(d.file_record_bytes().unwrap(), &[0x46, 0x49, 0x4C, 0x45]);
    // file_record_view on 4-byte payload -> Err (too small)
    assert!(d.file_record_view().unwrap().is_err());

    // Bytes
    let d = NtfsLogOperationData::Bytes {
        data: vec![1, 2, 3],
    };
    assert!(!d.is_unit());
    assert_eq!(d.bytes().unwrap(), &[1, 2, 3]);
    assert!(d.file_record_bytes().is_none());
    assert!(d.file_record_view().is_none());

    // Raw
    let d = NtfsLogOperationData::Raw { data: vec![4, 5] };
    assert!(!d.is_unit());
    assert_eq!(d.bytes().unwrap(), &[4, 5]);
    assert!(d.file_record_bytes().is_none());
    assert!(d.file_record_view().is_none());

    // Existing typed variants: all return None for bytes()
    let d = NtfsLogOperationData::SetNewAttributeSizes {
        allocated_length: 0,
        data_length: 0,
        valid_data_length: 0,
        total_allocated: 0,
    };
    assert!(d.bytes().is_none());
    assert!(d.file_record_bytes().is_none());

    let d = NtfsLogOperationData::SetBits {
        bit_offset: 0,
        num_bits: 0,
    };
    assert!(d.bytes().is_none());

    let d = NtfsLogOperationData::ClearBits {
        bit_offset: 0,
        num_bits: 0,
    };
    assert!(d.bytes().is_none());

    let d = NtfsLogOperationData::OpenNonresidentAttribute {
        file_reference: 0,
        attribute_type: 0,
        name: None,
    };
    assert!(d.bytes().is_none());

    let d = NtfsLogOperationData::OpenAttributeTableDump {
        entries: Vec::new(),
    };
    assert!(d.bytes().is_none());

    let d = NtfsLogOperationData::AttributeNamesDump {
        entries: Vec::new(),
    };
    assert!(d.bytes().is_none());
}
