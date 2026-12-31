//! `LogFileRecordView`.

use crate::error::{NtfsError, Result};
use crate::logfile::tests::support::{build_resident_attr, test_usize_from_u32};
use crate::logfile::{
    ATTR_END_MARKER, ATTR_TYPE_DATA, FR_OFF_ALLOCATED_SIZE, FR_OFF_BASE_FILE_REFERENCE,
    FR_OFF_FIRST_ATTRIBUTE_OFFSET, FR_OFF_FLAGS, FR_OFF_HARD_LINK_COUNT, FR_OFF_SEQUENCE_NUMBER,
    FR_OFF_USA_COUNT, FR_OFF_USA_OFFSET, FR_OFF_USED_SIZE, LogFileRecordView, NtfsLogOperationData,
    USA_STRIDE,
};
use crate::types::NtfsPosition;
use alloc::vec::Vec;
use fsmnt_parser_core::bytes::le_u16;

/// Build a minimal valid FILE record header.
fn build_file_record_header(
    used_size: u32,
    allocated_size: u32,
    first_attr_offset: u16,
    flags: u16,
    sequence_number: u16,
    hard_link_count: u16,
) -> Vec<u8> {
    let mut data = vec![0u8; test_usize_from_u32(allocated_size)];
    data[0..4].copy_from_slice(b"FILE");
    data[FR_OFF_USA_OFFSET..FR_OFF_USA_OFFSET + 2].copy_from_slice(&0x30u16.to_le_bytes());
    data[FR_OFF_USA_COUNT..FR_OFF_USA_COUNT + 2].copy_from_slice(&3u16.to_le_bytes());
    data[FR_OFF_SEQUENCE_NUMBER..FR_OFF_SEQUENCE_NUMBER + 2]
        .copy_from_slice(&sequence_number.to_le_bytes());
    data[FR_OFF_HARD_LINK_COUNT..FR_OFF_HARD_LINK_COUNT + 2]
        .copy_from_slice(&hard_link_count.to_le_bytes());
    data[FR_OFF_FIRST_ATTRIBUTE_OFFSET..FR_OFF_FIRST_ATTRIBUTE_OFFSET + 2]
        .copy_from_slice(&first_attr_offset.to_le_bytes());
    data[FR_OFF_FLAGS..FR_OFF_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
    data[FR_OFF_USED_SIZE..FR_OFF_USED_SIZE + 4].copy_from_slice(&used_size.to_le_bytes());
    data[FR_OFF_ALLOCATED_SIZE..FR_OFF_ALLOCATED_SIZE + 4]
        .copy_from_slice(&allocated_size.to_le_bytes());
    data
}

#[test]
fn test_log_file_record_view_valid() {
    let data = build_file_record_header(
        400,  // used_size
        1024, // allocated_size
        0x38, // first_attribute_offset
        0x01, // flags: IN_USE
        5,    // sequence_number
        2,    // hard_link_count
    );
    let view = LogFileRecordView::new(&data).unwrap();

    assert_eq!(view.allocated_size(), 1024);
    assert_eq!(view.used_size(), 400);
    assert_eq!(view.sequence_number(), 5);
    assert_eq!(view.hard_link_count(), 2);
    assert_eq!(view.flags(), 0x01);
    assert!(view.is_in_use());
    assert!(!view.is_directory());
    assert_eq!(view.first_attribute_offset(), 0x38);
    assert_eq!(view.base_file_reference(), 0);
    assert_eq!(view.update_sequence_offset(), 0x30);
    assert_eq!(view.update_sequence_count(), 3);
    assert_eq!(view.data().len(), 1024);
}

#[test]
fn test_log_file_record_view_used_equals_allocated() {
    let data = build_file_record_header(
        1024, // used_size == allocated_size
        1024, 0x38, 0x01, 1, 1,
    );
    assert!(LogFileRecordView::new(&data).is_ok());
}

#[test]
fn test_log_file_record_view_too_small() {
    let data = vec![0u8; 20];
    let err = LogFileRecordView::new(&data).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("log payload"), "{msg}");
    assert!(msg.contains("too small"), "{msg}");
}

#[test]
fn test_log_file_record_view_bad_signature() {
    let mut data = build_file_record_header(400, 1024, 0x38, 0x01, 1, 1);
    data[0..4].copy_from_slice(b"BAAD");
    let err = LogFileRecordView::new(&data).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("signature"), "{msg}");
}

#[test]
fn test_log_file_record_view_used_exceeds_allocated() {
    let mut data = build_file_record_header(400, 1024, 0x38, 0x01, 1, 1);
    data[FR_OFF_USED_SIZE..FR_OFF_USED_SIZE + 4].copy_from_slice(&2048u32.to_le_bytes());
    let err = LogFileRecordView::new(&data).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("used_size"), "{msg}");
}

#[test]
fn test_log_file_record_view_first_attr_out_of_bounds() {
    let data = build_file_record_header(
        400, 1024, 400, // first_attr == used_size
        0x01, 1, 1,
    );
    let err = LogFileRecordView::new(&data).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("first_attribute_offset"), "{msg}");
}

#[test]
fn test_log_file_record_view_allocated_exceeds_payload() {
    // Header says allocated_size=1024 but payload is only 64 bytes.
    let mut data = vec![0u8; 64];
    data[0..4].copy_from_slice(b"FILE");
    data[FR_OFF_ALLOCATED_SIZE..FR_OFF_ALLOCATED_SIZE + 4].copy_from_slice(&1024u32.to_le_bytes());
    data[FR_OFF_USED_SIZE..FR_OFF_USED_SIZE + 4].copy_from_slice(&64u32.to_le_bytes());
    data[FR_OFF_FIRST_ATTRIBUTE_OFFSET..FR_OFF_FIRST_ATTRIBUTE_OFFSET + 2]
        .copy_from_slice(&0x38u16.to_le_bytes());
    let err = LogFileRecordView::new(&data).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("allocated_size"), "{msg}");
    assert!(msg.contains("payload"), "{msg}");
}

#[test]
fn test_log_file_record_view_first_attr_inside_header() {
    // first_attribute_offset = 0x10 (inside the 42-byte header).
    let data = build_file_record_header(
        400, 1024, 0x10, // inside header
        0x01, 1, 1,
    );
    let err = LogFileRecordView::new(&data).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("first_attribute_offset"), "{msg}");
    assert!(msg.contains("header"), "{msg}");
}

#[test]
fn test_log_file_record_view_endianness() {
    let data = build_file_record_header(
        0x0000_1234, // used_size
        0x0000_5678, // allocated_size
        0x38,
        0x0003, // flags: IN_USE | IS_DIRECTORY
        0xABCD, // sequence_number
        0x0007, // hard_link_count
    );
    let view = LogFileRecordView::new(&data).unwrap();
    assert_eq!(view.allocated_size(), 0x5678);
    assert_eq!(view.used_size(), 0x1234);
    assert_eq!(view.sequence_number(), 0xABCD);
    assert_eq!(view.hard_link_count(), 7);
    assert_eq!(view.flags(), 0x0003);
    assert!(view.is_in_use());
    assert!(view.is_directory());
}

#[test]
fn test_file_record_view_via_operation_data() {
    let data = build_file_record_header(400, 1024, 0x38, 0x01, 1, 1);
    let op = NtfsLogOperationData::FileRecordSegment { data: data.clone() };
    let view = op.file_record_view().unwrap().unwrap();
    assert_eq!(view.allocated_size(), 1024);

    // Non-FileRecordSegment -> None
    let op = NtfsLogOperationData::Bytes { data };
    assert!(op.file_record_view().is_none());

    let op = NtfsLogOperationData::Unit;
    assert!(op.file_record_view().is_none());
}

/// Build a FILE record with USA fixup and resident $DATA
/// attributes for testing `resident_data_values()`.
fn build_file_record_with_data(attrs: &[Vec<u8>]) -> Vec<u8> {
    let first_attr: u16 = 0x38;
    let usa_offset: u16 = 0x30;
    let usa_count: u16 = 3; // 1 USN + 2 sectors (1024-byte record)
    let alloc_size: u32 = 1024;

    let mut buf = vec![0u8; test_usize_from_u32(alloc_size)];
    // FILE signature
    buf[0..4].copy_from_slice(b"FILE");
    buf[FR_OFF_USA_OFFSET..FR_OFF_USA_OFFSET + 2].copy_from_slice(&usa_offset.to_le_bytes());
    buf[FR_OFF_USA_COUNT..FR_OFF_USA_COUNT + 2].copy_from_slice(&usa_count.to_le_bytes());
    buf[FR_OFF_FIRST_ATTRIBUTE_OFFSET..FR_OFF_FIRST_ATTRIBUTE_OFFSET + 2]
        .copy_from_slice(&first_attr.to_le_bytes());
    buf[FR_OFF_FLAGS..FR_OFF_FLAGS + 2].copy_from_slice(&0x01u16.to_le_bytes()); // IN_USE
    buf[FR_OFF_ALLOCATED_SIZE..FR_OFF_ALLOCATED_SIZE + 4]
        .copy_from_slice(&alloc_size.to_le_bytes());

    // Copy attributes starting at first_attr_offset.
    let mut off = usize::from(first_attr);
    for attr in attrs {
        buf[off..off + attr.len()].copy_from_slice(attr);
        off += attr.len();
    }
    // End marker
    buf[off..off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    let used_size = u32::try_from(off + 4).expect("test value fits u32");
    buf[FR_OFF_USED_SIZE..FR_OFF_USED_SIZE + 4].copy_from_slice(&used_size.to_le_bytes());

    // Apply USA: write USN to sector boundaries.
    let usn: [u8; 2] = [0x42, 0x00];
    let usa_offset = usize::from(usa_offset);
    buf[usa_offset..usa_offset + 2].copy_from_slice(&usn);
    for i in 0..usize::from(usa_count - 1) {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        let original = [buf[sector_end], buf[sector_end + 1]];
        let slot = usa_offset + 2 + i * 2;
        buf[slot..slot + 2].copy_from_slice(&original);
        buf[sector_end..sector_end + 2].copy_from_slice(&usn);
    }

    buf
}

#[test]
fn test_resident_data_values_single() {
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"hello world", 0);
    let buf = build_file_record_with_data(&[attr]);
    let view = LogFileRecordView::new(&buf).unwrap();

    let values = view.resident_data_values().unwrap();
    assert_eq!(values.len(), 1);
    assert_eq!(values[0].data(), b"hello world");
    assert!(!values[0].is_named());
    assert_eq!(values[0].instance(), 1);
}

#[test]
fn test_resident_data_values_empty_record() {
    // Record with no attributes (just end marker).
    let buf = build_file_record_with_data(&[]);
    let view = LogFileRecordView::new(&buf).unwrap();

    let values = view.resident_data_values().unwrap();
    assert!(values.is_empty());
}

#[test]
fn test_resident_data_values_usa_corrupt() {
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"data", 0);
    let mut buf = build_file_record_with_data(&[attr]);
    // Corrupt sector boundary USA marker.
    buf[USA_STRIDE - 2] = 0xFF;
    buf[USA_STRIDE - 1] = 0xFF;

    let view = LogFileRecordView::new(&buf).unwrap();
    let err = view.resident_data_values().unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("USA"), "{msg}");
}

#[test]
fn test_with_fixed_up_bytes_ok() {
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"test", 0);
    let buf = build_file_record_with_data(&[attr]);
    let view = LogFileRecordView::new(&buf).unwrap();

    let sig = view
        .with_fixed_up_bytes(|data| Ok(data[0..4].to_vec()))
        .unwrap();
    assert_eq!(sig, b"FILE");
}

#[test]
fn test_with_fixed_up_bytes_closure_err() {
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"test", 0);
    let buf = build_file_record_with_data(&[attr]);
    let view = LogFileRecordView::new(&buf).unwrap();

    let result: Result<()> = view.with_fixed_up_bytes(|_| {
        Err(NtfsError::InvalidLogFileRecord {
            position: NtfsPosition::none(),
            reason: "test error from closure",
        })
    });
    assert!(result.is_err());
}

#[test]
fn test_with_fixed_up_bytes_usa_err() {
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"data", 0);
    let mut buf = build_file_record_with_data(&[attr]);
    buf[USA_STRIDE - 2] = 0xFF;
    buf[USA_STRIDE - 1] = 0xFF;

    let view = LogFileRecordView::new(&buf).unwrap();
    let result: Result<()> = view.with_fixed_up_bytes(|_| Ok(()));
    assert!(result.is_err());
}

#[test]
fn test_log_file_record_view_in_use_and_base_ref() {
    // base_file_reference distinct from 0; is_in_use exercises the
    // `& 0x0001` mask (| would report in-use when only bit 0x2 set).
    let mut data = build_file_record_header(400, 1024, 0x38, 0x0002, 1, 1);
    // base_file_reference (8 bytes) set to a distinct value.
    data[FR_OFF_BASE_FILE_REFERENCE..FR_OFF_BASE_FILE_REFERENCE + 8]
        .copy_from_slice(&0x00AB_0000_0000_0042u64.to_le_bytes());
    let view = LogFileRecordView::new(&data).unwrap();
    assert_eq!(view.base_file_reference(), 0x00AB_0000_0000_0042);
    // flags == 0x0002 (directory only): not in use.
    assert!(!view.is_in_use());
    assert!(view.is_directory());

    // flags == 0x0001 (in-use only): in use, not directory.
    let data = build_file_record_header(400, 1024, 0x38, 0x0001, 1, 1);
    let view = LogFileRecordView::new(&data).unwrap();
    assert!(view.is_in_use());
    assert!(!view.is_directory());
}

#[test]
fn test_resident_data_values_used_size_boundary() {
    // resident_data_values() rejects used_size > buf.len(); the `>`
    // boundary: used_size == buf.len() must be accepted.
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"hi", 0);
    let buf = build_file_record_with_data(&[attr]);
    let view = LogFileRecordView::new(&buf).unwrap();
    // Genuine record: used_size <= len, parses fine.
    assert!(view.resident_data_values().is_ok());

    // Corrupt used_size to exactly len+1 (after fixup) by forging a
    // FILE record whose used_size exceeds its data length is rejected
    // at view construction, so instead drive the inner check directly.
    let mut bad = buf.clone();
    let len = u32::try_from(bad.len()).expect("test value fits u32");
    // Set both used and allocated to len so the view builds, then the
    // inner fixup leaves used_size == buf.len() -> must pass (> not >=).
    bad[FR_OFF_USED_SIZE..FR_OFF_USED_SIZE + 4].copy_from_slice(&len.to_le_bytes());
    bad[FR_OFF_ALLOCATED_SIZE..FR_OFF_ALLOCATED_SIZE + 4].copy_from_slice(&len.to_le_bytes());
    reapply_usa_record(&mut bad);
    let view = LogFileRecordView::new(&bad).unwrap();
    // used_size == len: `>` is false (ok). `>=`/`==` mutant would error.
    assert!(view.resident_data_values().is_ok());
}

/// Re-apply the 2-sector USA fixup for a 1024-byte synthetic FILE
/// record built by `build_file_record_with_data`.
fn reapply_usa_record(buf: &mut [u8]) {
    let usa_offset = usize::from(le_u16(buf, FR_OFF_USA_OFFSET));
    let usa_count = le_u16(buf, FR_OFF_USA_COUNT);
    let usn: [u8; 2] = [buf[usa_offset], buf[usa_offset + 1]];
    for i in 0..usize::from(usa_count - 1) {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        if sector_end + 2 > buf.len() {
            break;
        }
        let original = [buf[sector_end], buf[sector_end + 1]];
        let slot = usa_offset + 2 + i * 2;
        buf[slot..slot + 2].copy_from_slice(&original);
        buf[sector_end..sector_end + 2].copy_from_slice(&usn);
    }
}
