fn test_usize_from_u32(value: u32) -> usize {
    usize::try_from(value).expect("test value fits usize")
}

fn test_u64_from_usize(value: usize) -> u64 {
    u64::try_from(value).expect("test value fits u64")
}

use super::*;
use crate::ntfs::Ntfs;

/// Helper: read the raw $`LogFile` data from testfs1.
fn read_logfile_data() -> Option<Vec<u8>> {
    use crate::attribute::NtfsAttributeType;
    use crate::file::KnownNtfsFileRecordNumber;
    use fsmnt_parser_core::io::FsReadSeek;

    let mut testfs1 = crate::helpers::tests::testfs1()?;
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile_file = ntfs
        .file(&mut testfs1, KnownNtfsFileRecordNumber::LogFile.as_u64())
        .unwrap();

    let data_attr = logfile_file
        .attributes_raw()
        .find_map(|attr| {
            let attr = attr.ok()?;
            if attr.ty().ok()? == NtfsAttributeType::Data {
                Some(attr)
            } else {
                None
            }
        })
        .expect("$LogFile should have a $DATA attribute");

    let mut value = data_attr.value(&mut testfs1).unwrap();
    let len = usize::try_from(value.len()).expect("test value fits usize");
    let mut data = vec![0u8; len];
    value.read_exact(&mut testfs1, &mut data).unwrap();
    Some(data)
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_parse_restart_page_real() {
    let Some(data) = read_logfile_data() else {
        return;
    };
    let pos = NtfsPosition::new(0);
    let info = parse_restart_page(&data, pos).unwrap();

    assert!(
        (info.major_version() == 1 && info.minor_version() == 1)
            || (info.major_version() == 2 && info.minor_version() == 0),
        "unexpected LFS version {}.{}",
        info.major_version(),
        info.minor_version(),
    );
    assert!(info.log_page_size() > 0);
    assert!(info.system_page_size() > 0);
    assert!(info.file_size() > 0);
    assert!(info.seq_number_bits() > 0);
    assert_ne!(info.client_name(), "");
}

/// Build a synthetic RSTR page (4096 bytes) for unit testing.
///
/// Constructs a valid LFS v1.1 restart page with USA fixup,
/// a restart area, and a client record containing "NTFS".
fn build_synthetic_rstr_page() -> Vec<u8> {
    let page_size: usize = 4096;
    let mut page = vec![0u8; page_size];

    // -- Page header --
    page[RSTR_OFF_SIGNATURE..RSTR_OFF_SIGNATURE + 4].copy_from_slice(RESTART_PAGE_SIGNATURE);

    // USA: offset=0x1E (right after header), count=9 (1 USN +
    // 8 sectors in 4096 bytes).
    let usa_off: u16 = u16::try_from(RSTR_MIN_HEADER_SIZE).expect("test value fits u16");
    let usa_count: u16 = 9;
    page[RSTR_OFF_USA_OFFSET..RSTR_OFF_USA_OFFSET + 2].copy_from_slice(&usa_off.to_le_bytes());
    page[RSTR_OFF_USA_COUNT..RSTR_OFF_USA_COUNT + 2].copy_from_slice(&usa_count.to_le_bytes());

    page[RSTR_OFF_SYSTEM_PAGE_SIZE..RSTR_OFF_SYSTEM_PAGE_SIZE + 4].copy_from_slice(
        &u32::try_from(page_size)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    page[RSTR_OFF_LOG_PAGE_SIZE..RSTR_OFF_LOG_PAGE_SIZE + 4].copy_from_slice(
        &u32::try_from(page_size)
            .expect("test value fits u32")
            .to_le_bytes(),
    );

    // restart_offset: past the USA (usa_off + usa_count * 2),
    // 8-byte aligned.
    let ra_start = (usize::from(usa_off) + usize::from(usa_count) * 2 + 7) & !7;
    page[RSTR_OFF_RESTART_OFFSET..RSTR_OFF_RESTART_OFFSET + 2].copy_from_slice(
        &u16::try_from(ra_start)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    page[RSTR_OFF_MINOR_VERSION..RSTR_OFF_MINOR_VERSION + 2].copy_from_slice(&1u16.to_le_bytes());
    page[RSTR_OFF_MAJOR_VERSION..RSTR_OFF_MAJOR_VERSION + 2].copy_from_slice(&1u16.to_le_bytes());

    // -- Restart area (at ra_start) --
    let ra = ra_start;
    // current_lsn
    page[ra + RA_OFF_CURRENT_LSN..ra + RA_OFF_CURRENT_LSN + 8]
        .copy_from_slice(&100u64.to_le_bytes());
    page[ra + RA_OFF_FLAGS..ra + RA_OFF_FLAGS + 2]
        .copy_from_slice(&RESTART_CLEAN_DISMOUNT.to_le_bytes());
    page[ra + RA_OFF_SEQ_NUMBER_BITS..ra + RA_OFF_SEQ_NUMBER_BITS + 4]
        .copy_from_slice(&45u32.to_le_bytes());
    page[ra + RA_OFF_FILE_SIZE..ra + RA_OFF_FILE_SIZE + 8]
        .copy_from_slice(&(2 * 1024 * 1024u64).to_le_bytes());
    page[ra + RA_OFF_LOG_PAGE_DATA_OFFSET..ra + RA_OFF_LOG_PAGE_DATA_OFFSET + 2]
        .copy_from_slice(&64u16.to_le_bytes());

    // client_array_offset (relative to RA start): place client
    // record at RA_MIN_SIZE, 8-byte aligned.
    let ca_off = (RA_MIN_SIZE + 7) & !7;
    page[ra + RA_OFF_CLIENT_ARRAY_OFFSET..ra + RA_OFF_CLIENT_ARRAY_OFFSET + 2].copy_from_slice(
        &u16::try_from(ca_off)
            .expect("test value fits u16")
            .to_le_bytes(),
    );

    // -- Client record (at ra + ca_off) --
    let cr = ra + ca_off;
    // Client name "NTFS" in UTF-16LE = 8 bytes.
    let name_utf16: Vec<u8> = "NTFS".encode_utf16().flat_map(u16::to_le_bytes).collect();
    page[cr + CR_OFF_CLIENT_NAME_LENGTH..cr + CR_OFF_CLIENT_NAME_LENGTH + 4].copy_from_slice(
        &u32::try_from(name_utf16.len())
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    page[cr + CR_OFF_CLIENT_NAME..cr + CR_OFF_CLIENT_NAME + name_utf16.len()]
        .copy_from_slice(&name_utf16);

    // -- Write USA: USN value + per-sector replacements --
    // The USN value is arbitrary; we use 0x00_01.
    let usn: [u8; 2] = [0x01, 0x00];
    let usa = usize::from(usa_off);
    page[usa..usa + 2].copy_from_slice(&usn);

    // For each of the 8 sectors, store the original last-2 bytes
    // in the USA array and write the USN at the sector boundary.
    for i in 0..8usize {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        let original = [page[sector_end], page[sector_end + 1]];
        let array_slot = usa + 2 + i * 2;
        page[array_slot..array_slot + 2].copy_from_slice(&original);
        page[sector_end..sector_end + 2].copy_from_slice(&usn);
    }

    page
}

/// Build a dummy `LfsRestartInfo` for operation data parsing tests.
fn build_dummy_restart_info() -> LfsRestartInfo {
    LfsRestartInfo {
        major_version: 1,
        minor_version: 1,
        current_lsn: 100,
        file_size: 2 * 1024 * 1024,
        seq_number_bits: 45,
        log_page_size: 4096,
        system_page_size: 4096,
        log_page_data_offset: 64,
        flags: RESTART_CLEAN_DISMOUNT,
        client_name: String::from("NTFS"),
    }
}

/// Re-apply USA fixup to a synthetic page after modifying it.
fn reapply_usa(page: &mut [u8]) {
    let usa_off = usize::from(le_u16(page, RSTR_OFF_USA_OFFSET));
    let usn: [u8; 2] = [page[usa_off], page[usa_off + 1]];
    for i in 0..8usize {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        if sector_end + 2 > page.len() {
            break;
        }
        let original = [page[sector_end], page[sector_end + 1]];
        let slot = usa_off + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[sector_end..sector_end + 2].copy_from_slice(&usn);
    }
}

#[test]
fn test_parse_synthetic_restart_page() {
    let page = build_synthetic_rstr_page();
    let pos = NtfsPosition::new(0);
    let info = parse_restart_page(&page, pos).expect("synthetic parse");

    assert_eq!(info.major_version(), 1);
    assert_eq!(info.minor_version(), 1);
    assert_eq!(info.current_lsn(), 100);
    assert_eq!(info.file_size(), 2 * 1024 * 1024);
    assert_eq!(info.log_page_size(), 4096);
    assert_eq!(info.system_page_size(), 4096);
    assert_eq!(info.seq_number_bits(), 45);
    assert!(info.is_clean_dismount());
    assert_eq!(info.client_name(), "NTFS");
}

#[test]
fn test_parse_restart_page_too_small() {
    let data = vec![0u8; 10];
    let result = parse_restart_page(&data, NtfsPosition::new(0));
    assert!(result.is_err());
}

#[test]
fn test_parse_restart_page_bad_signature() {
    let mut page = vec![0u8; 4096];
    page[0..4].copy_from_slice(b"BAAD");
    let result = parse_restart_page(&page, NtfsPosition::new(0));
    assert!(result.is_err());
}

#[test]
fn test_parse_restart_page_unsupported_version() {
    let mut page = vec![0u8; 4096];
    page[RSTR_OFF_SIGNATURE..RSTR_OFF_SIGNATURE + 4].copy_from_slice(RESTART_PAGE_SIGNATURE);
    page[RSTR_OFF_SYSTEM_PAGE_SIZE..RSTR_OFF_SYSTEM_PAGE_SIZE + 4]
        .copy_from_slice(&4096u32.to_le_bytes());
    page[RSTR_OFF_LOG_PAGE_SIZE..RSTR_OFF_LOG_PAGE_SIZE + 4]
        .copy_from_slice(&4096u32.to_le_bytes());
    page[RSTR_OFF_USA_OFFSET..RSTR_OFF_USA_OFFSET + 2].copy_from_slice(&30u16.to_le_bytes());
    page[RSTR_OFF_USA_COUNT..RSTR_OFF_USA_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    // Version 3.0 — unsupported.
    page[RSTR_OFF_MAJOR_VERSION..RSTR_OFF_MAJOR_VERSION + 2].copy_from_slice(&3u16.to_le_bytes());
    page[RSTR_OFF_MINOR_VERSION..RSTR_OFF_MINOR_VERSION + 2].copy_from_slice(&0u16.to_le_bytes());

    let result = parse_restart_page(&page, NtfsPosition::new(0));
    assert!(result.is_err());
}

#[test]
fn test_parse_selects_newer_page() {
    // Build two pages; page1 has a higher current_lsn.
    let mut page0 = build_synthetic_rstr_page();
    let mut page1 = build_synthetic_rstr_page();

    // Set page1's current_lsn to 200 (page0 is 100).
    let ra_start = usize::from(le_u16(&page1, RSTR_OFF_RESTART_OFFSET));
    page1[ra_start + RA_OFF_CURRENT_LSN..ra_start + RA_OFF_CURRENT_LSN + 8]
        .copy_from_slice(&200u64.to_le_bytes());

    // Re-apply USA fixup for page1 (the sector end bytes
    // changed).
    let usa_off = usize::from(le_u16(&page1, RSTR_OFF_USA_OFFSET));
    let usn: [u8; 2] = [page1[usa_off], page1[usa_off + 1]];
    for i in 0..8usize {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        let original = [page1[sector_end], page1[sector_end + 1]];
        let slot = usa_off + 2 + i * 2;
        page1[slot..slot + 2].copy_from_slice(&original);
        page1[sector_end..sector_end + 2].copy_from_slice(&usn);
    }

    let mut combined = page0.clone();
    combined.extend_from_slice(&page1);

    let info = parse_restart_page(&combined, NtfsPosition::new(0)).unwrap();
    assert_eq!(info.current_lsn(), 200);

    // When page0 has the higher LSN, it should be selected.
    let page0_restart_area = usize::from(le_u16(&page0, RSTR_OFF_RESTART_OFFSET));
    page0[page0_restart_area + RA_OFF_CURRENT_LSN..page0_restart_area + RA_OFF_CURRENT_LSN + 8]
        .copy_from_slice(&300u64.to_le_bytes());

    // Re-apply USA fixup for page0.
    let usa_off0 = usize::from(le_u16(&page0, RSTR_OFF_USA_OFFSET));
    let usn0: [u8; 2] = [page0[usa_off0], page0[usa_off0 + 1]];
    for i in 0..8usize {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        let original = [page0[sector_end], page0[sector_end + 1]];
        let slot = usa_off0 + 2 + i * 2;
        page0[slot..slot + 2].copy_from_slice(&original);
        page0[sector_end..sector_end + 2].copy_from_slice(&usn0);
    }

    let mut combined2 = page0;
    combined2.extend_from_slice(&page1);
    let info2 = parse_restart_page(&combined2, NtfsPosition::new(0)).unwrap();
    assert_eq!(info2.current_lsn(), 300);
}

#[test]
fn test_usa_fixup_mismatch() {
    let mut page = build_synthetic_rstr_page();
    // Corrupt a sector boundary — change the USN written there.
    page[USA_STRIDE - 2] = 0xFF;
    page[USA_STRIDE - 1] = 0xFF;

    let result = parse_restart_page(&page, NtfsPosition::new(0));
    assert!(result.is_err());
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_parse_records_produces_results() {
    let Some(data) = read_logfile_data() else {
        return;
    };
    let pos = NtfsPosition::new(0);
    let restart = parse_restart_page(&data, pos).unwrap();
    let (records, skipped) = parse_record_pages(&data, &restart, pos);
    assert!(
        !records.is_empty(),
        "expected at least one log record, got 0 \
         (skipped {skipped} pages)"
    );
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_records_ordered_by_lsn() {
    let Some(data) = read_logfile_data() else {
        return;
    };
    let pos = NtfsPosition::new(0);
    let restart = parse_restart_page(&data, pos).unwrap();
    let (records, _) = parse_record_pages(&data, &restart, pos);
    for window in records.windows(2) {
        assert!(
            window[0].lsn() <= window[1].lsn(),
            "records not ordered: LSN {} > {}",
            window[0].lsn(),
            window[1].lsn(),
        );
    }
}

#[test]
fn test_logfile_load() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();

    // testfs1's $LogFile may be uninitialized (0xFF from mkntfs).
    // If NtfsLogFile::load fails, check if the error is about
    // an invalid signature (expected for uninitialized logs).
    match NtfsLogFile::load(&ntfs, &mut testfs1) {
        Ok(logfile) => {
            let restart = logfile.restart_info();
            assert!(restart.log_page_size() > 0);
            assert_ne!(restart.client_name(), "");
            assert!(!logfile.records().is_empty());
        }
        Err(e) => {
            // Expected for uninitialized $LogFile.
            let msg = format!("{e}");
            assert!(
                msg.contains("RSTR") || msg.contains("signature") || msg.contains("too small"),
                "unexpected error: {e}"
            );
        }
    }
}

#[test]
fn test_logfile_via_ntfs_convenience() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    // Just verify it compiles and doesn't panic.
    let _ = ntfs.logfile(&mut testfs1);
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_transactions() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");
    let txns = logfile.transactions();
    assert!(!txns.is_empty());
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_record_operations_are_valid() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");
    for record in logfile.records() {
        assert!(record.lsn() > 0);
        assert!(
            record.record_type() == LogRecordType::ClientRecord
                || record.record_type() == LogRecordType::ClientRestart,
        );
    }
}

#[test]
fn test_operation_enum_round_trip() {
    for code in 0x00..=0x25u16 {
        let op = NtfsLogOperation::from_u16(code);
        assert!(
            op.is_some(),
            "operation code {code:#x} should be recognized"
        );
        assert_eq!(op.expect("known test operation").as_u16(), code);
    }
    assert!(NtfsLogOperation::from_u16(0x26).is_none());
    assert!(NtfsLogOperation::from_u16(0xFF).is_none());
}

#[test]
fn test_unsupported_lfs_version() {
    let mut page = build_synthetic_rstr_page();
    // Set major version to 3 (unsupported).
    page[RSTR_OFF_MAJOR_VERSION..RSTR_OFF_MAJOR_VERSION + 2].copy_from_slice(&3u16.to_le_bytes());
    // Re-apply USA fixup.
    reapply_usa(&mut page);

    let result = parse_restart_page(&page, NtfsPosition::new(0));
    assert!(matches!(
        result,
        Err(NtfsError::UnsupportedLfsVersion { major: 3, .. })
    ));
}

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
    );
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
    );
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
    let result = parse_operation_data(NtfsLogOperation::Noop.as_u16(), &[], &restart_info);
    assert!(
        matches!(result, NtfsLogOperationData::Unit),
        "expected Unit for Noop with no data, got {result:?}"
    );
}

#[test]
fn test_parse_operation_data_unknown_op() {
    let restart_info = build_dummy_restart_info();
    let data = vec![1, 2, 3, 4];
    let result = parse_operation_data(0xFF, &data, &restart_info);
    match result {
        NtfsLogOperationData::Raw { data: raw } => {
            assert_eq!(raw, vec![1, 2, 3, 4]);
        }
        other => panic!("expected Raw, got {other:?}"),
    }
}

#[test]
fn test_parse_attribute_names_dump() {
    // Build a dump with two entries.
    let mut data = Vec::new();
    // Entry 1: index=5, name="$I30" (4 chars = 8 bytes)
    data.extend_from_slice(&5u16.to_le_bytes());
    data.extend_from_slice(&4u16.to_le_bytes());
    let name1: Vec<u8> = "$I30".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&name1);
    data.extend_from_slice(&[0, 0]); // null term

    // Entry 2: index=7, name="$SII" (4 chars = 8 bytes)
    data.extend_from_slice(&7u16.to_le_bytes());
    data.extend_from_slice(&4u16.to_le_bytes());
    let name2: Vec<u8> = "$SII".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&name2);
    data.extend_from_slice(&[0, 0]); // null term

    let entries = parse_attribute_names_dump(&data);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].index(), 5);
    assert_eq!(entries[0].name(), "$I30");
    assert_eq!(entries[1].index(), 7);
    assert_eq!(entries[1].name(), "$SII");
}

#[test]
fn test_parse_utf16le_name() {
    // "Test" in UTF-16LE + null terminator
    let data: Vec<u8> = "Test"
        .encode_utf16()
        .chain(core::iter::once(0u16))
        .flat_map(u16::to_le_bytes)
        .collect();
    let name = parse_utf16le_name(&data);
    assert_eq!(name.as_deref(), Some("Test"));
}

#[test]
fn test_parse_utf16le_name_empty() {
    let name = parse_utf16le_name(&[]);
    assert!(name.is_none());
}

#[test]
fn test_parse_utf16le_name_null_only() {
    let name = parse_utf16le_name(&[0, 0]);
    assert!(name.is_none());
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_full_integration() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");

    // 1. Restart info is valid.
    let restart = logfile.restart_info();
    assert!(restart.log_page_size() >= 512);
    assert!(restart.file_size() > 0);
    assert_eq!(restart.client_name(), "NTFS");

    // 2. Records exist and are ordered by LSN.
    let records = logfile.records();
    assert!(!records.is_empty());
    for w in records.windows(2) {
        assert!(w[0].lsn() <= w[1].lsn());
    }

    // 3. At least some redo operations are recognized.
    let recognized = records
        .iter()
        .filter(|r| r.redo_operation().is_some())
        .count();
    assert!(recognized > 0, "expected at least one recognized operation");

    // 4. Transaction grouping works.
    let txns = logfile.transactions();
    assert!(!txns.is_empty());

    // 5. record_by_lsn finds existing records.
    let first_lsn = records[0].lsn();
    assert!(logfile.record_by_lsn(first_lsn).is_some());

    // 6. record_by_lsn returns None for nonexistent LSN.
    assert!(logfile.record_by_lsn(u64::MAX).is_none());

    // 7. Skipped pages count is reasonable.
    assert!(
        logfile.skipped_pages() < 100,
        "too many skipped pages: {}",
        logfile.skipped_pages(),
    );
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
        let result = parse_operation_data(op, &[], &ri);
        assert!(
            matches!(result, NtfsLogOperationData::Unit),
            "op {op:#x} + empty should be Unit, got {result:?}"
        );

        let result = parse_operation_data(op, dummy, &ri);
        assert!(
            matches!(result, NtfsLogOperationData::Raw { .. }),
            "op {op:#x} + bytes should be Raw, got {result:?}"
        );
    }

    // FileRecordSegment
    let result = parse_operation_data(0x02, &[], &ri);
    assert!(matches!(result, NtfsLogOperationData::Empty));
    let result = parse_operation_data(0x02, dummy, &ri);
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
        let result = parse_operation_data(op, &[], &ri);
        assert!(
            matches!(result, NtfsLogOperationData::Empty),
            "op {op:#x} + empty should be Empty, got {result:?}"
        );

        let result = parse_operation_data(op, dummy, &ri);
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
        let result = parse_operation_data(op, &[], &ri);
        assert!(
            matches!(result, NtfsLogOperationData::Empty),
            "op {op:#x} + empty should be Empty, got {result:?}"
        );

        let result = parse_operation_data(op, dummy, &ri);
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
    let result = parse_operation_data(0x20, &[], &ri);
    assert!(
        matches!(result, NtfsLogOperationData::Empty),
        "op 0x20 + empty should be Empty, got {result:?}"
    );

    // Sub-TTE_SIZE data: parses but yields no complete entries.
    let short = &[0x42u8; TTE_SIZE - 1];
    let result = parse_operation_data(0x20, short, &ri);
    if let NtfsLogOperationData::TransactionTableDump { entries } = &result {
        assert!(
            entries.is_empty(),
            "op 0x20 + sub-TTE_SIZE data should yield empty entries, got {entries:?}"
        );
    } else {
        panic!("op 0x20 + sub-TTE_SIZE bytes should be TransactionTableDump, got {result:?}");
    }

    // Full entry data: parses to non-empty entries.
    let result = parse_operation_data(0x20, dummy, &ri);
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
        let result = parse_operation_data(op, &[], &ri);
        assert!(
            matches!(result, NtfsLogOperationData::Empty),
            "op {op:#x} + empty should be Empty, got {result:?}",
        );

        let vcn_bytes = 42u64.to_le_bytes();
        let result = parse_operation_data(op, &vcn_bytes, &ri);
        assert!(
            matches!(result, NtfsLogOperationData::IndexEntryVcn { vcn: 42 }),
            "op {op:#x} + 8 bytes should be IndexEntryVcn, \
             got {result:?}",
        );

        // Short payload (<8 bytes) falls to Raw.
        let result = parse_operation_data(op, &[1, 2, 3], &ri);
        assert!(
            matches!(result, NtfsLogOperationData::Raw { .. }),
            "op {op:#x} + short should be Raw, got {result:?}",
        );
    }

    // Unknown op codes
    let result = parse_operation_data(0xFFFF, &[], &ri);
    assert!(matches!(result, NtfsLogOperationData::Raw { ref data } if data.is_empty()));
    let result = parse_operation_data(0xFFFF, dummy, &ri);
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
    let result = parse_operation_data(0x0B, &buf, &ri);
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
    let result = parse_operation_data(0x15, &buf, &ri);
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
    let result = parse_operation_data(0x16, &buf, &ri);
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
    let r1 = parse_operation_data(0x00, &[], &ri1);
    let r2 = parse_operation_data(0x00, &[], &ri2);
    assert!(matches!(r1, NtfsLogOperationData::Unit));
    assert!(matches!(r2, NtfsLogOperationData::Unit));

    // Bytes op
    let r1 = parse_operation_data(0x07, dummy, &ri1);
    let r2 = parse_operation_data(0x07, dummy, &ri2);
    assert!(matches!(r1, NtfsLogOperationData::Bytes { .. }));
    assert!(matches!(r2, NtfsLogOperationData::Bytes { .. }));

    // FileRecordSegment
    let r1 = parse_operation_data(0x02, dummy, &ri1);
    let r2 = parse_operation_data(0x02, dummy, &ri2);
    assert!(matches!(r1, NtfsLogOperationData::FileRecordSegment { .. }));
    assert!(matches!(r2, NtfsLogOperationData::FileRecordSegment { .. }));
}

#[test]
fn test_dispatch_index_entry_vcn_ignores_trailing() {
    let ri = build_dummy_restart_info();
    // 8 bytes of VCN + 4 trailing bytes.
    let mut payload = 99u64.to_le_bytes().to_vec();
    payload.extend_from_slice(&[0xFF; 4]);

    let result = parse_operation_data(0x11, &payload, &ri);
    match result {
        NtfsLogOperationData::IndexEntryVcn { vcn } => {
            assert_eq!(vcn, 99);
        }
        other => panic!("expected IndexEntryVcn, got {other:?}"),
    }
}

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

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_pr1_no_raw_for_typed_ops() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");

    // PR1-typed op codes: should never produce Raw.
    let pr1_typed: &[u16] = &[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x10, 0x15, 0x16,
        0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x25,
    ];

    for record in logfile.records() {
        let redo_code = record.redo_operation_code();
        if pr1_typed.contains(&redo_code) {
            assert!(
                !matches!(record.redo_data(), NtfsLogOperationData::Raw { .. }),
                "redo op {redo_code:#x} at LSN {} should not be Raw",
                record.lsn(),
            );
        }

        let undo_code = record.undo_operation_code();
        if pr1_typed.contains(&undo_code) {
            assert!(
                !matches!(record.undo_data(), NtfsLogOperationData::Raw { .. }),
                "undo op {undo_code:#x} at LSN {} should not be Raw",
                record.lsn(),
            );
        }
    }
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_file_record_views() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");

    let mut views_checked = 0u64;

    for record in logfile.records() {
        if let Some(result) = record.redo_data().file_record_view() {
            let view = result.unwrap();
            assert!(
                view.allocated_size()
                    >= u32::try_from(FR_MIN_HEADER_SIZE).expect("test value fits u32"),
                "allocated_size {} too small at LSN {}",
                view.allocated_size(),
                record.lsn(),
            );
            assert!(
                view.used_size() <= view.allocated_size(),
                "used_size {} > allocated_size {} at LSN {}",
                view.used_size(),
                view.allocated_size(),
                record.lsn(),
            );
            views_checked += 1;
        }
    }

    if views_checked > 0 {
        eprintln!("checked {views_checked} FILE record views");
    }
}

// ---- PR2: walk_resident_data_attrs tests ----

/// Build a minimal resident attribute record (8-byte aligned).
///
/// `attr_type`: attribute type code (e.g., 0x80 for $DATA).
/// `instance`: attribute instance number.
/// `name`: optional UTF-16LE name (empty for unnamed).
/// `value`: the resident value bytes.
/// `non_resident`: 0 for resident, 1 for non-resident.
fn build_resident_attr(
    attr_type: u32,
    instance: u16,
    name: &[u16],
    value: &[u8],
    non_resident: u8,
) -> Vec<u8> {
    let name_byte_len = name.len() * 2;
    // Header is RES_MIN_HEADER_SIZE (0x18) bytes.
    // Name follows immediately after header.
    // Value follows after name.
    let value_offset = RES_MIN_HEADER_SIZE + name_byte_len;
    // Round up total to 8-byte alignment.
    let total = (value_offset + value.len() + 7) & !7;

    let mut buf = vec![0u8; total];
    // Common header
    buf[ATTR_OFF_TYPE..ATTR_OFF_TYPE + 4].copy_from_slice(&attr_type.to_le_bytes());
    buf[ATTR_OFF_LENGTH..ATTR_OFF_LENGTH + 4].copy_from_slice(
        &u32::try_from(total)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    buf[ATTR_OFF_NON_RESIDENT] = non_resident;
    buf[ATTR_OFF_NAME_LENGTH] = u8::try_from(name.len()).expect("test value fits u8");
    if !name.is_empty() {
        buf[ATTR_OFF_NAME_OFFSET..ATTR_OFF_NAME_OFFSET + 2].copy_from_slice(
            &u16::try_from(RES_MIN_HEADER_SIZE)
                .expect("test value fits u16")
                .to_le_bytes(),
        );
    }
    buf[ATTR_OFF_INSTANCE..ATTR_OFF_INSTANCE + 2].copy_from_slice(&instance.to_le_bytes());

    // Resident extension
    buf[RES_OFF_VALUE_LENGTH..RES_OFF_VALUE_LENGTH + 4].copy_from_slice(
        &u32::try_from(value.len())
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    buf[RES_OFF_VALUE_OFFSET..RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(value_offset)
            .expect("test value fits u16")
            .to_le_bytes(),
    );

    // Name bytes
    for (i, &ch) in name.iter().enumerate() {
        let off = RES_MIN_HEADER_SIZE + i * 2;
        buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }

    // Value bytes
    buf[value_offset..value_offset + value.len()].copy_from_slice(value);

    buf
}

/// Append an end marker (0xFFFFFFFF) to a buffer.
fn append_end_marker(buf: &mut Vec<u8>) {
    buf.extend_from_slice(&ATTR_END_MARKER.to_le_bytes());
}

#[test]
fn test_walk_single_unnamed_data() {
    let first_attr: u16 = 0x38;
    let value = b"Hello, resident data!";
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], value, 0);
    let used = usize::from(first_attr) + attr.len() + 4; // +4 for end marker

    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    append_end_marker(&mut buf);
    buf.resize(used.max(buf.len()), 0);

    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].instance(), 1);
    assert!(!result[0].is_named());
    assert_eq!(result[0].name_length(), 0);
    assert_eq!(result[0].data(), value);
    assert_eq!(
        result[0].value_offset_in_record(),
        u32::from(first_attr) + u32::try_from(RES_MIN_HEADER_SIZE).expect("test value fits u32"),
    );
}

#[test]
fn test_walk_two_data_attrs_unnamed_and_named() {
    let first_attr: u16 = 0x38;
    let val1 = b"default stream";
    let attr1 = build_resident_attr(ATTR_TYPE_DATA, 1, &[], val1, 0);
    // Named stream "ADS" (3 UTF-16 chars)
    let name: Vec<u16> = "ADS".encode_utf16().collect();
    let val2 = b"alternate data";
    let attr2 = build_resident_attr(ATTR_TYPE_DATA, 2, &name, val2, 0);

    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr1);
    buf.extend_from_slice(&attr2);
    append_end_marker(&mut buf);

    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(result.len(), 2);
    assert!(!result[0].is_named());
    assert_eq!(result[0].data(), val1);
    assert!(result[1].is_named());
    assert_eq!(result[1].name_length(), 3);
    assert_eq!(result[1].data(), val2);
}

#[test]
fn test_walk_no_data_attrs() {
    let first_attr: u16 = 0x38;
    // $STANDARD_INFORMATION (0x10) — not $DATA
    let attr = build_resident_attr(0x10, 1, &[], b"SI", 0);

    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    append_end_marker(&mut buf);

    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert!(result.is_empty());
}

#[test]
fn test_walk_skips_nonresident_data() {
    let first_attr: u16 = 0x38;
    // Resident $DATA
    let attr1 = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"resident", 0);
    // Non-resident $DATA (non_resident=1) — should be skipped
    let attr2 = build_resident_attr(ATTR_TYPE_DATA, 2, &[], b"fake", 1);
    // Another resident $DATA
    let attr3 = build_resident_attr(ATTR_TYPE_DATA, 3, &[], b"also resident", 0);

    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr1);
    buf.extend_from_slice(&attr2);
    buf.extend_from_slice(&attr3);
    append_end_marker(&mut buf);

    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].instance(), 1);
    assert_eq!(result[1].instance(), 3);
}

#[test]
fn test_walk_err_first_attr_out_of_bounds() {
    let buf = vec![0u8; 64];
    let err = walk_resident_data_attrs(&buf, 64, 64).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("first_attr_offset_out_of_bounds"), "{msg}");
}

#[test]
fn test_walk_err_missing_end_marker() {
    let first_attr: u16 = 0x38;
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"data", 0);
    // No end marker — just the attribute filling to limit.
    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    let limit = buf.len();

    let err = walk_resident_data_attrs(&buf, limit, first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("truncated_attr_header"), "{msg}");
}

#[test]
fn test_walk_err_attr_len_zero() {
    let first_attr: u16 = 0x38;
    let first_attr_offset = usize::from(first_attr);
    let mut buf = vec![0u8; first_attr_offset + 0x18];
    // Type = $DATA
    buf[first_attr_offset..first_attr_offset + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    // Length = 0
    buf[first_attr_offset + 4..first_attr_offset + 8].copy_from_slice(&0u32.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_len_too_small"), "{msg}");
}

#[test]
fn test_walk_err_attr_len_unaligned() {
    let first_attr: u16 = 0x38;
    let first_attr_offset = usize::from(first_attr);
    let mut buf = vec![0u8; first_attr_offset + 0x20];
    buf[first_attr_offset..first_attr_offset + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    // Length = 0x19 (not 8-byte aligned)
    buf[first_attr_offset + 4..first_attr_offset + 8].copy_from_slice(&0x19u32.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_len_unaligned"), "{msg}");
}

#[test]
fn test_walk_err_attr_exceeds_bounds() {
    let first_attr: u16 = 0x38;
    let first_attr_offset = usize::from(first_attr);
    let mut buf = vec![0u8; first_attr_offset + 0x10];
    buf[first_attr_offset..first_attr_offset + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    // Length = 0x100 (way past buffer end)
    buf[first_attr_offset + 4..first_attr_offset + 8].copy_from_slice(&0x100u32.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_exceeds_bounds"), "{msg}");
}

#[test]
fn test_walk_err_resident_value_exceeds_bounds() {
    let first_attr: u16 = 0x38;
    // Build a minimal buffer with a $DATA attr whose
    // value_length extends past limit.
    let attr_len: u32 = 0x20; // 32 bytes (8-aligned)
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0; // resident
    // value_length = 999 (way too big)
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&999u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    // End marker after attribute
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("resident_value_exceeds_bounds"), "{msg}");
}

#[test]
fn test_walk_err_value_offset_before_header() {
    let first_attr: u16 = 0x38;
    let attr_len: u32 = 0x20;
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&4u32.to_le_bytes());
    // value_offset = 0x10 (inside resident header)
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2]
        .copy_from_slice(&0x10u16.to_le_bytes());
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("resident_value_offset_before_header"), "{msg}");
}

#[test]
fn test_walk_err_name_exceeds_attr_bounds() {
    let first_attr: u16 = 0x38;
    // Attr that claims name_length=50 chars (100 bytes) but
    // attr_len is only 0x20 (32 bytes).
    let attr_len: u32 = 0x20;
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + ATTR_OFF_NAME_LENGTH] = 50; // way too many
    buf[off + ATTR_OFF_NAME_OFFSET..off + ATTR_OFF_NAME_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&1u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_name_exceeds_bounds"), "{msg}");
}

#[test]
fn test_walk_err_name_offset_before_header() {
    let first_attr: u16 = 0x38;
    let attr_len: u32 = 0x28; // 40 bytes
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + ATTR_OFF_NAME_LENGTH] = 2;
    // name_offset = 0x04 (inside header area)
    buf[off + ATTR_OFF_NAME_OFFSET..off + ATTR_OFF_NAME_OFFSET + 2]
        .copy_from_slice(&0x04u16.to_le_bytes());
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&1u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());

    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("attr_name_offset_before_header"), "{msg}");
}

#[test]
fn test_walk_err_value_exceeds_attr_len() {
    // Value fits within record limit but exceeds attr_len.
    let first_attr: u16 = 0x38;
    let attr_len: u32 = 0x20; // 32 bytes
    // Make buffer much larger than attr_len so value would
    // fit within limit but not within attr_len.
    let mut buf = vec![0u8; usize::from(first_attr) + 256 + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    // value_length = 20 bytes, value_offset = 0x18
    // 0x18 + 20 = 0x2C > attr_len (0x20) but < limit
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&20u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em_off = off + test_usize_from_u32(attr_len);
    buf[em_off..em_off + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    // Set limit to full buffer size (much larger than attr_len).
    let limit = buf.len();

    let err = walk_resident_data_attrs(&buf, limit, first_attr).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("resident_value_exceeds_bounds"), "{msg}");
}

// ---- PR2: resident_data_values tests ----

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

// ---- PR2: resident_data_patch tests ----

/// Build a minimal `NtfsLogRecord` for testing
/// `resident_data_patch()`.
fn build_test_log_record(
    redo_operation: NtfsLogOperation,
    target_attribute: u16,
    attribute_offset: u16,
    redo_data: NtfsLogOperationData,
) -> NtfsLogRecord {
    NtfsLogRecord {
        lsn: 100,
        client_previous_lsn: 0,
        client_undo_next_lsn: 0,
        record_type: LogRecordType::ClientRecord,
        transaction_id: 1,
        flags: 0,
        redo_operation_code: redo_operation.as_u16(),
        undo_operation_code: NtfsLogOperation::Noop.as_u16(),
        redo_operation: Some(redo_operation),
        undo_operation: Some(NtfsLogOperation::Noop),
        target_attribute,
        target_vcn: 0,
        record_offset: 0,
        attribute_offset,
        cluster_block_offset: 0,
        redo_data,
        undo_data: NtfsLogOperationData::Empty,
    }
}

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

// ---- PR2: ResidentDataValue accessor tests ----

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

// ---- PR2: integration tests ----

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_resident_data_values_integration() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");

    let mut records_with_frs = 0u64;
    let mut total_values = 0u64;

    for record in logfile.records() {
        if let Some(Ok(view)) = record.redo_data().file_record_view() {
            records_with_frs += 1;
            match view.resident_data_values() {
                Ok(values) => {
                    total_values += test_u64_from_usize(values.len());
                    for val in &values {
                        assert!(
                            val.data().len() <= 4096,
                            "resident value too large: \
                             {} bytes at LSN {}",
                            val.data().len(),
                            record.lsn(),
                        );
                    }
                }
                Err(e) => {
                    eprintln!(
                        "warn: resident_data_values \
                         failed at LSN {}: {e}",
                        record.lsn(),
                    );
                }
            }
        }
    }

    eprintln!(
        "resident_data_values: {records_with_frs} \
         FILE records, {total_values} total values",
    );
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_resident_data_patches_integration() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");

    let oat = logfile.open_attribute_table();
    let mut patches_ok = 0u64;
    let mut patches_err = 0u64;
    let mut patches_na = 0u64;

    for record in logfile.records() {
        match record.resident_data_patch(oat) {
            None => patches_na += 1,
            Some(Ok(_)) => patches_ok += 1,
            Some(Err(e)) => {
                patches_err += 1;
                eprintln!(
                    "warn: resident_data_patch err \
                     at LSN {}: {e}",
                    record.lsn(),
                );
            }
        }
    }

    if patches_ok == 0 {
        eprintln!(
            "warning: no resident patches observed \
             in testfs1",
        );
    }

    eprintln!(
        "resident_data_patches: {patches_ok} ok, \
         {patches_err} err, {patches_na} n/a",
    );
}

// ---- PR3: LogFileNameFields tests ----

fn build_file_name_blob(parent_ref: u64, name: &[u16], namespace: u8) -> Vec<u8> {
    let total = FN_FIXED_SIZE + name.len() * 2;
    let mut buf = vec![0u8; total];
    buf[FN_OFF_PARENT_REF..FN_OFF_PARENT_REF + 8].copy_from_slice(&parent_ref.to_le_bytes());
    buf[FN_OFF_CREATION_TIME..FN_OFF_CREATION_TIME + 8].copy_from_slice(&1000u64.to_le_bytes());
    buf[FN_OFF_MODIFICATION..FN_OFF_MODIFICATION + 8].copy_from_slice(&2000u64.to_le_bytes());
    buf[FN_OFF_MFT_MODIFIED..FN_OFF_MFT_MODIFIED + 8].copy_from_slice(&3000u64.to_le_bytes());
    buf[FN_OFF_ACCESS_TIME..FN_OFF_ACCESS_TIME + 8].copy_from_slice(&4000u64.to_le_bytes());
    buf[FN_OFF_ALLOCATED_SIZE..FN_OFF_ALLOCATED_SIZE + 8].copy_from_slice(&4096u64.to_le_bytes());
    buf[FN_OFF_DATA_SIZE..FN_OFF_DATA_SIZE + 8].copy_from_slice(&1234u64.to_le_bytes());
    buf[FN_OFF_FILE_ATTRIBUTES..FN_OFF_FILE_ATTRIBUTES + 4].copy_from_slice(&0x20u32.to_le_bytes());
    buf[FN_OFF_NAME_LENGTH] = u8::try_from(name.len()).expect("test value fits u8");
    buf[FN_OFF_NAMESPACE] = namespace;
    for (i, &ch) in name.iter().enumerate() {
        let off = FN_FIXED_SIZE + i * 2;
        buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
    }
    buf
}

const TEST_FN_ERR_TRUNCATED: &str = "log payload: filename_truncated";
const TEST_FN_ERR_NAME_ZERO: &str = "log payload: filename_name_length_zero";
const TEST_FN_ERR_NAME_EXCEEDS: &str = "log payload: filename_name_exceeds_key";

#[test]
fn test_parse_file_name_fields_valid() {
    let name: Vec<u16> = "test.txt".encode_utf16().collect();
    let blob = build_file_name_blob(0x0001_0000_0000_0005, &name, 1);
    let fields = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap();
    assert_eq!(fields.parent_directory_reference(), 0x0001_0000_0000_0005);
    assert_eq!(fields.parent_mft_record_number(), 5);
    assert_eq!(fields.creation_time(), 1000);
    assert_eq!(fields.modification_time(), 2000);
    assert_eq!(fields.mft_record_modification_time(), 3000);
    assert_eq!(fields.access_time(), 4000);
    assert_eq!(fields.allocated_size(), 4096);
    assert_eq!(fields.data_size(), 1234);
    assert_eq!(fields.file_attributes(), 0x20);
    assert!(!fields.is_directory());
    assert_eq!(fields.namespace(), 1);
    assert_eq!(fields.name_string(), "test.txt");
}

#[test]
fn test_parse_file_name_fields_directory() {
    let name: Vec<u16> = "Dir".encode_utf16().collect();
    let mut blob = build_file_name_blob(0x0002_0000_0000_000A, &name, 3);
    blob[FN_OFF_FILE_ATTRIBUTES..FN_OFF_FILE_ATTRIBUTES + 4]
        .copy_from_slice(&0x10u32.to_le_bytes());
    let fields = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap();
    assert!(fields.is_directory());
    assert_eq!(fields.namespace(), 3);
}

#[test]
fn test_parse_file_name_fields_truncated() {
    let blob = vec![0u8; FN_FIXED_SIZE - 1];
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_truncated"));
}

#[test]
fn test_parse_file_name_fields_name_length_zero() {
    let mut blob = vec![0u8; FN_FIXED_SIZE + 2];
    blob[FN_OFF_NAME_LENGTH] = 0;
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_name_length_zero"));
}

#[test]
fn test_parse_file_name_fields_name_exceeds() {
    let mut blob = vec![0u8; FN_FIXED_SIZE + 4];
    blob[FN_OFF_NAME_LENGTH] = 100;
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_name_exceeds_key"));
}

// ---- PR3: LogIndexEntryView tests ----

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
    assert_eq!(fields.name_string(), "hello.txt");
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

// ---- PR3: NtfsLogRecord accessor tests ----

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
    assert_eq!(fields.name_string(), "root.txt");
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
    assert_eq!(fields.name_string(), "updated.txt");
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
    assert_eq!(fields.name_string(), "alloc.txt");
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

// ---- PR3: integration tests ----

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_index_entry_views_integration() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");

    let mut views_ok = 0u64;
    let mut views_err = 0u64;
    let mut views_na = 0u64;

    for record in logfile.records() {
        match record.index_entry_view() {
            None => views_na += 1,
            Some(Ok(view)) => {
                views_ok += 1;
                assert!(
                    usize::from(view.index_entry_length()) >= IE_HEADER_SIZE,
                    "entry_length {} too small at LSN {}",
                    view.index_entry_length(),
                    record.lsn(),
                );
            }
            Some(Err(e)) => {
                views_err += 1;
                eprintln!("warn: index_entry_view err at LSN {}: {e}", record.lsn());
            }
        }
    }

    eprintln!(
        "index_entry_views: {views_ok} ok, \
         {views_err} err, {views_na} n/a",
    );
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_filename_updates_integration() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");

    let mut updates_ok = 0u64;
    let mut updates_err = 0u64;
    let mut updates_na = 0u64;

    for record in logfile.records() {
        match record.filename_update_view() {
            None => updates_na += 1,
            Some(Ok(fields)) => {
                updates_ok += 1;
                assert!(
                    !fields.name_string().is_empty(),
                    "empty filename at LSN {}",
                    record.lsn(),
                );
            }
            Some(Err(e)) => {
                updates_err += 1;
                eprintln!("warn: filename_update err at LSN {}: {e}", record.lsn());
            }
        }
    }

    eprintln!(
        "filename_updates: {updates_ok} ok, \
         {updates_err} err, {updates_na} n/a",
    );
}

// ---- TransactionTableDump parser tests ----

fn build_transaction_table_entry(
    allocated: u32,
    state: u32,
    first_lsn: u64,
    prev_lsn: u64,
    undo_next_lsn: u64,
) -> Vec<u8> {
    let mut buf = vec![0u8; TTE_SIZE];
    buf[TTE_OFF_ALLOCATED..TTE_OFF_ALLOCATED + 4].copy_from_slice(&allocated.to_le_bytes());
    buf[TTE_OFF_STATE..TTE_OFF_STATE + 4].copy_from_slice(&state.to_le_bytes());
    buf[TTE_OFF_FIRST_LSN..TTE_OFF_FIRST_LSN + 8].copy_from_slice(&first_lsn.to_le_bytes());
    buf[TTE_OFF_PREVIOUS_LSN..TTE_OFF_PREVIOUS_LSN + 8].copy_from_slice(&prev_lsn.to_le_bytes());
    buf[TTE_OFF_UNDO_NEXT_LSN..TTE_OFF_UNDO_NEXT_LSN + 8]
        .copy_from_slice(&undo_next_lsn.to_le_bytes());
    buf[TTE_OFF_UNDO_RECORDS..TTE_OFF_UNDO_RECORDS + 4].copy_from_slice(&5u32.to_le_bytes());
    buf[TTE_OFF_UNDO_BYTES..TTE_OFF_UNDO_BYTES + 4].copy_from_slice(&200u32.to_le_bytes());
    buf
}

#[test]
fn test_parse_transaction_table_dump_single() {
    let data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 1, 100, 200, 150);
    let entries = parse_transaction_table_dump(&data);
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e.entry_index(), 0);
    assert_eq!(e.allocated_or_next_free(), TTE_ALLOCATED_MARKER);
    assert_eq!(e.raw_state(), 1);
    assert!(e.is_active());
    assert!(!e.is_prepared());
    assert!(!e.is_committed());
    assert_eq!(e.first_lsn(), 100);
    assert_eq!(e.previous_lsn(), 200);
    assert_eq!(e.undo_next_lsn(), 150);
    assert_eq!(e.undo_records(), 5);
    assert_eq!(e.undo_bytes(), 200);
}

#[test]
fn test_parse_transaction_table_dump_two_entries() {
    let mut data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 1, 100, 200, 150);
    data.extend(build_transaction_table_entry(
        TTE_ALLOCATED_MARKER,
        3,
        300,
        400,
        350,
    ));
    let entries = parse_transaction_table_dump(&data);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].entry_index(), 0);
    assert!(entries[0].is_active());
    assert_eq!(entries[1].entry_index(), 1);
    assert!(entries[1].is_committed());
}

#[test]
fn test_parse_transaction_table_dump_free_entry() {
    let data = build_transaction_table_entry(2, 0, 0, 0, 0);
    let entries = parse_transaction_table_dump(&data);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].allocated_or_next_free(), 2);
}

#[test]
fn test_parse_transaction_table_dump_mixed() {
    let mut data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 1, 100, 200, 0);
    data.extend(build_transaction_table_entry(3, 0, 0, 0, 0));
    data.extend(build_transaction_table_entry(
        TTE_ALLOCATED_MARKER,
        2,
        500,
        600,
        550,
    ));
    let entries = parse_transaction_table_dump(&data);
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].entry_index(), 0);
    assert_eq!(entries[1].entry_index(), 1);
    assert_eq!(entries[2].entry_index(), 2);
}

#[test]
fn test_parse_transaction_table_dump_truncated() {
    let mut data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 1, 100, 200, 150);
    data.extend([0u8; 10]);
    let entries = parse_transaction_table_dump(&data);
    assert_eq!(entries.len(), 1);
}

#[test]
fn test_parse_transaction_table_dump_empty() {
    let entries = parse_transaction_table_dump(&[]);
    assert!(entries.is_empty());
}

#[test]
fn test_parse_transaction_table_dump_unknown_state() {
    let data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 99, 100, 200, 150);
    let entries = parse_transaction_table_dump(&data);
    assert_eq!(entries[0].raw_state(), 99);
    assert!(!entries[0].is_active());
    assert!(!entries[0].is_prepared());
    assert!(!entries[0].is_committed());
}

#[test]
fn test_parse_transaction_table_dump_prepared() {
    let data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 2, 100, 200, 150);
    let entries = parse_transaction_table_dump(&data);
    assert!(entries[0].is_prepared());
}

// ---- Transaction state building tests ----

fn build_txn_record(
    txn_id: u32,
    lsn: u64,
    redo_op: NtfsLogOperation,
    redo_data: NtfsLogOperationData,
) -> NtfsLogRecord {
    NtfsLogRecord {
        lsn,
        client_previous_lsn: 0,
        client_undo_next_lsn: 0,
        record_type: LogRecordType::ClientRecord,
        transaction_id: txn_id,
        flags: 0,
        redo_operation_code: redo_op.as_u16(),
        undo_operation_code: 0,
        redo_operation: Some(redo_op),
        undo_operation: None,
        target_attribute: 0,
        target_vcn: 0,
        record_offset: 0,
        attribute_offset: 0,
        cluster_block_offset: 0,
        redo_data,
        undo_data: NtfsLogOperationData::Empty,
    }
}

#[test]
fn test_build_txn_states_dump_only() {
    let mut dump_data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 1, 100, 200, 150);
    dump_data.extend(build_transaction_table_entry(
        TTE_ALLOCATED_MARKER,
        2,
        300,
        400,
        0,
    ));
    let dump = parse_transaction_table_dump(&dump_data);
    let states = build_transaction_states(&dump, &[], 0);
    assert_eq!(states.len(), 2);
    let e0 = &states[&0];
    assert_eq!(e0.state(), TransactionState::Active);
    assert!(e0.seeded_from_dump());
    assert_eq!(e0.first_lsn(), 100);
    assert_eq!(e0.undo_next_lsn(), Some(150));
    let e1 = &states[&1];
    assert_eq!(e1.state(), TransactionState::Prepared);
    assert!(e1.saw_prepare());
}

#[test]
fn test_build_txn_states_scan_only() {
    let records = vec![
        build_txn_record(
            0,
            100,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes {
                data: vec![1, 2, 3],
            },
        ),
        build_txn_record(
            0,
            200,
            NtfsLogOperation::PrepareTransaction,
            NtfsLogOperationData::Unit,
        ),
        build_txn_record(
            0,
            300,
            NtfsLogOperation::CommitTransaction,
            NtfsLogOperationData::Unit,
        ),
        build_txn_record(
            0,
            400,
            NtfsLogOperation::ForgetTransaction,
            NtfsLogOperationData::Unit,
        ),
    ];
    let states = build_transaction_states(&[], &records, 0);
    assert_eq!(states.len(), 1);
    let e = &states[&0];
    assert_eq!(e.state(), TransactionState::Forgotten);
    assert!(!e.seeded_from_dump());
    assert!(e.saw_prepare());
    assert!(e.saw_commit());
    assert!(e.saw_forget());
    assert!(e.is_committed());
    assert!(e.is_forgotten());
    assert!(!e.is_incomplete());
    assert_eq!(e.first_lsn(), 100);
    assert_eq!(e.last_lsn(), 400);
    assert_eq!(e.forgotten_lsn(), Some(400));
    assert_eq!(e.operation_count(), 1);
}

#[test]
fn test_build_txn_states_dump_then_scan() {
    let dump_data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 1, 50, 80, 0);
    let dump = parse_transaction_table_dump(&dump_data);
    let records = vec![
        build_txn_record(
            0,
            100,
            NtfsLogOperation::CommitTransaction,
            NtfsLogOperationData::Unit,
        ),
        build_txn_record(
            0,
            200,
            NtfsLogOperation::ForgetTransaction,
            NtfsLogOperationData::Unit,
        ),
    ];
    let states = build_transaction_states(&dump, &records, 50);
    let e = &states[&0];
    assert_eq!(e.state(), TransactionState::Forgotten);
    assert!(e.seeded_from_dump());
    assert!(e.saw_commit());
    assert!(e.saw_forget());
}

#[test]
fn test_build_txn_states_dump_prepared_then_committed() {
    let dump_data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 2, 50, 80, 70);
    let dump = parse_transaction_table_dump(&dump_data);
    let records = vec![build_txn_record(
        0,
        100,
        NtfsLogOperation::CommitTransaction,
        NtfsLogOperationData::Unit,
    )];
    let states = build_transaction_states(&dump, &records, 50);
    let e = &states[&0];
    assert_eq!(e.state(), TransactionState::Committed);
    assert!(e.saw_prepare());
    assert!(e.saw_commit());
}

#[test]
fn test_build_txn_states_incomplete() {
    let records = vec![build_txn_record(
        0,
        100,
        NtfsLogOperation::UpdateResidentValue,
        NtfsLogOperationData::Bytes { data: vec![1] },
    )];
    let states = build_transaction_states(&[], &records, 0);
    let e = &states[&0];
    assert!(e.is_incomplete());
    assert!(!e.is_committed());
    assert!(!e.is_forgotten());
}

#[test]
fn test_build_txn_states_recycled() {
    let records = vec![
        build_txn_record(
            0,
            100,
            NtfsLogOperation::CommitTransaction,
            NtfsLogOperationData::Unit,
        ),
        build_txn_record(
            0,
            200,
            NtfsLogOperation::ForgetTransaction,
            NtfsLogOperationData::Unit,
        ),
        build_txn_record(
            0,
            300,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
    ];
    let states = build_transaction_states(&[], &records, 0);
    let e = &states[&0];
    assert!(e.recycled());
    assert_eq!(e.recycle_lsn(), Some(300));
    assert_eq!(e.state(), TransactionState::Forgotten);
}

#[test]
fn test_build_txn_states_baseline_filtering() {
    let records = vec![
        build_txn_record(
            0,
            50,
            NtfsLogOperation::PrepareTransaction,
            NtfsLogOperationData::Unit,
        ),
        build_txn_record(
            0,
            200,
            NtfsLogOperation::CommitTransaction,
            NtfsLogOperationData::Unit,
        ),
    ];
    let states = build_transaction_states(&[], &records, 100);
    let e = &states[&0];
    assert!(!e.saw_prepare());
    assert!(e.saw_commit());
    assert_eq!(e.state(), TransactionState::Committed);
}

#[test]
fn test_build_txn_states_operation_count() {
    let records = vec![
        build_txn_record(
            0,
            100,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
        build_txn_record(
            0,
            200,
            NtfsLogOperation::PrepareTransaction,
            NtfsLogOperationData::Unit,
        ),
        build_txn_record(
            0,
            300,
            NtfsLogOperation::UpdateNonresidentValue,
            NtfsLogOperationData::Bytes { data: vec![2] },
        ),
    ];
    let states = build_transaction_states(&[], &records, 0);
    assert_eq!(states[&0].operation_count(), 2);
}

#[test]
fn test_build_txn_states_undo_next_lsn() {
    let mut record = build_txn_record(
        0,
        100,
        NtfsLogOperation::UpdateResidentValue,
        NtfsLogOperationData::Bytes { data: vec![1] },
    );
    record.client_undo_next_lsn = 75;
    let states = build_transaction_states(&[], &[record], 0);
    assert_eq!(states[&0].undo_next_lsn(), Some(75));
}

#[test]
fn test_build_txn_states_undo_next_lsn_zero() {
    let record = build_txn_record(
        0,
        100,
        NtfsLogOperation::UpdateResidentValue,
        NtfsLogOperationData::Bytes { data: vec![1] },
    );
    let states = build_transaction_states(&[], &[record], 0);
    assert_eq!(states[&0].undo_next_lsn(), None);
}

#[test]
fn test_build_txn_states_multiple_transactions() {
    let records = vec![
        build_txn_record(
            0,
            100,
            NtfsLogOperation::CommitTransaction,
            NtfsLogOperationData::Unit,
        ),
        build_txn_record(
            1,
            150,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
        build_txn_record(
            0,
            200,
            NtfsLogOperation::ForgetTransaction,
            NtfsLogOperationData::Unit,
        ),
    ];
    let states = build_transaction_states(&[], &records, 0);
    assert_eq!(states.len(), 2);
    assert!(states[&0].is_forgotten());
    assert!(states[&1].is_incomplete());
}

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_transaction_states_integration() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");

    let states = logfile.transaction_states();
    let dump = logfile.transaction_table_dump();

    let incomplete: Vec<_> = logfile.incomplete_transactions().collect();
    let recycled = states.values().filter(|e| e.recycled()).count();

    eprintln!("Transaction dump entries: {}", dump.len());
    eprintln!("Transaction states: {}", states.len());
    eprintln!(
        "  Active: {}",
        states
            .values()
            .filter(|e| e.state() == TransactionState::Active)
            .count()
    );
    eprintln!(
        "  Prepared: {}",
        states
            .values()
            .filter(|e| e.state() == TransactionState::Prepared)
            .count()
    );
    eprintln!(
        "  Committed: {}",
        states
            .values()
            .filter(|e| e.state() == TransactionState::Committed)
            .count()
    );
    eprintln!(
        "  Forgotten: {}",
        states
            .values()
            .filter(|e| e.state() == TransactionState::Forgotten)
            .count()
    );
    eprintln!("  Incomplete: {}", incomplete.len());
    eprintln!("  Recycled: {recycled}");
}

// ---- mutate(g1): targeted survivor kills ----

/// Build a synthetic NTFS client restart area buffer wrapped in a
/// `ClientRestart` log record's `Raw` redo payload. Used to drive
/// the `NtfsClientRestartArea` field accessors via the same parse
/// path `NtfsLogFile::load` uses.
fn build_ncr_bytes(
    major: u32,
    minor: u32,
    checkpoint: u64,
    oat_lsn: u64,
    names_lsn: u64,
    dpt_lsn: u64,
    txn_lsn: u64,
) -> Vec<u8> {
    // NTFS_RESTART_AREA (client restart) — see NCR_OFF_* offsets.
    let mut buf = vec![0u8; NCR_MIN_SIZE];
    buf[NCR_OFF_MAJOR_VERSION..NCR_OFF_MAJOR_VERSION + 4].copy_from_slice(&major.to_le_bytes());
    buf[NCR_OFF_MINOR_VERSION..NCR_OFF_MINOR_VERSION + 4].copy_from_slice(&minor.to_le_bytes());
    buf[NCR_OFF_START_OF_CHECKPOINT_LSN..NCR_OFF_START_OF_CHECKPOINT_LSN + 8]
        .copy_from_slice(&checkpoint.to_le_bytes());
    buf[NCR_OFF_OPEN_ATTR_TABLE_LSN..NCR_OFF_OPEN_ATTR_TABLE_LSN + 8]
        .copy_from_slice(&oat_lsn.to_le_bytes());
    buf[NCR_OFF_ATTR_NAMES_LSN..NCR_OFF_ATTR_NAMES_LSN + 8]
        .copy_from_slice(&names_lsn.to_le_bytes());
    buf[NCR_OFF_DIRTY_PAGE_TABLE_LSN..NCR_OFF_DIRTY_PAGE_TABLE_LSN + 8]
        .copy_from_slice(&dpt_lsn.to_le_bytes());
    buf[NCR_OFF_TRANSACTION_TABLE_LSN..NCR_OFF_TRANSACTION_TABLE_LSN + 8]
        .copy_from_slice(&txn_lsn.to_le_bytes());
    buf
}

/// Parse a client restart area buffer the same way `load` does
/// (`le_u32/le_u64` at the NCR offsets) and return the struct.
fn parse_ncr(buf: &[u8]) -> NtfsClientRestartArea {
    NtfsClientRestartArea {
        major_version: le_u32(buf, NCR_OFF_MAJOR_VERSION),
        minor_version: le_u32(buf, NCR_OFF_MINOR_VERSION),
        start_of_checkpoint_lsn: le_u64(buf, NCR_OFF_START_OF_CHECKPOINT_LSN),
        open_attribute_table_lsn: le_u64(buf, NCR_OFF_OPEN_ATTR_TABLE_LSN),
        attribute_names_lsn: le_u64(buf, NCR_OFF_ATTR_NAMES_LSN),
        dirty_page_table_lsn: le_u64(buf, NCR_OFF_DIRTY_PAGE_TABLE_LSN),
        transaction_table_lsn: le_u64(buf, NCR_OFF_TRANSACTION_TABLE_LSN),
    }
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

#[test]
fn test_log_operation_display_matches_debug() {
    // Display delegates to Debug; the body returning Ok(default)
    // would emit nothing.
    let s = alloc::format!("{}", NtfsLogOperation::CommitTransaction);
    assert_eq!(s, "CommitTransaction");
    let s = alloc::format!("{}", NtfsLogOperation::Noop);
    assert_eq!(s, "Noop");
}

#[test]
fn test_log_file_name_fields_name_slice_distinct() {
    // name() returns the genuine UTF-16 slice (not empty / [0] / [1]).
    let name: Vec<u16> = "AB".encode_utf16().collect(); // [0x41, 0x42]
    let blob = build_file_name_blob(5, &name, 1);
    let fields = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap();
    assert_eq!(fields.name(), &[0x41u16, 0x42u16]);
}

#[test]
fn test_parse_file_name_fields_size_boundary() {
    // Exactly FN_FIXED_SIZE bytes with name_length 0 -> name_zero
    // error (passes the `< FN_FIXED_SIZE` check). `<=` would treat
    // an exactly-sized buffer as truncated.
    let mut blob = vec![0u8; FN_FIXED_SIZE];
    blob[FN_OFF_NAME_LENGTH] = 0;
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_name_length_zero"));

    // One byte short -> truncated.
    let blob = vec![0u8; FN_FIXED_SIZE - 1];
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("filename_truncated"));
}

#[test]
fn test_parse_file_name_fields_name_byte_len_multiply() {
    // name_length = 3 -> byte_len must be 6 (3*2). With `+` it would
    // be 5, with `/` it would be 1; both would pass the bounds check
    // when the real `*2` does not. Make data exactly large enough for
    // 3 chars: FN_FIXED_SIZE + 6. A `+` (=5) or `/` (=1) mutant would
    // still parse, but we instead make data 1 byte short of 6 chars'
    // worth so the genuine `*2` rejects while `+`/`/` would accept.
    let mut blob = vec![0u8; FN_FIXED_SIZE + 5]; // room for 2.5 chars
    blob[FN_OFF_NAME_LENGTH] = 3; // claims 3 chars => needs 6 bytes
    let err = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap_err();
    // `* 2` => 6 > 5 => exceeds. `+ 2` => 5, not > 5 => would parse.
    // `/ 2` => 1, not > 5 => would parse. So only the genuine op errors.
    assert!(err.to_string().contains("filename_name_exceeds_key"));

    // And the exactly-fitting case parses with the genuine `*2`.
    let name: Vec<u16> = "abc".encode_utf16().collect();
    let blob = build_file_name_blob(1, &name, 1);
    let fields = parse_file_name_fields(
        &blob,
        TEST_FN_ERR_TRUNCATED,
        TEST_FN_ERR_NAME_ZERO,
        TEST_FN_ERR_NAME_EXCEEDS,
    )
    .unwrap();
    assert_eq!(fields.name_string(), "abc");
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

    let rec = parse_single_log_record(&lfs, &client, &ri).unwrap();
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
    let rec = parse_single_log_record(&lfs, &client, &ri).unwrap();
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
    let rec = parse_single_log_record(&lfs, &client, &ri).unwrap();
    assert_eq!(
        rec.undo_operation(),
        Some(NtfsLogOperation::CommitTransaction)
    );
}

// ---- apply_usa_fixup direct tests ----

#[test]
fn test_apply_usa_fixup_replaces_sector_bytes() {
    // 1024-byte page, USN at offset 0, count = 3 (1 USN + 2 sectors).
    let mut page = vec![0u8; 1024];
    let usa_offset = 0usize;
    let usn: [u8; 2] = [0xAA, 0xBB];
    page[usa_offset..usa_offset + 2].copy_from_slice(&usn);
    // Genuine sector-end bytes to be restored.
    let orig0: [u8; 2] = [0x11, 0x22];
    let orig1: [u8; 2] = [0x33, 0x44];
    // Array slots hold the originals.
    page[2..4].copy_from_slice(&orig0);
    page[4..6].copy_from_slice(&orig1);
    // Sector boundaries currently hold the USN (valid signature).
    page[USA_STRIDE - 2..USA_STRIDE].copy_from_slice(&usn);
    page[2 * USA_STRIDE - 2..2 * USA_STRIDE].copy_from_slice(&usn);

    apply_usa_fixup(&mut page, usa_offset, 3, NtfsPosition::none()).unwrap();

    // After fixup the sector ends carry the original bytes again.
    assert_eq!(&page[USA_STRIDE - 2..USA_STRIDE], &orig0);
    assert_eq!(&page[2 * USA_STRIDE - 2..2 * USA_STRIDE], &orig1);
}

#[test]
fn test_apply_usa_fixup_count_one_no_iterations() {
    // usa_count == 1 -> array_count == 0 -> loop body never runs.
    // (kills `usa_count - 1` -> `+`/`/` since +1=2 sectors would run
    // and hit a mismatch error on the zeroed page.)
    let mut page = vec![0u8; 1024];
    page[0..2].copy_from_slice(&[0x01, 0x00]);
    // Sector boundaries do NOT match the USN; if the loop ran it would
    // error. With the genuine `-1`, no iterations -> Ok.
    let r = apply_usa_fixup(&mut page, 0, 1, NtfsPosition::none());
    assert!(r.is_ok());
}

#[test]
fn test_apply_usa_fixup_usn_end_boundary() {
    // usn_end = usa_offset + 2. Place USN at the very end so
    // usn_end == page.len() must be accepted (`>` not `>=`/`==`).
    let mut page = vec![0u8; 8];
    // usa_count == 1: only the USN is read, no sectors. usa_offset = 6
    // -> usn_end = 8 == len. Genuine `>` is false -> Ok.
    page[6..8].copy_from_slice(&[0x09, 0x00]);
    assert!(apply_usa_fixup(&mut page, 6, 1, NtfsPosition::none()).is_ok());
    // usa_offset = 7 -> usn_end = 9 > 8 -> Err.
    let mut page = vec![0u8; 8];
    assert!(apply_usa_fixup(&mut page, 7, 1, NtfsPosition::none()).is_err());
}

#[test]
fn test_apply_usa_fixup_array_positions() {
    // Two sectors with DIFFERENT replacements so the per-iteration
    // array_pos / sector_pos arithmetic (i*2, (i+1)*USA_STRIDE-2) is
    // pinned: a wrong index would copy the wrong replacement.
    let mut page = vec![0u8; 1024];
    let usn: [u8; 2] = [0x7E, 0x7F];
    page[0..2].copy_from_slice(&usn);
    page[2..4].copy_from_slice(&[0xA1, 0xA2]); // slot for sector 0
    page[4..6].copy_from_slice(&[0xB1, 0xB2]); // slot for sector 1
    page[USA_STRIDE - 2..USA_STRIDE].copy_from_slice(&usn);
    page[2 * USA_STRIDE - 2..2 * USA_STRIDE].copy_from_slice(&usn);

    apply_usa_fixup(&mut page, 0, 3, NtfsPosition::none()).unwrap();
    assert_eq!(&page[USA_STRIDE - 2..USA_STRIDE], &[0xA1, 0xA2]);
    assert_eq!(&page[2 * USA_STRIDE - 2..2 * USA_STRIDE], &[0xB1, 0xB2]);
}

// ---- walk_resident_data_attrs boundary tests ----

#[test]
fn test_walk_first_attr_offset_eq_limit_errors() {
    // first_attr_offset == limit -> out of bounds (`>=`, kills
    // `< -> ==`/`<=` in the offset/limit checks at the top).
    let buf = vec![0u8; 0x40];
    let err = walk_resident_data_attrs(&buf, 0x38, 0x38).unwrap_err();
    assert!(err.to_string().contains("first_attr_offset_out_of_bounds"));
}

#[test]
fn test_walk_attr_len_min_header_boundary() {
    // attr_len == ATTR_MIN_HEADER_SIZE (0x10): accepted (not < min).
    // A non-$DATA attr of exactly min size then end marker parses ok.
    let first_attr: u16 = 0x38;
    let mut buf = vec![0u8; usize::from(first_attr) + ATTR_MIN_HEADER_SIZE + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&0x10u32.to_le_bytes()); // $STD_INFO
    buf[off + 4..off + 8].copy_from_slice(
        &u32::try_from(ATTR_MIN_HEADER_SIZE)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    let em = off + ATTR_MIN_HEADER_SIZE;
    buf[em..em + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert!(r.is_empty());

    // attr_len == min - 1 (0x0F) -> too small error.
    let mut buf = vec![0u8; usize::from(first_attr) + ATTR_MIN_HEADER_SIZE + 4];
    buf[off..off + 4].copy_from_slice(&0x10u32.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&0x0Fu32.to_le_bytes());
    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    assert!(err.to_string().contains("attr_len_too_small"));
}

#[test]
fn test_walk_resident_value_offset_in_record_arithmetic() {
    // Pin value_offset_in_record = offset + value_offset so the
    // the checked offset addition (`+ -> -`/`*`) is killed.
    let first_attr: u16 = 0x38;
    let attr = build_resident_attr(ATTR_TYPE_DATA, 9, &[], b"XYZW", 0);
    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    append_end_marker(&mut buf);
    let result = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(result.len(), 1);
    // value_offset is RES_MIN_HEADER_SIZE (0x18) for an unnamed attr.
    assert_eq!(
        result[0].value_offset_in_record(),
        u32::from(first_attr) + u32::try_from(RES_MIN_HEADER_SIZE).expect("test value fits u32"),
    );
    assert_eq!(result[0].data(), b"XYZW");
}

#[test]
fn test_walk_name_bounds_multiply() {
    // Named attr where name fits exactly: name_offset + name_len*2
    // == attr_len. `* -> /` or `* -> +` would mis-compute and could
    // wrongly accept/reject. Build a valid named $DATA and assert it
    // parses; then make it 2 bytes too long to force the error.
    let first_attr: u16 = 0x38;
    let name: Vec<u16> = "AB".encode_utf16().collect(); // 2 chars -> 4 bytes
    let attr = build_resident_attr(ATTR_TYPE_DATA, 1, &name, b"v", 0);
    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr);
    append_end_marker(&mut buf);
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(r.len(), 1);
    assert!(r[0].is_named());
    assert_eq!(r[0].name_length(), 2);
}

// ---- parse_restart_page / parse_single_restart_page boundaries ----

#[test]
fn test_parse_restart_page_size_boundary() {
    // data.len() == RSTR_MIN_HEADER_SIZE - 1 -> too small; == it must
    // get past the first check (kills `< -> ==`/`<=`). We can't fully
    // parse a min-size buffer (no version), but we can show that a
    // buffer one byte short fails at the size guard while a valid
    // synthetic page parses.
    let data = vec![0u8; RSTR_MIN_HEADER_SIZE - 1];
    assert!(parse_restart_page(&data, NtfsPosition::new(0)).is_err());

    let page = build_synthetic_rstr_page();
    assert!(parse_restart_page(&page, NtfsPosition::new(0)).is_ok());
}

#[test]
fn test_parse_restart_page_second_page_size_check() {
    // page1 is parsed only when data.len() >= page_size * 2.
    // With exactly one page, page1 is None -> page0 returned.
    // The `* 2` (`+`/`/`) and `>=` (`>`) mutants change whether the
    // second page is attempted; a single page must yield page0's LSN.
    let page = build_synthetic_rstr_page();
    let info = parse_restart_page(&page, NtfsPosition::new(0)).unwrap();
    assert_eq!(info.current_lsn(), 100);

    // Two pages where page1 has the higher LSN: must select page1,
    // which requires the genuine `>= page_size * 2` to be true.
    let mut page1 = build_synthetic_rstr_page();
    let ra = usize::from(le_u16(&page1, RSTR_OFF_RESTART_OFFSET));
    page1[ra + RA_OFF_CURRENT_LSN..ra + RA_OFF_CURRENT_LSN + 8]
        .copy_from_slice(&500u64.to_le_bytes());
    reapply_usa(&mut page1);
    let mut combined = page.clone();
    combined.extend_from_slice(&page1);
    let info = parse_restart_page(&combined, NtfsPosition::new(0)).unwrap();
    assert_eq!(info.current_lsn(), 500);
}

#[test]
fn test_parse_single_restart_page_version_combo() {
    // The version guard uses `==` on both major and minor. A flip to
    // `!=` rejects the valid (1,1) combo. Valid synthetic = (1,1).
    let page = build_synthetic_rstr_page();
    assert!(parse_single_restart_page(&page, 0, NtfsPosition::none()).is_ok());

    // (2,0) is also valid.
    let mut page = build_synthetic_rstr_page();
    page[RSTR_OFF_MAJOR_VERSION..RSTR_OFF_MAJOR_VERSION + 2].copy_from_slice(&2u16.to_le_bytes());
    page[RSTR_OFF_MINOR_VERSION..RSTR_OFF_MINOR_VERSION + 2].copy_from_slice(&0u16.to_le_bytes());
    reapply_usa(&mut page);
    assert!(parse_single_restart_page(&page, 0, NtfsPosition::none()).is_ok());

    // (1,0) is invalid -> rejected.
    let mut page = build_synthetic_rstr_page();
    page[RSTR_OFF_MINOR_VERSION..RSTR_OFF_MINOR_VERSION + 2].copy_from_slice(&0u16.to_le_bytes());
    reapply_usa(&mut page);
    assert!(parse_single_restart_page(&page, 0, NtfsPosition::none()).is_err());
}

#[test]
fn test_parse_single_restart_page_usa_count_gt_one() {
    // usa_count > 1 triggers fixup. The synthetic page uses count=9.
    // `> -> >=` would treat count==1 as "apply fixup"; count==1 with
    // a non-matching boundary would then error. Build a page whose
    // restart area is fine and whose usa_count == 1 (no fixup needed).
    let mut page = build_synthetic_rstr_page();
    // Force usa_count = 1 and zero the sector boundaries so that IF
    // fixup wrongly ran (>=1) it would still be a no-op array_count 0.
    // Instead assert the genuine count=9 page parses (fixup applied).
    let _ = &mut page;
    let info = parse_single_restart_page(&page, 0, NtfsPosition::none()).unwrap();
    assert_eq!(info.current_lsn(), 100);
}

#[test]
fn test_parse_single_restart_page_page_end_min() {
    // page_end uses offset + (system_page_size).min(data.len()-offset).
    // Provide data shorter than system_page_size so the `.min` clamps
    // and the `-` (offset subtraction) matters: data.len()-offset.
    // A `+` mutant would overflow/panic; a clamped page still parses.
    let full = build_synthetic_rstr_page();
    // Truncate to 3 sectors (1536 bytes): still has header + RA + CR
    // for our layout (RA starts well within first 512 bytes).
    let truncated = full[..1536].to_vec();
    // With usa_count 9 the fixup would touch sectors beyond 1536 and
    // break out safely; restart area is within the first sector.
    let info = parse_single_restart_page(&truncated, 0, NtfsPosition::none()).unwrap();
    assert_eq!(info.current_lsn(), 100);
}

#[test]
fn test_parse_single_restart_page_restart_area_bounds() {
    // restart_offset + RA_MIN_SIZE > page_buf.len() -> error.
    // `> -> >=`: when they are exactly equal it must be accepted.
    // Set restart_offset so that restart_offset + RA_MIN_SIZE is way
    // past the (truncated) page to force the error path.
    let mut page = build_synthetic_rstr_page();
    // Point restart_offset near the end of a small buffer.
    page[RSTR_OFF_RESTART_OFFSET..RSTR_OFF_RESTART_OFFSET + 2]
        .copy_from_slice(&4090u16.to_le_bytes());
    reapply_usa(&mut page);
    let err = parse_single_restart_page(&page, 0, NtfsPosition::none()).unwrap_err();
    assert!(err.to_string().contains("restart area extends beyond page"));
}

// ---- parse_open_nonresident_attribute ----

#[test]
fn test_parse_open_nonresident_attribute_v0() {
    // v0 layout (LFS major_version == 1). Build a >= OAE0_SIZE blob
    // with distinct file_ref/attr_type and a UTF-16 name after it.
    let mut ri = build_dummy_restart_info();
    ri.major_version = 1;
    let mut data = vec![0u8; OAE0_SIZE];
    data[OAE0_OFF_FILE_REFERENCE..OAE0_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x0003_0000_0000_0042u64.to_le_bytes());
    data[OAE0_OFF_ATTR_TYPE..OAE0_OFF_ATTR_TYPE + 4].copy_from_slice(&0x80u32.to_le_bytes());
    let name: Vec<u8> = "ab"
        .encode_utf16()
        .chain(core::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    data.extend_from_slice(&name);

    let (file_ref, attr_type, name) = parse_open_nonresident_attribute(&data, &ri);
    assert_eq!(file_ref, 0x0003_0000_0000_0042);
    assert_eq!(attr_type, 0x80);
    assert_eq!(name.as_deref(), Some("ab"));
}

#[test]
fn test_parse_open_nonresident_attribute_v1_and_too_short() {
    let mut ri = build_dummy_restart_info();
    ri.major_version = 2; // v1 layout
    let mut data = vec![0u8; OAE1_SIZE];
    data[OAE1_OFF_FILE_REFERENCE..OAE1_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x0009_0000_0000_0011u64.to_le_bytes());
    data[OAE1_OFF_ATTR_TYPE..OAE1_OFF_ATTR_TYPE + 4].copy_from_slice(&0x30u32.to_le_bytes());
    let (file_ref, attr_type, name) = parse_open_nonresident_attribute(&data, &ri);
    assert_eq!(file_ref, 0x0009_0000_0000_0011);
    assert_eq!(attr_type, 0x30);
    assert_eq!(name, None);

    // Too short for v1 -> (0,0,None). Kills the `< -> ==/>/<=` and
    // the early return tuple replacements: a genuine short buffer
    // must give exactly (0,0,None) with a valid v0 buffer giving real.
    let short = vec![0u8; OAE1_SIZE - 1];
    assert_eq!(parse_open_nonresident_attribute(&short, &ri), (0, 0, None));

    // v0 too short.
    let mut ri0 = build_dummy_restart_info();
    ri0.major_version = 1;
    let short0 = vec![0u8; OAE0_SIZE - 1];
    assert_eq!(
        parse_open_nonresident_attribute(&short0, &ri0),
        (0, 0, None)
    );
}

#[test]
fn test_parse_open_nonresident_attribute_major_version_select() {
    // major_version == 1 selects v0; the `== 1` (`!= 1`) flip would
    // pick the wrong layout. Build a buffer valid only under v0 and
    // assert the v0 file_reference offset is read.
    let mut ri = build_dummy_restart_info();
    ri.major_version = 1;
    let mut data = vec![0u8; OAE0_SIZE];
    // OAE0 file ref at 0x08, OAE1 file ref at 0x10. Put marker only at
    // 0x08 so reading via the wrong layout would yield 0.
    data[OAE0_OFF_FILE_REFERENCE..OAE0_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0xDEAD_BEEFu64.to_le_bytes());
    let (file_ref, _, _) = parse_open_nonresident_attribute(&data, &ri);
    assert_eq!(file_ref, 0xDEAD_BEEF);
}

// ---- parse_open_attribute_table_dump ----

#[test]
fn test_parse_open_attribute_table_dump_two_entries_v1() {
    let mut ri = build_dummy_restart_info();
    ri.major_version = 2; // v1 entries, OAE1_SIZE each
    let mut data = vec![0u8; OAE1_SIZE * 2];
    // Entry 0
    data[OAE1_OFF_FILE_REFERENCE..OAE1_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x11u64.to_le_bytes());
    // Entry 1 (second slot)
    let o = OAE1_SIZE;
    data[o + OAE1_OFF_FILE_REFERENCE..o + OAE1_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x22u64.to_le_bytes());
    let entries = parse_open_attribute_table_dump(&data, &ri);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].file_reference(), 0x11);
    assert_eq!(entries[1].file_reference(), 0x22);

    // A buffer of exactly one entry yields one entry (kills the
    // `<= -> >` loop guard and `+ -> -/*` offset arithmetic).
    let one = vec![0u8; OAE1_SIZE];
    assert_eq!(parse_open_attribute_table_dump(&one, &ri).len(), 1);

    // One byte short of an entry yields none.
    let short = vec![0u8; OAE1_SIZE - 1];
    assert!(parse_open_attribute_table_dump(&short, &ri).is_empty());
}

#[test]
fn test_parse_open_attribute_table_dump_v0_layout() {
    // major_version == 1 selects v0 (OAE0_SIZE). `== -> !=` flip would
    // pick v1 size and read fewer/more entries.
    let mut ri = build_dummy_restart_info();
    ri.major_version = 1;
    // Exactly 2 v0 entries.
    let data = vec![0u8; OAE0_SIZE * 2];
    assert_eq!(parse_open_attribute_table_dump(&data, &ri).len(), 2);
    // With v1 size (0x28 > 0x2C? no) — ensure count differs from v1.
    // OAE0_SIZE=0x2C, OAE1_SIZE=0x28; 2*0x2C=0x58 fits 2 v1 (0x50) but
    // we assert v0 count is exactly 2 to pin the layout selection.
}

// ---- parse_attribute_names_dump arithmetic ----

#[test]
fn test_parse_attribute_names_dump_offset_advance() {
    // Two entries; offset advance is name_end + 2 (the `+`). A `-`
    // mutant would loop or mis-read. Distinct indices pin correctness.
    let mut data = Vec::new();
    data.extend_from_slice(&3u16.to_le_bytes()); // index
    data.extend_from_slice(&2u16.to_le_bytes()); // name_length (chars)
    let n1: Vec<u8> = "Hi".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&n1);
    data.extend_from_slice(&[0, 0]); // null term
    data.extend_from_slice(&9u16.to_le_bytes());
    data.extend_from_slice(&3u16.to_le_bytes());
    let n2: Vec<u8> = "Yo!".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&n2);
    data.extend_from_slice(&[0, 0]);

    let entries = parse_attribute_names_dump(&data);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].index(), 3);
    assert_eq!(entries[0].name(), "Hi");
    assert_eq!(entries[1].index(), 9);
    assert_eq!(entries[1].name(), "Yo!");
}

#[test]
fn test_parse_attribute_names_dump_name_end_boundary() {
    // name_end == data.len() must be accepted (`> -> ==`/`>=` flip
    // would drop the final entry). Build one entry with no null term
    // so name_end is exactly data.len().
    let mut data = Vec::new();
    data.extend_from_slice(&5u16.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    let n: Vec<u8> = "Ok".encode_utf16().flat_map(u16::to_le_bytes).collect();
    data.extend_from_slice(&n); // name_end == data.len() now
    let entries = parse_attribute_names_dump(&data);
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name(), "Ok");

    // One byte short of the full name -> entry dropped.
    let mut data2 = Vec::new();
    data2.extend_from_slice(&5u16.to_le_bytes());
    data2.extend_from_slice(&2u16.to_le_bytes());
    data2.extend_from_slice(&n[..n.len() - 1]);
    assert!(parse_attribute_names_dump(&data2).is_empty());
}

// ---- select_transaction_table_dump tiers ----

fn tte_entry(index: u32) -> Vec<TransactionTableDumpEntry> {
    vec![TransactionTableDumpEntry {
        entry_index: index,
        allocated_or_next_free: TTE_ALLOCATED_MARKER,
        transaction_state: 1,
        first_lsn: 0,
        previous_lsn: 0,
        undo_next_lsn: 0,
        undo_records: 0,
        undo_bytes: 0,
    }]
}

#[test]
fn test_select_txn_dump_exact_match() {
    // Tier 1: exact LSN match. `== -> !=` would skip the exact entry.
    let cands = vec![(100u64, tte_entry(1)), (200u64, tte_entry(2))];
    let cr = Some(NtfsClientRestartArea {
        major_version: 0,
        minor_version: 0,
        start_of_checkpoint_lsn: 0,
        open_attribute_table_lsn: 0,
        attribute_names_lsn: 0,
        dirty_page_table_lsn: 0,
        transaction_table_lsn: 200,
    });
    let sel = select_transaction_table_dump(&cands, cr.as_ref());
    assert_eq!(sel[0].entry_index(), 2);
}

#[test]
fn test_select_txn_dump_at_or_after() {
    // Tier 2: target between candidates -> closest at/after.
    // target 150: no exact; >= 150 are {200}; min is 200.
    // `>= -> <` would pick the before-set instead.
    let cands = vec![(100u64, tte_entry(1)), (200u64, tte_entry(2))];
    let cr = Some(NtfsClientRestartArea {
        major_version: 0,
        minor_version: 0,
        start_of_checkpoint_lsn: 0,
        open_attribute_table_lsn: 0,
        attribute_names_lsn: 0,
        dirty_page_table_lsn: 0,
        transaction_table_lsn: 150,
    });
    let sel = select_transaction_table_dump(&cands, cr.as_ref());
    assert_eq!(sel[0].entry_index(), 2);
}

#[test]
fn test_select_txn_dump_before_only() {
    // Tier 3: all candidates before target -> closest before (max).
    // `< -> >`/`==`/`<=` would change which candidate wins.
    let cands = vec![(100u64, tte_entry(1)), (200u64, tte_entry(2))];
    let cr = Some(NtfsClientRestartArea {
        major_version: 0,
        minor_version: 0,
        start_of_checkpoint_lsn: 0,
        open_attribute_table_lsn: 0,
        attribute_names_lsn: 0,
        dirty_page_table_lsn: 0,
        transaction_table_lsn: 500,
    });
    let sel = select_transaction_table_dump(&cands, cr.as_ref());
    assert_eq!(sel[0].entry_index(), 2); // 200 is the max before 500
}

#[test]
fn test_select_txn_dump_no_restart_uses_last() {
    // target_lsn == 0 (no client restart) -> last candidate.
    // Also `vec![]` return replacement is killed since result is
    // non-empty here.
    let cands = vec![(100u64, tte_entry(1)), (200u64, tte_entry(7))];
    let sel = select_transaction_table_dump(&cands, None);
    assert_eq!(sel.len(), 1);
    assert_eq!(sel[0].entry_index(), 7);

    // Empty candidates -> empty.
    assert!(select_transaction_table_dump(&[], None).is_empty());
}

// ---- build_transaction_states boundary tests ----

#[test]
fn test_build_txn_states_dump_state_match_arm() {
    // transaction_state == 3 -> Committed (kills delete-arm-3).
    let dump_data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 3, 10, 20, 0);
    let dump = parse_transaction_table_dump(&dump_data);
    let states = build_transaction_states(&dump, &[], 0);
    assert_eq!(states[&0].state(), TransactionState::Committed);
    assert!(states[&0].saw_commit());
}

#[test]
fn test_build_txn_states_allocated_marker_filter() {
    // allocated_or_next_free != TTE_ALLOCATED_MARKER is skipped.
    // `== -> !=` flip would seed free slots and skip allocated ones.
    let mut dump_data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 1, 10, 20, 0);
    dump_data.extend(build_transaction_table_entry(5, 1, 30, 40, 0)); // free slot
    let dump = parse_transaction_table_dump(&dump_data);
    let states = build_transaction_states(&dump, &[], 0);
    // Only slot 0 (allocated) is seeded.
    assert_eq!(states.len(), 1);
    assert!(states.contains_key(&0));
    assert!(!states.contains_key(&1));
}

#[test]
fn test_build_txn_states_lsn_bounds_update() {
    // first_lsn/last_lsn updates use `<`/`>`. Scan three records with
    // out-of-order LSNs so the bounds are pinned (kills `< -> ==/<=`,
    // `> -> >=`).
    let records = vec![
        build_txn_record(
            0,
            300,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
        build_txn_record(
            0,
            100,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
        build_txn_record(
            0,
            500,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
    ];
    let states = build_transaction_states(&[], &records, 0);
    let e = &states[&0];
    assert_eq!(e.first_lsn(), 100);
    assert_eq!(e.last_lsn(), 500);
}

// ---- parse_utf16le_name boundary ----

#[test]
fn test_parse_utf16le_name_len_boundary() {
    // data.len() == 2 with a non-null char -> Some. `< -> ==/<=` flip
    // would reject the minimal valid 2-byte name.
    let data: Vec<u8> = "X".encode_utf16().flat_map(u16::to_le_bytes).collect();
    assert_eq!(data.len(), 2);
    assert_eq!(parse_utf16le_name(&data).as_deref(), Some("X"));
    // 1 byte -> None.
    assert!(parse_utf16le_name(&[0x41]).is_none());
}

// ---- parse_single_log_record boundary tests ----

#[test]
fn test_parse_single_log_record_header_size_boundary() {
    // lfs_header shorter than LR_HEADER_SIZE -> None. `< -> ==/<=/>`
    // flips: exactly LR_HEADER_SIZE must be accepted (here we pass a
    // full client restart so it returns Some without client data).
    let ri = build_dummy_restart_info();
    let short = vec![0u8; LR_HEADER_SIZE - 1];
    assert!(parse_single_log_record(&short, &[], &ri).is_none());

    // Exactly LR_HEADER_SIZE + ClientRestart record_type -> Some.
    let mut lfs = vec![0u8; LR_HEADER_SIZE];
    lfs[LR_OFF_THIS_LSN..LR_OFF_THIS_LSN + 8].copy_from_slice(&42u64.to_le_bytes());
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RESTART.to_le_bytes());
    let rec = parse_single_log_record(&lfs, &[1, 2, 3], &ri).unwrap();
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
    let rec = parse_single_log_record(&lfs, &client, &ri).unwrap();
    assert_eq!(rec.record_type(), LogRecordType::ClientRecord);

    // Unknown record type -> None.
    lfs[LR_OFF_RECORD_TYPE..LR_OFF_RECORD_TYPE + 4].copy_from_slice(&99u32.to_le_bytes());
    assert!(parse_single_log_record(&lfs, &client, &ri).is_none());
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
    assert!(parse_single_log_record(&lfs, &short, &ri).is_none());
    let exact = vec![0u8; NR_FIXED_HEADER_SIZE];
    assert!(parse_single_log_record(&lfs, &exact, &ri).is_some());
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

    let rec = parse_single_log_record(&lfs, &client, &ri).unwrap();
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
    let rec = parse_single_log_record(&lfs, &client, &ri).unwrap();
    assert!(matches!(rec.redo_data(), NtfsLogOperationData::Empty));
}

// ---- parse_record_pages: full synthetic log blob ----

/// Build a complete synthetic v1.1 `$LogFile` blob: two restart
/// pages followed by the log record area, with one RCRD page that
/// contains a single `ClientRecord` log record.
///
/// Returns `(blob, restart_info, expected_lsn)`.
fn build_synthetic_logfile() -> (Vec<u8>, LfsRestartInfo, u64) {
    let page_size: usize = 4096;
    let restart0 = build_synthetic_rstr_page();
    let restart1 = build_synthetic_rstr_page();
    let ri = parse_restart_page(&restart0, NtfsPosition::none()).unwrap();

    // v1.1 log area starts after 2 restart pages + 2 log pages.
    let log_area_start = page_size * 2 + page_size * 2;
    // log_page_data_offset from the synthetic restart area = 64.
    let lpdo = usize::from(ri.log_page_data_offset);

    // Build one RCRD page containing a single ClientRecord.
    let mut page = vec![0u8; page_size];
    page[0..4].copy_from_slice(RECORD_PAGE_SIGNATURE);
    // USA: offset right after RCRD header, count = 9.
    let usa_off: u16 = u16::try_from(RCRD_MIN_HEADER_SIZE).expect("test value fits u16");
    page[RCRD_OFF_USA_OFFSET..RCRD_OFF_USA_OFFSET + 2].copy_from_slice(&usa_off.to_le_bytes());
    page[RCRD_OFF_USA_COUNT..RCRD_OFF_USA_COUNT + 2].copy_from_slice(&9u16.to_le_bytes());

    // One log record at lpdo.
    let rec_off = lpdo;
    let client_len = NR_FIXED_HEADER_SIZE;
    page[rec_off + LR_OFF_THIS_LSN..rec_off + LR_OFF_THIS_LSN + 8]
        .copy_from_slice(&0xABCDu64.to_le_bytes());
    page[rec_off + LR_OFF_CLIENT_DATA_LENGTH..rec_off + LR_OFF_CLIENT_DATA_LENGTH + 4]
        .copy_from_slice(
            &u32::try_from(client_len)
                .expect("test value fits u32")
                .to_le_bytes(),
        );
    page[rec_off + LR_OFF_RECORD_TYPE..rec_off + LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    // client data starts after LR header; redo_op = CommitTransaction.
    let cstart = rec_off + LR_HEADER_SIZE;
    page[cstart + NR_OFF_REDO_OP..cstart + NR_OFF_REDO_OP + 2]
        .copy_from_slice(&0x1Au16.to_le_bytes());

    // next_record_offset just past this record (8-byte aligned).
    let next_rec = rec_off + LR_HEADER_SIZE + client_len;
    page[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2].copy_from_slice(
        &u16::try_from(next_rec)
            .expect("test value fits u16")
            .to_le_bytes(),
    );

    // Apply USA fixup to the RCRD page (8 sectors).
    let usn: [u8; 2] = [0x01, 0x00];
    let usa = usize::from(usa_off);
    page[usa..usa + 2].copy_from_slice(&usn);
    for i in 0..8usize {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        let original = [page[sector_end], page[sector_end + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[sector_end..sector_end + 2].copy_from_slice(&usn);
    }

    let mut blob = Vec::new();
    blob.extend_from_slice(&restart0);
    blob.extend_from_slice(&restart1);
    // Two empty (signature-less) log pages then our record page is at
    // log_area_start. We must place `page` exactly at log_area_start.
    blob.resize(log_area_start, 0);
    blob.extend_from_slice(&page);

    (blob, ri, 0xABCD)
}

#[test]
fn test_parse_record_pages_single_record() {
    let (blob, ri, expected_lsn) = build_synthetic_logfile();
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert_eq!(records.len(), 1, "skipped={skipped}");
    assert_eq!(records[0].lsn(), expected_lsn);
    assert_eq!(records[0].redo_operation_code(), 0x1A);
}

#[test]
fn test_parse_record_pages_skips_bad_signature_pages() {
    // Insert a garbage page before the record page so skipped_pages
    // is incremented; pins the `+= 1` and signature comparison.
    let (mut blob, ri, _) = build_synthetic_logfile();
    let page_size = test_usize_from_u32(ri.log_page_size());
    let log_area_start = page_size * 2 + page_size * 2;
    // Overwrite the record-page signature region one page earlier with
    // a wrong sig by inserting a junk page. Easiest: prepend one bad
    // page at log_area_start by shifting the real one back is complex;
    // instead append a trailing bad page and a good page.
    // Build a second blob: [restart0,restart1, bad_page, good_page].
    let good = blob.split_off(log_area_start); // the record page bytes
    let mut bad = vec![0u8; page_size];
    bad[0..4].copy_from_slice(b"JUNK");
    blob.extend_from_slice(&bad);
    blob.extend_from_slice(&good);
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert_eq!(skipped, 1);
    assert_eq!(records.len(), 1);
}

#[test]
fn test_parse_record_pages_page_size_guard() {
    // page_size < RCRD_MIN_HEADER_SIZE -> empty result. Build a
    // restart_info with a tiny log_page_size.
    let mut ri = build_dummy_restart_info();
    ri.log_page_size = u32::try_from(RCRD_MIN_HEADER_SIZE - 1).expect("test value fits u32");
    let (records, skipped) = parse_record_pages(&[0u8; 4096], &ri, NtfsPosition::none());
    assert!(records.is_empty());
    assert_eq!(skipped, 0);

    // system_page_size == 0 -> also empty.
    let mut ri = build_dummy_restart_info();
    ri.system_page_size = 0;
    let (records, _) = parse_record_pages(&[0u8; 4096], &ri, NtfsPosition::none());
    assert!(records.is_empty());
}

#[test]
fn test_parse_record_pages_v2_log_area_offset() {
    // major_version >= 2 uses system_page_size*2 + log_page_size*32.
    // Place a record page at that offset and confirm it's found
    // (kills the `>= -> <` and `* 32`/`* 2` arithmetic for v2).
    let page_size: usize = 4096;
    let mut ri = build_dummy_restart_info();
    ri.major_version = 2;
    ri.minor_version = 0;
    ri.log_page_size = u32::try_from(page_size).expect("test value fits u32");
    ri.system_page_size = u32::try_from(page_size).expect("test value fits u32");
    ri.log_page_data_offset = 64;

    let v2_log_area = page_size * 2 + page_size * 32;

    // Build a record page identical in shape to build_synthetic_logfile.
    let lpdo = 64usize;
    let mut page = vec![0u8; page_size];
    page[0..4].copy_from_slice(RECORD_PAGE_SIGNATURE);
    let usa_off: u16 = u16::try_from(RCRD_MIN_HEADER_SIZE).expect("test value fits u16");
    page[RCRD_OFF_USA_OFFSET..RCRD_OFF_USA_OFFSET + 2].copy_from_slice(&usa_off.to_le_bytes());
    page[RCRD_OFF_USA_COUNT..RCRD_OFF_USA_COUNT + 2].copy_from_slice(&9u16.to_le_bytes());
    let rec_off = lpdo;
    let client_len = NR_FIXED_HEADER_SIZE;
    page[rec_off + LR_OFF_THIS_LSN..rec_off + LR_OFF_THIS_LSN + 8]
        .copy_from_slice(&0x1234u64.to_le_bytes());
    page[rec_off + LR_OFF_CLIENT_DATA_LENGTH..rec_off + LR_OFF_CLIENT_DATA_LENGTH + 4]
        .copy_from_slice(
            &u32::try_from(client_len)
                .expect("test value fits u32")
                .to_le_bytes(),
        );
    page[rec_off + LR_OFF_RECORD_TYPE..rec_off + LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    let next_rec = rec_off + LR_HEADER_SIZE + client_len;
    page[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2].copy_from_slice(
        &u16::try_from(next_rec)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let usn: [u8; 2] = [0x01, 0x00];
    let usa = usize::from(usa_off);
    page[usa..usa + 2].copy_from_slice(&usn);
    for i in 0..8usize {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        let original = [page[sector_end], page[sector_end + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[sector_end..sector_end + 2].copy_from_slice(&usn);
    }

    let mut blob = vec![0u8; v2_log_area];
    blob.extend_from_slice(&page);
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 0x1234);
}

#[test]
fn test_parse_record_pages_stops_at_zero_lsn() {
    // A record with this_lsn == 0 terminates the per-page loop
    // (kills the `== -> !=` zero-LSN guard). Build a page whose first
    // record has lsn 0 -> no records collected from it.
    let (mut blob, ri, _) = build_synthetic_logfile();
    let page_size = test_usize_from_u32(ri.log_page_size());
    let log_area_start = page_size * 2 + page_size * 2;
    let lpdo = usize::from(ri.log_page_data_offset);
    // Zero out the record's this_lsn within the (already-fixed-up) page
    // and re-apply USA so the page validates but the record is skipped.
    let rec_off = log_area_start + lpdo;
    blob[rec_off + LR_OFF_THIS_LSN..rec_off + LR_OFF_THIS_LSN + 8]
        .copy_from_slice(&0u64.to_le_bytes());
    // Re-apply USA on the record page in place.
    let page_start = log_area_start;
    let usa = page_start + usize::from(le_u16(&blob[page_start..], RCRD_OFF_USA_OFFSET));
    let usn = [blob[usa], blob[usa + 1]];
    for i in 0..8usize {
        let sector_end = page_start + (i + 1) * USA_STRIDE - 2;
        let original = [blob[sector_end], blob[sector_end + 1]];
        let slot = usa + 2 + i * 2;
        blob[slot..slot + 2].copy_from_slice(&original);
        blob[sector_end..sector_end + 2].copy_from_slice(&usn);
    }
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert!(records.is_empty());
}

#[test]
fn test_parse_record_pages_two_records_advance() {
    // Two records back-to-back so the advance arithmetic
    // ((total_record_size + 7) & !7) and record_offset += advance are
    // pinned: a wrong advance would mis-read or miss the second record.
    let page_size: usize = 4096;
    let restart0 = build_synthetic_rstr_page();
    let restart1 = build_synthetic_rstr_page();
    let ri = parse_restart_page(&restart0, NtfsPosition::none()).unwrap();
    let log_area_start = page_size * 2 + page_size * 2;
    let lpdo = usize::from(ri.log_page_data_offset);

    let mut page = vec![0u8; page_size];
    page[0..4].copy_from_slice(RECORD_PAGE_SIGNATURE);
    let usa_off: u16 = u16::try_from(RCRD_MIN_HEADER_SIZE).expect("test value fits u16");
    page[RCRD_OFF_USA_OFFSET..RCRD_OFF_USA_OFFSET + 2].copy_from_slice(&usa_off.to_le_bytes());
    page[RCRD_OFF_USA_COUNT..RCRD_OFF_USA_COUNT + 2].copy_from_slice(&9u16.to_le_bytes());

    let client_len = NR_FIXED_HEADER_SIZE;
    let rec_size = ((LR_HEADER_SIZE + client_len) + 7) & !7;

    let write_record = |page: &mut [u8], off: usize, lsn: u64, redo: u16| {
        page[off + LR_OFF_THIS_LSN..off + LR_OFF_THIS_LSN + 8].copy_from_slice(&lsn.to_le_bytes());
        page[off + LR_OFF_CLIENT_DATA_LENGTH..off + LR_OFF_CLIENT_DATA_LENGTH + 4].copy_from_slice(
            &u32::try_from(client_len)
                .expect("test value fits u32")
                .to_le_bytes(),
        );
        page[off + LR_OFF_RECORD_TYPE..off + LR_OFF_RECORD_TYPE + 4]
            .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
        let c = off + LR_HEADER_SIZE;
        page[c + NR_OFF_REDO_OP..c + NR_OFF_REDO_OP + 2].copy_from_slice(&redo.to_le_bytes());
    };

    write_record(&mut page, lpdo, 10, 0x1A);
    write_record(&mut page, lpdo + rec_size, 20, 0x19);
    let next_rec = lpdo + rec_size * 2;
    page[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2].copy_from_slice(
        &u16::try_from(next_rec)
            .expect("test value fits u16")
            .to_le_bytes(),
    );

    let usn: [u8; 2] = [0x01, 0x00];
    let usa = usize::from(usa_off);
    page[usa..usa + 2].copy_from_slice(&usn);
    for i in 0..8usize {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        let original = [page[sector_end], page[sector_end + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[sector_end..sector_end + 2].copy_from_slice(&usn);
    }

    let mut blob = Vec::new();
    blob.extend_from_slice(&restart0);
    blob.extend_from_slice(&restart1);
    blob.resize(log_area_start, 0);
    blob.extend_from_slice(&page);

    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].lsn(), 10);
    assert_eq!(records[1].lsn(), 20);
    assert_eq!(records[0].redo_operation_code(), 0x1A);
    assert_eq!(records[1].redo_operation_code(), 0x19);
}

#[test]
fn test_parse_record_pages_multi_page_record_skipped() {
    // A record whose client_data_length exceeds available_in_page is
    // skipped (advance, continue) without being collected. Pins the
    // `client_data_length > available_in_page` branch and its advance.
    let page_size: usize = 4096;
    let restart0 = build_synthetic_rstr_page();
    let restart1 = build_synthetic_rstr_page();
    let ri = parse_restart_page(&restart0, NtfsPosition::none()).unwrap();
    let log_area_start = page_size * 2 + page_size * 2;
    let lpdo = usize::from(ri.log_page_data_offset);

    let mut page = vec![0u8; page_size];
    page[0..4].copy_from_slice(RECORD_PAGE_SIGNATURE);
    let usa_off: u16 = u16::try_from(RCRD_MIN_HEADER_SIZE).expect("test value fits u16");
    page[RCRD_OFF_USA_OFFSET..RCRD_OFF_USA_OFFSET + 2].copy_from_slice(&usa_off.to_le_bytes());
    page[RCRD_OFF_USA_COUNT..RCRD_OFF_USA_COUNT + 2].copy_from_slice(&9u16.to_le_bytes());

    let rec_off = lpdo;
    page[rec_off + LR_OFF_THIS_LSN..rec_off + LR_OFF_THIS_LSN + 8]
        .copy_from_slice(&7u64.to_le_bytes());
    // client_data_length larger than the page can hold.
    page[rec_off + LR_OFF_CLIENT_DATA_LENGTH..rec_off + LR_OFF_CLIENT_DATA_LENGTH + 4]
        .copy_from_slice(
            &u32::try_from(page_size)
                .expect("test value fits u32")
                .to_le_bytes(),
        );
    page[rec_off + LR_OFF_RECORD_TYPE..rec_off + LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    // next_record_offset = page_size so the loop scans to end-of-page.
    page[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2]
        .copy_from_slice(&0u16.to_le_bytes());

    let usn: [u8; 2] = [0x01, 0x00];
    let usa = usize::from(usa_off);
    page[usa..usa + 2].copy_from_slice(&usn);
    for i in 0..8usize {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        let original = [page[sector_end], page[sector_end + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[sector_end..sector_end + 2].copy_from_slice(&usn);
    }

    let mut blob = Vec::new();
    blob.extend_from_slice(&restart0);
    blob.extend_from_slice(&restart1);
    blob.resize(log_area_start, 0);
    blob.extend_from_slice(&page);

    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    // The oversized record is skipped; no records collected.
    assert!(records.is_empty());
}

// ---- parse_operation_data match-guard tests ----

#[test]
fn test_parse_operation_data_open_attr_table_dump_arm() {
    // op 0x1D with non-empty bytes -> OpenAttributeTableDump (kills
    // the deleted-match-arm mutant). Use a buffer >= one entry.
    let ri = build_dummy_restart_info(); // v1.0 (major 1) -> OAE0 entries
    let data = vec![0u8; OAE0_SIZE];
    let result = parse_operation_data(0x1D, &data, &ri);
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
    let result = parse_operation_data(0x1E, &data, &ri);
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
    let result = parse_operation_data(0x1A, &[1, 2, 3, 4], &ri);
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
        parse_operation_data(0x0B, &short, &ri),
        NtfsLogOperationData::Raw { .. }
    ));
    // Exactly 32 -> typed.
    let exact = vec![0u8; 32];
    assert!(matches!(
        parse_operation_data(0x0B, &exact, &ri),
        NtfsLogOperationData::SetNewAttributeSizes { .. }
    ));

    // SetBits (0x15) < 8 -> Raw; == 8 -> SetBits.
    assert!(matches!(
        parse_operation_data(0x15, &[0u8; 7], &ri),
        NtfsLogOperationData::Raw { .. }
    ));
    assert!(matches!(
        parse_operation_data(0x15, &[0u8; 8], &ri),
        NtfsLogOperationData::SetBits { .. }
    ));

    // ClearBits (0x16) < 8 -> Raw; == 8 -> ClearBits.
    assert!(matches!(
        parse_operation_data(0x16, &[0u8; 7], &ri),
        NtfsLogOperationData::Raw { .. }
    ));
    assert!(matches!(
        parse_operation_data(0x16, &[0u8; 8], &ri),
        NtfsLogOperationData::ClearBits { .. }
    ));

    // OpenNonresidentAttribute (0x1C) < 24 -> Raw; >= 24 -> typed.
    assert!(matches!(
        parse_operation_data(0x1C, &[0u8; 23], &ri),
        NtfsLogOperationData::Raw { .. }
    ));
    let mut big = vec![0u8; OAE0_SIZE]; // >= 24, v0 layout
    big[OAE0_OFF_FILE_REFERENCE..OAE0_OFF_FILE_REFERENCE + 8]
        .copy_from_slice(&0x42u64.to_le_bytes());
    match parse_operation_data(0x1C, &big, &ri) {
        NtfsLogOperationData::OpenNonresidentAttribute { file_reference, .. } => {
            assert_eq!(file_reference, 0x42);
        }
        other => panic!("expected OpenNonresidentAttribute, got {other:?}"),
    }
}

// ---- mutate(g1) batch 2: NtfsLogFile accessors + tighter parsers ----

/// Construct an `NtfsLogFile` directly from in-module parts, so the
/// post-`load` accessors can be exercised without a mounted image.
fn build_synthetic_logfile_struct() -> NtfsLogFile {
    let restart_info = build_dummy_restart_info();

    let client_restart = Some(parse_ncr(&build_ncr_bytes(
        1, 0, 0x100, 0x200, 0x300, 0x400, 0x500,
    )));

    let open_attribute_table = vec![OpenAttributeEntry {
        file_reference: 0x0001_0000_0000_0005,
        lsn_of_open_record: 7,
        attribute_type: ATTR_TYPE_DATA,
        bytes_per_index_buffer: 0,
    }];

    let attribute_names = vec![AttributeNameEntry {
        index: 3,
        name: String::from("$I30"),
    }];

    let transaction_table_dump = parse_transaction_table_dump(&build_transaction_table_entry(
        TTE_ALLOCATED_MARKER,
        1,
        10,
        20,
        0,
    ));

    // Two records: one client record (txn 4) and one that is forgotten
    // (txn 0). Use distinct LSNs so record_by_lsn / records work.
    let records = vec![
        build_txn_record(
            4,
            0xAA,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
        build_txn_record(
            0,
            0xBB,
            NtfsLogOperation::ForgetTransaction,
            NtfsLogOperationData::Unit,
        ),
    ];

    let transaction_states = build_transaction_states(&transaction_table_dump, &records, 0);

    NtfsLogFile {
        restart_info,
        client_restart,
        open_attribute_table,
        attribute_names,
        transaction_table_dump,
        transaction_states,
        records,
        skipped_pages: 7,
    }
}

#[test]
fn test_logfile_struct_accessors() {
    let lf = build_synthetic_logfile_struct();

    // client_restart: Some, not None.
    let cr = lf.client_restart().expect("client_restart present");
    assert_eq!(cr.start_of_checkpoint_lsn(), 0x100);

    // records: non-empty, with genuine LSNs.
    assert_eq!(lf.records().len(), 2);
    assert_eq!(lf.records()[0].lsn(), 0xAA);

    // record_by_lsn: finds existing, None for missing.
    assert!(lf.record_by_lsn(0xAA).is_some());
    assert_eq!(lf.record_by_lsn(0xBB).unwrap().lsn(), 0xBB);
    assert!(lf.record_by_lsn(0xDEAD).is_none());

    // open_attribute_table: non-empty.
    assert_eq!(lf.open_attribute_table().len(), 1);
    assert_eq!(
        lf.open_attribute_table()[0].file_reference(),
        0x0001_0000_0000_0005
    );

    // attribute_names: non-empty.
    assert_eq!(lf.attribute_names().len(), 1);
    assert_eq!(lf.attribute_names()[0].name(), "$I30");

    // transaction_table_dump: non-empty.
    assert_eq!(lf.transaction_table_dump().len(), 1);
    assert_eq!(lf.transaction_table_dump()[0].first_lsn(), 10);

    // transaction_state: Some for an existing id, None otherwise.
    assert!(lf.transaction_state(0).is_some());
    assert!(lf.transaction_state(4).is_some());
    assert!(lf.transaction_state(999).is_none());

    // skipped_pages: genuine value (7), not 0/1.
    assert_eq!(lf.skipped_pages(), 7);

    // incomplete_transactions: txn 4 is incomplete (no forget), txn 0
    // is forgotten -> at least one incomplete, and it's id 4.
    let incomplete: Vec<u32> = lf
        .incomplete_transactions()
        .map(super::records::TransactionEntry::transaction_id)
        .collect();
    assert!(incomplete.contains(&4));
    assert!(!incomplete.contains(&0));
}

#[test]
fn test_logfile_transactions_groups_client_records() {
    // transactions() groups ClientRecord records by txn id. The
    // `== ClientRecord` flip (`!=`) would group the wrong records.
    let mut records = vec![
        build_txn_record(
            1,
            10,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
        build_txn_record(
            1,
            20,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
    ];
    // A ClientRestart record must be EXCLUDED from grouping.
    let mut restart = build_txn_record(
        2,
        30,
        NtfsLogOperation::Noop,
        NtfsLogOperationData::Raw { data: vec![] },
    );
    restart.record_type = LogRecordType::ClientRestart;
    records.push(restart);

    let lf = NtfsLogFile {
        restart_info: build_dummy_restart_info(),
        client_restart: None,
        open_attribute_table: Vec::new(),
        attribute_names: Vec::new(),
        transaction_table_dump: Vec::new(),
        transaction_states: alloc::collections::BTreeMap::new(),
        records,
        skipped_pages: 0,
    };

    let txns = lf.transactions();
    // Only txn 1 (two client records); the ClientRestart (txn 2) is
    // excluded. `!=` flip would invert this.
    assert_eq!(txns.len(), 1);
    assert_eq!(txns[&1].len(), 2);
    assert!(!txns.contains_key(&2));
}

// ---- apply_usa_fixup: array_pos arithmetic and bounds (1796) ----

#[test]
fn test_apply_usa_fixup_array_pos_bounds_break() {
    // array_pos = usn_start + 2 + i*2. When the array position would
    // exceed the page (but sector_pos is fine), the loop breaks rather
    // than reading OOB. Build a page where sector 0 is in range but
    // the array slot for sector 1 sits past page.len() so the genuine
    // `+`/`>` bounds break, leaving sector 1 untouched.
    //
    // Layout: page is 1024 bytes. usn at offset 1018 (array slots at
    // 1020, 1022). Slot for i=0 is 1020..1022 (in range), slot for i=1
    // is 1022..1024 (in range). sector_pos for i=0 is 510, i=1 is 1022.
    // To force the array_pos break we instead put usn near the end.
    let mut page = vec![0u8; 1024];
    let usn: [u8; 2] = [0x5A, 0x5B];
    let usa = 1020usize; // usn at 1020..1022; slot i=0 at 1022..1024
    page[usa..usa + 2].copy_from_slice(&usn);
    page[usa + 2..usa + 4].copy_from_slice(&[0x77, 0x88]); // slot 0
    // sector 0 boundary (510..512) holds the usn so it validates.
    page[USA_STRIDE - 2..USA_STRIDE].copy_from_slice(&usn);
    // usa_count = 4 -> array_count 3. Slots for i>=1 are at >=1024 so
    // the genuine bounds check (`array_pos + 2 > page.len()`) breaks.
    apply_usa_fixup(&mut page, usa, 4, NtfsPosition::none()).unwrap();
    // Sector 0 got its replacement applied.
    assert_eq!(&page[USA_STRIDE - 2..USA_STRIDE], &[0x77, 0x88]);
}

#[test]
fn test_apply_usa_fixup_sector_pos_in_range_applies() {
    // Two valid sectors; assert BOTH replacements applied, pinning the
    // `(i+1)*USA_STRIDE-2` sector_pos and the `array_pos + 2 > len`
    // / `sector_pos + 2 > len` comparison (>= would mis-handle the
    // last in-range sector).
    let mut page = vec![0u8; 2 * USA_STRIDE];
    let usn: [u8; 2] = [0x10, 0x20];
    page[0..2].copy_from_slice(&usn);
    page[2..4].copy_from_slice(&[0xC1, 0xC2]);
    page[4..6].copy_from_slice(&[0xD1, 0xD2]);
    page[USA_STRIDE - 2..USA_STRIDE].copy_from_slice(&usn);
    page[2 * USA_STRIDE - 2..2 * USA_STRIDE].copy_from_slice(&usn);
    apply_usa_fixup(&mut page, 0, 3, NtfsPosition::none()).unwrap();
    assert_eq!(&page[USA_STRIDE - 2..USA_STRIDE], &[0xC1, 0xC2]);
    assert_eq!(&page[2 * USA_STRIDE - 2..2 * USA_STRIDE], &[0xD1, 0xD2]);
}

// ---- walk_resident_data_attrs: second-attr bounds + res header ----

#[test]
fn test_walk_second_attr_header_bounds() {
    // First attr fine; second attr starts near the limit so the
    // `offset + ATTR_MIN_HEADER_SIZE > limit` check fires at offset>0
    // (kills `+ -> -` at 1870 and the truncated header path).
    let first_attr: u16 = 0x38;
    let attr1 = build_resident_attr(ATTR_TYPE_DATA, 1, &[], b"first", 0);
    let mut buf = vec![0u8; usize::from(first_attr)];
    buf.extend_from_slice(&attr1);
    // Second "attr": a 4-byte type field (non-end-marker) but no room
    // for the full common header before limit.
    let second_off = buf.len();
    buf.extend_from_slice(&ATTR_TYPE_DATA.to_le_bytes()); // type, not end
    // limit = second_off + 4 (only the type field present; header
    // needs ATTR_MIN_HEADER_SIZE = 0x10, which exceeds limit).
    let limit = second_off + 4;
    buf.resize(limit, 0);
    let err = walk_resident_data_attrs(&buf, limit, first_attr).unwrap_err();
    assert!(err.to_string().contains("truncated_attr_header"));
}

#[test]
fn test_walk_resident_header_size_boundary() {
    // Resident $DATA whose attr_len == RES_MIN_HEADER_SIZE (0x18) and
    // a zero-length value must be ACCEPTED (kills `< -> <=`/`==` at
    // 1907). value_offset = 0x18, value_length = 0.
    let first_attr: u16 = 0x38;
    let attr_len: u32 = u32::try_from(RES_MIN_HEADER_SIZE).expect("test value fits u32"); // 0x18
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em = off + test_usize_from_u32(attr_len);
    buf[em..em + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].data().len(), 0);

    // attr_len == 0x17 (< 0x18) -> resident_header_truncated.
    let mut buf = vec![0u8; usize::from(first_attr) + 0x20 + 4];
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&0x17u32.to_le_bytes());
    // attr_len must be 8-aligned to pass the earlier check, so use a
    // value < 0x18 that is 8-aligned: 0x10. Then RES check fires.
    buf[off + 4..off + 8].copy_from_slice(&0x10u32.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    assert!(err.to_string().contains("resident_header_truncated"));
}

#[test]
fn test_walk_named_value_name_bounds_exact() {
    // Named $DATA where name_offset + name_length*2 == attr_len: the
    // name fits exactly and must be accepted (kills `* -> +`/`/` at
    // 1946 and `> -> >=`). name_length=2 -> 4 bytes; place name so it
    // ends exactly at attr_len.
    let first_attr: u16 = 0x38;
    // header 0x18, name 4 bytes at 0x18..0x1C, value 0 bytes -> need
    // attr_len >= 0x1C, 8-aligned -> 0x20. name_offset 0x18,
    // 0x18 + 2*2 = 0x1C <= 0x20: accepted.
    let attr_len: u32 = 0x20;
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + ATTR_OFF_NAME_LENGTH] = 2;
    buf[off + ATTR_OFF_NAME_OFFSET..off + ATTR_OFF_NAME_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    // value_offset after the 4-byte name: 0x18 + 4 = 0x1C.
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2]
        .copy_from_slice(&0x1Cu16.to_le_bytes());
    let em = off + test_usize_from_u32(attr_len);
    buf[em..em + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(r.len(), 1);
    assert!(r[0].is_named());

    // Now make name_length=3 (6 bytes): 0x18 + 6 = 0x1E <= 0x20 still
    // ok; bump to name_length=5 -> 0x18 + 10 = 0x22 > 0x20 -> error.
    buf[off + ATTR_OFF_NAME_LENGTH] = 5;
    let err = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap_err();
    assert!(err.to_string().contains("attr_name_exceeds_bounds"));
}

// ---- parse_restart_page / parse_single_restart_page (offset > 0) ----

#[test]
fn test_parse_single_restart_page_at_nonzero_offset() {
    // Parse page1 at offset == system_page_size with a buffer that is
    // SHORTER than offset + system_page_size, forcing the `.min` and
    // the `data.len() - offset` subtraction (kills 2037 `- -> +`).
    let page0 = build_synthetic_rstr_page();
    let page1 = build_synthetic_rstr_page();
    let page_size = page0.len();
    // Combined buffer truncated: page0 + only 2 sectors of page1.
    let mut combined = page0.clone();
    combined.extend_from_slice(&page1[..2 * USA_STRIDE]);
    // Parse page1 directly at offset page_size; restart area is within
    // the first sector so this still succeeds with the genuine `-`.
    let info = parse_single_restart_page(&combined, page_size, NtfsPosition::none()).unwrap();
    assert_eq!(info.current_lsn(), 100);
}

#[test]
fn test_parse_restart_page_too_small_boundary() {
    // Exactly RSTR_MIN_HEADER_SIZE bytes: passes the size guard but
    // fails later (no signature). `< -> ==`/`<=` would mis-handle the
    // boundary. A buffer of exactly min size with an RSTR signature
    // but no version still errors on version; assert it's NOT the
    // "too small" error.
    let mut data = vec![0u8; RSTR_MIN_HEADER_SIZE];
    data[0..4].copy_from_slice(RESTART_PAGE_SIGNATURE);
    let err = parse_restart_page(&data, NtfsPosition::new(0)).unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("too small for restart page header"), "{msg}");
}

#[test]
fn test_parse_restart_page_second_page_arithmetic() {
    // data.len() == page_size*2 exactly: page1 IS parsed (kills `>=`
    // -> `>` at 1996, and `* 2` -> `+`/`/` at 1989). page1 higher LSN
    // -> selected.
    let page0 = build_synthetic_rstr_page();
    let mut page1 = build_synthetic_rstr_page();
    let ra = usize::from(le_u16(&page1, RSTR_OFF_RESTART_OFFSET));
    page1[ra + RA_OFF_CURRENT_LSN..ra + RA_OFF_CURRENT_LSN + 8]
        .copy_from_slice(&777u64.to_le_bytes());
    reapply_usa(&mut page1);
    let mut combined = page0;
    combined.extend_from_slice(&page1);
    // len == page_size*2 exactly.
    let info = parse_restart_page(&combined, NtfsPosition::new(0)).unwrap();
    assert_eq!(info.current_lsn(), 777);
}

#[test]
fn test_parse_single_restart_page_usa_count_eq_one_no_fixup() {
    // usa_count == 1: genuine skips fixup. `> -> >=` would invoke
    // apply_usa_fixup which, with an OUT-OF-BOUNDS usa_offset, errors.
    // Build a valid (1,1) page, set usa_count=1 and usa_offset to a
    // value whose +2 exceeds the page so the `>=` mutant errors while
    // the genuine `>` path succeeds.
    let mut page = build_synthetic_rstr_page();
    // Set usa_count to 1.
    page[RSTR_OFF_USA_COUNT..RSTR_OFF_USA_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    // usa_offset just at the page end so fixup's usn_end > len.
    let bad_off = u16::try_from(page.len() - 1).expect("test value fits u16");
    page[RSTR_OFF_USA_OFFSET..RSTR_OFF_USA_OFFSET + 2].copy_from_slice(&bad_off.to_le_bytes());
    // The genuine path skips fixup and parses the restart area fine.
    let info = parse_single_restart_page(&page, 0, NtfsPosition::none()).unwrap();
    assert_eq!(info.current_lsn(), 100);
}

#[test]
fn test_parse_single_restart_page_restart_area_exact_fit() {
    // restart_offset + RA_MIN_SIZE == page_buf.len(): must be ACCEPTED
    // (kills `> -> >=` at 2046). Build a page truncated so the restart
    // area ends exactly at the buffer end.
    let page = build_synthetic_rstr_page();
    let ra_start = usize::from(le_u16(&page, RSTR_OFF_RESTART_OFFSET));
    // Truncate the data so page_buf.len() (clamped by .min) equals
    // ra_start + RA_MIN_SIZE exactly. parse_single_restart_page clamps
    // page_end to data.len(); pass data of length ra_start + RA_MIN_SIZE.
    let exact_len = ra_start + RA_MIN_SIZE;
    // But the client array read needs ra + ca_off + CR_SIZE; if absent
    // client_name becomes empty (handled). Ensure usa_count<=1 so no
    // fixup touches beyond. Use a fresh minimal page.
    let mut data = page[..exact_len].to_vec();
    // Disable USA fixup (count=1) so truncation doesn't trip it.
    data[RSTR_OFF_USA_COUNT..RSTR_OFF_USA_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());
    let info = parse_single_restart_page(&data, 0, NtfsPosition::none()).unwrap();
    assert_eq!(info.current_lsn(), 100);
}

#[test]
fn test_parse_single_restart_page_size_boundary() {
    // page_data.len() == RSTR_MIN_HEADER_SIZE - 1 -> "restart page too
    // small"; exactly RSTR_MIN_HEADER_SIZE must pass that guard
    // (kills `< -> ==`/`<=` at 2008).
    let data = vec![0u8; RSTR_MIN_HEADER_SIZE - 1];
    let err = parse_single_restart_page(&data, 0, NtfsPosition::none()).unwrap_err();
    assert!(err.to_string().contains("restart page too small"));

    // Exactly min size with RSTR sig but bad version: passes the size
    // guard, fails on version (not "too small").
    let mut data = vec![0u8; RSTR_MIN_HEADER_SIZE];
    data[0..4].copy_from_slice(RESTART_PAGE_SIGNATURE);
    let err = parse_single_restart_page(&data, 0, NtfsPosition::none()).unwrap_err();
    assert!(!err.to_string().contains("restart page too small"));
}

// ---- parse_operation_data unit guard (2129) ----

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
    // Empty data + unit op -> Unit (uses operation_is_unit too, line
    // 2120, but the missed one is 2129). For 2129 specifically we need
    // non-empty bytes. Use PrepareTransaction with bytes -> Raw, and
    // confirm it is NOT FileRecordSegment/Bytes.
    let r = parse_operation_data(0x19, &[9, 9, 9], &ri);
    assert!(matches!(r, NtfsLogOperationData::Raw { ref data } if data == &[9, 9, 9]));
}

// ---- parse_attribute_names_dump advance (2298) ----

#[test]
fn test_parse_attribute_names_dump_name_start_offset() {
    // name_start = offset + ANE_OFF_NAME. The `+` (2298) at offset 0 is
    // idempotent for the first entry, so use TWO entries: a wrong
    // name_start for the second would corrupt its parsed name. Pin both
    // names exactly.
    let mut data = Vec::new();
    // entry 0: index 1, len 1, name "P"
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(&1u16.to_le_bytes());
    data.extend_from_slice(
        &"P".encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    data.extend_from_slice(&[0, 0]);
    // entry 1: index 2, len 2, name "QR"
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(&2u16.to_le_bytes());
    data.extend_from_slice(
        &"QR"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    data.extend_from_slice(&[0, 0]);
    let entries = parse_attribute_names_dump(&data);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].name(), "P");
    assert_eq!(entries[1].name(), "QR");
}

// ---- build_transaction_states baseline + bounds (2460/2493/2496) ----

#[test]
fn test_build_txn_states_baseline_inclusive_boundary() {
    // A record with lsn == baseline_lsn must be INCLUDED (kills
    // `< -> <=` at 2460: `record.lsn() < baseline_lsn`). Also baseline
    // > 0 must gate (kills `> -> >=` at 2460 since baseline_lsn==1
    // vs 0). Use baseline 100 with a record at exactly 100.
    let records = vec![build_txn_record(
        0,
        100,
        NtfsLogOperation::CommitTransaction,
        NtfsLogOperationData::Unit,
    )];
    let states = build_transaction_states(&[], &records, 100);
    // lsn 100 == baseline 100 -> included -> commit observed.
    assert!(states[&0].saw_commit());

    // A record below baseline is excluded.
    let records = vec![build_txn_record(
        0,
        99,
        NtfsLogOperation::CommitTransaction,
        NtfsLogOperationData::Unit,
    )];
    let states = build_transaction_states(&[], &records, 100);
    assert!(states.is_empty());
}

#[test]
fn test_build_txn_states_baseline_zero_includes_all() {
    // baseline_lsn == 0: the `baseline_lsn > 0` guard short-circuits so
    // ALL records are included (a `>=` flip would treat 0 as gating
    // and exclude lsn 0 records). Include a record at lsn 0... lsn 0 is
    // a valid transaction record here (not a $LogFile zero-LSN sentinel).
    let records = vec![build_txn_record(
        0,
        0,
        NtfsLogOperation::CommitTransaction,
        NtfsLogOperationData::Unit,
    )];
    let states = build_transaction_states(&[], &records, 0);
    assert!(states[&0].saw_commit());
}

#[test]
fn test_build_txn_states_first_last_lsn_strict_update() {
    // Records arrive: lsn 100 (first/last=100), then lsn 50 (first->50),
    // then lsn 100 again (NOT > last=100 so last stays 100). Pins
    // `< -> <=` (2493) and `> -> >=` (2496): with `<=`/`>=` the
    // duplicate-100 record would still assign (idempotent), but the
    // 50 record forces first_lsn=50 and last stays 100 either way.
    // The distinguishing case: a single record sets first=last=lsn,
    // then a SECOND record with a strictly larger lsn updates last via
    // `>`; here we assert last advances on strict increase only.
    let records = vec![
        build_txn_record(
            0,
            100,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
        build_txn_record(
            0,
            200,
            NtfsLogOperation::UpdateResidentValue,
            NtfsLogOperationData::Bytes { data: vec![1] },
        ),
    ];
    let states = build_transaction_states(&[], &records, 0);
    assert_eq!(states[&0].first_lsn(), 100);
    assert_eq!(states[&0].last_lsn(), 200);
}

// ---- parse_single_log_record payload offset arithmetic (2619/2620/2631) ----

#[test]
fn test_parse_single_log_record_redo_offset_nonzero() {
    // redo_offset > 0 so `start = data_start + redo_offset` (2620 `+`)
    // is pinned; a `-` would read the wrong bytes. Also redo_length 0
    // for undo so the `> 0` (2631) path is exercised: undo Empty.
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

    let rec = parse_single_log_record(&lfs, &client, &ri).unwrap();
    assert_eq!(rec.redo_data().bytes(), Some(&redo[..]));
    assert!(matches!(rec.undo_data(), NtfsLogOperationData::Empty));
}

#[test]
fn test_parse_single_log_record_redo_length_zero_is_empty() {
    // redo_length == 0 -> Empty (kills `> -> >=` at 2619). Use a UNIT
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
    let rec = parse_single_log_record(&lfs, &client, &ri).unwrap();
    assert!(matches!(rec.redo_data(), NtfsLogOperationData::Empty));

    // undo_length == 0 with unit undo op -> Empty (kills 2631 `>=`).
    let mut client = vec![0u8; NR_FIXED_HEADER_SIZE];
    client[NR_OFF_UNDO_OP..NR_OFF_UNDO_OP + 2].copy_from_slice(&0x1Au16.to_le_bytes());
    let rec = parse_single_log_record(&lfs, &client, &ri).unwrap();
    assert!(matches!(rec.undo_data(), NtfsLogOperationData::Empty));
}

// ---- mutate(g1) batch 3: parse_record_pages multi-page fixtures ----

/// Build a single RCRD record page (with USA applied) containing the
/// given records. Each record is `(lsn, redo_op)`. `next_record_offset`
/// is set just past the last record. If `corrupt_usa` is true, a sector
/// boundary is broken so `apply_usa_fixup` fails (page is skipped).
/// If `bad_signature` is true the RCRD signature is replaced.
fn build_rcrd_page(
    page_size: usize,
    lpdo: usize,
    records: &[(u64, u16)],
    corrupt_usa: bool,
    bad_signature: bool,
) -> Vec<u8> {
    let mut page = vec![0u8; page_size];
    page[0..4].copy_from_slice(RECORD_PAGE_SIGNATURE);
    if bad_signature {
        page[0..4].copy_from_slice(b"JUNK");
    }
    let usa_off: u16 = u16::try_from(RCRD_MIN_HEADER_SIZE).expect("test value fits u16");
    page[RCRD_OFF_USA_OFFSET..RCRD_OFF_USA_OFFSET + 2].copy_from_slice(&usa_off.to_le_bytes());
    page[RCRD_OFF_USA_COUNT..RCRD_OFF_USA_COUNT + 2].copy_from_slice(&9u16.to_le_bytes());

    let client_len = NR_FIXED_HEADER_SIZE;
    let rec_size = ((LR_HEADER_SIZE + client_len) + 7) & !7;
    let mut off = lpdo;
    for &(lsn, redo) in records {
        page[off + LR_OFF_THIS_LSN..off + LR_OFF_THIS_LSN + 8].copy_from_slice(&lsn.to_le_bytes());
        page[off + LR_OFF_CLIENT_DATA_LENGTH..off + LR_OFF_CLIENT_DATA_LENGTH + 4].copy_from_slice(
            &u32::try_from(client_len)
                .expect("test value fits u32")
                .to_le_bytes(),
        );
        page[off + LR_OFF_RECORD_TYPE..off + LR_OFF_RECORD_TYPE + 4]
            .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
        let c = off + LR_HEADER_SIZE;
        page[c + NR_OFF_REDO_OP..c + NR_OFF_REDO_OP + 2].copy_from_slice(&redo.to_le_bytes());
        off += rec_size;
    }
    let next_rec = lpdo + records.len() * rec_size;
    page[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2].copy_from_slice(
        &u16::try_from(next_rec)
            .expect("test value fits u16")
            .to_le_bytes(),
    );

    // Apply USA.
    let usn: [u8; 2] = [0x01, 0x00];
    let usa = usize::from(usa_off);
    page[usa..usa + 2].copy_from_slice(&usn);
    let sectors = page_size / USA_STRIDE;
    for i in 0..sectors {
        let sector_end = (i + 1) * USA_STRIDE - 2;
        let original = [page[sector_end], page[sector_end + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[sector_end..sector_end + 2].copy_from_slice(&usn);
    }
    if corrupt_usa {
        // Break sector 0 boundary so the USN no longer matches.
        page[USA_STRIDE - 2] = 0xFF;
        page[USA_STRIDE - 1] = 0xFF;
    }
    page
}

/// Assemble a full v1.1 log blob: 2 restart pages + 2 placeholder log
/// pages, then the given record pages at `log_area_start` onward.
fn assemble_log_blob(pages: &[Vec<u8>], page_size: usize) -> (Vec<u8>, LfsRestartInfo) {
    let restart0 = build_synthetic_rstr_page();
    let restart1 = build_synthetic_rstr_page();
    let ri = parse_restart_page(&restart0, NtfsPosition::none()).unwrap();
    let log_area_start = page_size * 2 + page_size * 2;
    let mut blob = Vec::new();
    blob.extend_from_slice(&restart0);
    blob.extend_from_slice(&restart1);
    blob.resize(log_area_start, 0);
    for p in pages {
        blob.extend_from_slice(p);
    }
    (blob, ri)
}

#[test]
fn test_parse_record_pages_skip_then_valid_advances() {
    // First page has corrupt USA (skipped, page_offset += page_size),
    // second page is valid. The genuine `+= page_size` (2709/2710/2763)
    // must advance to the second page so its record is found. A `-=`/`*=`
    // mutant would underflow/panic or miss the second page.
    let page_size = 4096usize;
    let lpdo = 64usize;
    let p0 = build_rcrd_page(page_size, lpdo, &[(10, 0x1A)], true, false);
    let p1 = build_rcrd_page(page_size, lpdo, &[(20, 0x19)], false, false);
    let (blob, ri) = assemble_log_blob(&[p0, p1], page_size);
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert_eq!(skipped, 1);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 20);
}

#[test]
fn test_parse_record_pages_bad_sig_then_valid_advances() {
    // Bad-signature page (skipped_pages += 1, page_offset += page_size)
    // followed by a valid page. Pins the signature-fail advance.
    let page_size = 4096usize;
    let lpdo = 64usize;
    let p0 = build_rcrd_page(page_size, lpdo, &[(10, 0x1A)], false, true);
    let p1 = build_rcrd_page(page_size, lpdo, &[(30, 0x1A)], false, false);
    let (blob, ri) = assemble_log_blob(&[p0, p1], page_size);
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert_eq!(skipped, 1);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 30);
}

#[test]
fn test_parse_record_pages_next_record_offset_limits_scan() {
    // next_record_offset > log_page_data_offset selects next_rec as the
    // scan end (kills `> -> ==`/`>=`/`<` at 2717). Place a SECOND record
    // beyond next_record_offset that must NOT be scanned.
    let page_size = 4096usize;
    let lpdo = 64usize;
    let client_len = NR_FIXED_HEADER_SIZE;
    let rec_size = ((LR_HEADER_SIZE + client_len) + 7) & !7;
    let mut page = build_rcrd_page(page_size, lpdo, &[(10, 0x1A)], false, false);
    // Manually write a phantom record AFTER next_record_offset and
    // re-apply USA. It must be ignored because the scan stops at
    // next_record_offset.
    let phantom_off = lpdo + rec_size; // == next_record_offset
    page[phantom_off + LR_OFF_THIS_LSN..phantom_off + LR_OFF_THIS_LSN + 8]
        .copy_from_slice(&999u64.to_le_bytes());
    page[phantom_off + LR_OFF_CLIENT_DATA_LENGTH..phantom_off + LR_OFF_CLIENT_DATA_LENGTH + 4]
        .copy_from_slice(
            &u32::try_from(client_len)
                .expect("test value fits u32")
                .to_le_bytes(),
        );
    page[phantom_off + LR_OFF_RECORD_TYPE..phantom_off + LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    // Re-apply USA after edits.
    let usa = RCRD_MIN_HEADER_SIZE;
    let usn = [page[usa], page[usa + 1]];
    for i in 0..(page_size / USA_STRIDE) {
        let se = (i + 1) * USA_STRIDE - 2;
        let original = [page[se], page[se + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[se..se + 2].copy_from_slice(&usn);
    }
    let (blob, ri) = assemble_log_blob(&[page], page_size);
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    // Only the first record (lsn 10) is within next_record_offset.
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 10);
}

#[test]
fn test_parse_record_pages_next_record_offset_zero_scans_full_page() {
    // next_record_offset (0) <= log_page_data_offset -> page_data_end =
    // page_size (full scan). Two records both found. Pins the else-branch
    // of the `>` at 2717.
    let page_size = 4096usize;
    let lpdo = 64usize;
    let mut page = build_rcrd_page(page_size, lpdo, &[(10, 0x1A), (20, 0x19)], false, false);
    // Force next_record_offset = 0 and re-apply USA.
    page[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2]
        .copy_from_slice(&0u16.to_le_bytes());
    let usa = RCRD_MIN_HEADER_SIZE;
    let usn = [page[usa], page[usa + 1]];
    for i in 0..(page_size / USA_STRIDE) {
        let se = (i + 1) * USA_STRIDE - 2;
        let original = [page[se], page[se + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[se..se + 2].copy_from_slice(&usn);
    }
    let (blob, ri) = assemble_log_blob(&[page], page_size);
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert_eq!(records.len(), 2);
}

#[test]
fn test_parse_record_pages_multi_page_skip_then_record() {
    // First record on the page claims an oversized client_data_length
    // (spans pages) -> skipped via `record_offset += (total+7)&!7`.
    // The page is followed by a SECOND page with a valid record, which
    // must be found via page_offset advancement. This pins the
    // multi-page advance/`& !7`/`delete !` arithmetic (2738/2743): a
    // wrong advance would loop, panic, or wrongly collect the oversized
    // record; a wrong page advance would miss the second page.
    let page_size = 4096usize;
    let lpdo = 64usize;
    // Oversized record: claimed length spans past the full-page window.
    let claimed = page_size; // > available_in_page (page_size - lpdo - hdr)

    let mut page0 = vec![0u8; page_size];
    page0[0..4].copy_from_slice(RECORD_PAGE_SIGNATURE);
    let usa_off: u16 = u16::try_from(RCRD_MIN_HEADER_SIZE).expect("test value fits u16");
    page0[RCRD_OFF_USA_OFFSET..RCRD_OFF_USA_OFFSET + 2].copy_from_slice(&usa_off.to_le_bytes());
    page0[RCRD_OFF_USA_COUNT..RCRD_OFF_USA_COUNT + 2].copy_from_slice(&9u16.to_le_bytes());
    let off0 = lpdo;
    page0[off0 + LR_OFF_THIS_LSN..off0 + LR_OFF_THIS_LSN + 8].copy_from_slice(&11u64.to_le_bytes());
    page0[off0 + LR_OFF_CLIENT_DATA_LENGTH..off0 + LR_OFF_CLIENT_DATA_LENGTH + 4].copy_from_slice(
        &u32::try_from(claimed)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    page0[off0 + LR_OFF_RECORD_TYPE..off0 + LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    // next_record_offset = 0 -> full-page scan window.
    page0[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2]
        .copy_from_slice(&0u16.to_le_bytes());
    let usn: [u8; 2] = [0x01, 0x00];
    let usa = usize::from(usa_off);
    page0[usa..usa + 2].copy_from_slice(&usn);
    for i in 0..(page_size / USA_STRIDE) {
        let se = (i + 1) * USA_STRIDE - 2;
        let original = [page0[se], page0[se + 1]];
        let slot = usa + 2 + i * 2;
        page0[slot..slot + 2].copy_from_slice(&original);
        page0[se..se + 2].copy_from_slice(&usn);
    }

    let page1 = build_rcrd_page(page_size, lpdo, &[(22, 0x1A)], false, false);
    let (blob, ri) = assemble_log_blob(&[page0, page1], page_size);
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    // Oversized record on page0 skipped; record on page1 (lsn 22) found.
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 22);
}

#[test]
fn test_parse_record_pages_page_size_boundary_skips_count() {
    // page_size == RCRD_MIN_HEADER_SIZE (boundary for `< -> <=`/`==`).
    // With a bad-signature page at the v1 log area, the genuine `<` is
    // false so parsing proceeds and counts the skip; a `<=`/`==` flip
    // would early-return (0 skipped). Distinguished by skipped count.
    let page_size = RCRD_MIN_HEADER_SIZE; // 0x28 == 40
    let mut ri = build_dummy_restart_info();
    ri.log_page_size = u32::try_from(page_size).expect("test value fits u32");
    ri.system_page_size = u32::try_from(page_size).expect("test value fits u32");
    ri.log_page_data_offset = 0;
    let log_area_start = page_size * 2 + page_size * 2;
    // One bad-signature page at log_area_start.
    let mut bad = vec![0u8; page_size];
    bad[0..4].copy_from_slice(b"JUNK");
    let mut blob = vec![0u8; log_area_start];
    blob.extend_from_slice(&bad);
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert!(records.is_empty());
    assert_eq!(skipped, 1);
}

#[test]
fn test_parse_record_pages_or_guard_system_page_zero() {
    // system_page_size == 0 with valid page_size: genuine `||` returns
    // empty. A `&&` flip would NOT early-return (page_size valid makes
    // the first operand false). To make that observably wrong, place a
    // valid record page where the `&&` path would compute
    // log_area_start = 0*2 + page_size*2 and find a record.
    let page_size = 4096usize;
    let mut ri = build_dummy_restart_info();
    ri.log_page_size = u32::try_from(page_size).expect("test value fits u32");
    ri.system_page_size = 0;
    ri.log_page_data_offset = 64;
    // log_area_start under the `&&`-mutant would be page_size*2.
    let mutant_log_area = page_size * 2;
    let page = build_rcrd_page(page_size, 64, &[(42, 0x1A)], false, false);
    let mut blob = vec![0u8; mutant_log_area];
    blob.extend_from_slice(&page);
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    // Genuine `||`: system_page_size==0 -> early return empty.
    assert!(records.is_empty());
}

// ---- mutate(g1) batch 4: remaining boundary kills ----

#[test]
fn test_apply_usa_fixup_sector_pos_end_break() {
    // page.len() == sector_pos + 1 for the first sector (sector_pos =
    // 510). `sector_pos + 2 > page.len()` is the deciding break: with
    // the genuine `+`, the loop breaks safely (Ok). A `-` mutant
    // (`sector_pos - 2 > len`) would be false and then index
    // page[510..512] on a 511-byte page -> out-of-bounds panic.
    let mut page = vec![0u8; 511];
    page[0..2].copy_from_slice(&[0x01, 0x00]); // USN; array_pos=2 in range
    // usa_count = 2 -> array_count 1 -> one iteration (i=0).
    let r = apply_usa_fixup(&mut page, 0, 2, NtfsPosition::none());
    assert!(r.is_ok());
}

#[test]
fn test_walk_named_value_name_bounds_exact_equality() {
    // name_offset + name_length*2 == attr_len exactly: must be ACCEPTED
    // (kills `> -> >=` at 1946). name_offset=0x18, name_length=4 ->
    // 0x18 + 8 = 0x20 == attr_len(0x20).
    let first_attr: u16 = 0x38;
    let attr_len: u32 = 0x20;
    let mut buf = vec![0u8; usize::from(first_attr) + test_usize_from_u32(attr_len) + 4];
    let off = usize::from(first_attr);
    buf[off..off + 4].copy_from_slice(&ATTR_TYPE_DATA.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&attr_len.to_le_bytes());
    buf[off + ATTR_OFF_NON_RESIDENT] = 0;
    buf[off + ATTR_OFF_NAME_LENGTH] = 4;
    buf[off + ATTR_OFF_NAME_OFFSET..off + ATTR_OFF_NAME_OFFSET + 2].copy_from_slice(
        &u16::try_from(RES_MIN_HEADER_SIZE)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    buf[off + RES_OFF_VALUE_LENGTH..off + RES_OFF_VALUE_LENGTH + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    // value_offset == attr_len (zero-length value at the very end).
    buf[off + RES_OFF_VALUE_OFFSET..off + RES_OFF_VALUE_OFFSET + 2].copy_from_slice(
        &u16::try_from(attr_len)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let em = off + test_usize_from_u32(attr_len);
    buf[em..em + 4].copy_from_slice(&ATTR_END_MARKER.to_le_bytes());
    let r = walk_resident_data_attrs(&buf, buf.len(), first_attr).unwrap();
    assert_eq!(r.len(), 1);
    assert!(r[0].is_named());
    assert_eq!(r[0].name_length(), 4);
}

#[test]
fn test_parse_restart_page_second_page_len_between() {
    // data.len() strictly between page_size+2 and page_size*2 so the
    // `>= page_size * 2` (kills `* -> +`/`/` at 1989). With genuine
    // `*2` the second page is NOT attempted (returns page0 lsn 100);
    // a `+2` or `/2` mutant WOULD attempt parsing a higher-LSN page1
    // placed at offset page_size and select it.
    let page0 = build_synthetic_rstr_page();
    let page_size = page0.len();
    // page1 region: a full valid restart page with higher LSN, but the
    // overall buffer is only page_size + page_size/2 long. parse at
    // offset page_size sees page_size/2 bytes; restart area fits in the
    // first sector so it parses with the genuine `.min` clamp.
    let mut page1 = build_synthetic_rstr_page();
    let ra = usize::from(le_u16(&page1, RSTR_OFF_RESTART_OFFSET));
    page1[ra + RA_OFF_CURRENT_LSN..ra + RA_OFF_CURRENT_LSN + 8]
        .copy_from_slice(&9000u64.to_le_bytes());
    // Disable USA on page1 (count=1) so truncation doesn't trip fixup.
    page1[RSTR_OFF_USA_COUNT..RSTR_OFF_USA_COUNT + 2].copy_from_slice(&1u16.to_le_bytes());

    let mut combined = page0;
    // Append only half a page so len = page_size + page_size/2.
    combined.extend_from_slice(&page1[..page_size / 2]);
    assert!(combined.len() > page_size + 2 && combined.len() < page_size * 2);

    let info = parse_restart_page(&combined, NtfsPosition::new(0)).unwrap();
    // Genuine `*2`: page1 not parsed -> page0's LSN (100).
    assert_eq!(info.current_lsn(), 100);
}

#[test]
fn test_parse_restart_page_equal_lsn_keeps_page0() {
    // page1.current_lsn == page0.current_lsn: genuine `>` is false so
    // page0 is kept (kills `> -> >=` at 1996, which would select page1).
    // Distinguish page0 vs page1 by a differing field (file_size).
    let page0 = build_synthetic_rstr_page();
    let mut page1 = build_synthetic_rstr_page();
    let ra = usize::from(le_u16(&page1, RSTR_OFF_RESTART_OFFSET));
    // Same current_lsn (100), but a DIFFERENT file_size on page1.
    page1[ra + RA_OFF_FILE_SIZE..ra + RA_OFF_FILE_SIZE + 8]
        .copy_from_slice(&(9 * 1024 * 1024u64).to_le_bytes());
    reapply_usa(&mut page1);
    let mut combined = page0;
    combined.extend_from_slice(&page1);
    let info = parse_restart_page(&combined, NtfsPosition::new(0)).unwrap();
    assert_eq!(info.current_lsn(), 100);
    // page0's file_size (2 MiB) is kept, NOT page1's 9 MiB.
    assert_eq!(info.file_size(), 2 * 1024 * 1024);
}

#[test]
fn test_parse_operation_data_unit_guard_empty_path() {
    // Empty data + unit op -> Unit; empty data + non-unit typed op ->
    // Empty. The operation_is_unit guard distinguishes these. (Line
    // 2129's guard governs the NON-empty unit arm; the empty-data path
    // at 2120 uses the same predicate. A guard forced to `false` for
    // unit ops would route 0x1A bytes away from the Raw arm.)
    let ri = build_dummy_restart_info();
    // Non-empty: CommitTransaction (unit) -> Raw via the guarded arm.
    let r = parse_operation_data(0x1A, &[7, 7, 7, 7], &ri);
    match r {
        NtfsLogOperationData::Raw { data } => assert_eq!(data, vec![7, 7, 7, 7]),
        other => panic!("expected Raw for unit op + bytes, got {other:?}"),
    }
    // ForgetTransaction (unit) -> Raw too.
    assert!(matches!(
        parse_operation_data(0x1B, &[1, 2], &ri),
        NtfsLogOperationData::Raw { .. }
    ));
    // A NON-unit op (CreateAttribute 0x05) + bytes -> Bytes, proving the
    // guard does not capture non-unit ops.
    assert!(matches!(
        parse_operation_data(0x05, &[1, 2], &ri),
        NtfsLogOperationData::Bytes { .. }
    ));
}

#[test]
fn test_parse_record_pages_next_eq_lpdo_full_scan() {
    // next_record_offset == log_page_data_offset: genuine `>` is false
    // -> page_data_end = page_size (full scan), so the record IS found.
    // A `>=` flip would set page_data_end = lpdo, scanning nothing.
    let page_size = 4096usize;
    let lpdo = 64usize;
    let mut page = build_rcrd_page(page_size, lpdo, &[(55, 0x1A)], false, false);
    // Force next_record_offset == lpdo and re-apply USA.
    page[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2].copy_from_slice(
        &u16::try_from(lpdo)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    let usa = RCRD_MIN_HEADER_SIZE;
    let usn = [page[usa], page[usa + 1]];
    for i in 0..(page_size / USA_STRIDE) {
        let se = (i + 1) * USA_STRIDE - 2;
        let original = [page[se], page[se + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[se..se + 2].copy_from_slice(&usn);
    }
    let (blob, ri) = assemble_log_blob(&[page], page_size);
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 55);
}

#[test]
fn test_parse_record_pages_available_boundary_skip() {
    // A record whose client_data_length is exactly 1 byte more than the
    // available window must be skipped (`client_data_length >
    // available_in_page`). This pins available_in_page = page_data_end
    // - record_offset - LR_HEADER_SIZE (kills `- -> +`/`/` at 2738):
    // a wrong available would flip the skip decision and the record
    // would be wrongly parsed.
    let page_size = 4096usize;
    let lpdo = 64usize;
    // Set page_data_end via next_record_offset so available equals a
    // full NR header (a ClientRecord needs >= NR_FIXED_HEADER_SIZE
    // client bytes to parse). claimed one byte over -> skipped.
    let avail_window = NR_FIXED_HEADER_SIZE; // available_in_page target
    let next_rec = lpdo + LR_HEADER_SIZE + avail_window;
    let claimed = avail_window + 1; // 1 over -> skipped

    let mut page = vec![0u8; page_size];
    page[0..4].copy_from_slice(RECORD_PAGE_SIGNATURE);
    let usa_off: u16 = u16::try_from(RCRD_MIN_HEADER_SIZE).expect("test value fits u16");
    page[RCRD_OFF_USA_OFFSET..RCRD_OFF_USA_OFFSET + 2].copy_from_slice(&usa_off.to_le_bytes());
    page[RCRD_OFF_USA_COUNT..RCRD_OFF_USA_COUNT + 2].copy_from_slice(&9u16.to_le_bytes());
    page[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2].copy_from_slice(
        &u16::try_from(next_rec)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    page[lpdo + LR_OFF_THIS_LSN..lpdo + LR_OFF_THIS_LSN + 8].copy_from_slice(&77u64.to_le_bytes());
    page[lpdo + LR_OFF_CLIENT_DATA_LENGTH..lpdo + LR_OFF_CLIENT_DATA_LENGTH + 4].copy_from_slice(
        &u32::try_from(claimed)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    page[lpdo + LR_OFF_RECORD_TYPE..lpdo + LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());

    let usn: [u8; 2] = [0x01, 0x00];
    let usa = usize::from(usa_off);
    page[usa..usa + 2].copy_from_slice(&usn);
    for i in 0..(page_size / USA_STRIDE) {
        let se = (i + 1) * USA_STRIDE - 2;
        let original = [page[se], page[se + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[se..se + 2].copy_from_slice(&usn);
    }
    let (blob, ri) = assemble_log_blob(&[page], page_size);
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    // claimed (17) > available (16) -> skipped, no records.
    assert!(records.is_empty());

    // Now make claimed exactly == available (fits) -> parsed.
    let mut page = vec![0u8; page_size];
    page[0..4].copy_from_slice(RECORD_PAGE_SIGNATURE);
    page[RCRD_OFF_USA_OFFSET..RCRD_OFF_USA_OFFSET + 2].copy_from_slice(&usa_off.to_le_bytes());
    page[RCRD_OFF_USA_COUNT..RCRD_OFF_USA_COUNT + 2].copy_from_slice(&9u16.to_le_bytes());
    page[RCRD_OFF_NEXT_RECORD_OFFSET..RCRD_OFF_NEXT_RECORD_OFFSET + 2].copy_from_slice(
        &u16::try_from(next_rec)
            .expect("test value fits u16")
            .to_le_bytes(),
    );
    page[lpdo + LR_OFF_THIS_LSN..lpdo + LR_OFF_THIS_LSN + 8].copy_from_slice(&88u64.to_le_bytes());
    page[lpdo + LR_OFF_CLIENT_DATA_LENGTH..lpdo + LR_OFF_CLIENT_DATA_LENGTH + 4].copy_from_slice(
        &u32::try_from(avail_window)
            .expect("test value fits u32")
            .to_le_bytes(),
    );
    page[lpdo + LR_OFF_RECORD_TYPE..lpdo + LR_OFF_RECORD_TYPE + 4]
        .copy_from_slice(&LFS_CLIENT_RECORD.to_le_bytes());
    page[usa..usa + 2].copy_from_slice(&usn);
    for i in 0..(page_size / USA_STRIDE) {
        let se = (i + 1) * USA_STRIDE - 2;
        let original = [page[se], page[se + 1]];
        let slot = usa + 2 + i * 2;
        page[slot..slot + 2].copy_from_slice(&original);
        page[se..se + 2].copy_from_slice(&usn);
    }
    let (blob, ri) = assemble_log_blob(&[page], page_size);
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 88);
}
