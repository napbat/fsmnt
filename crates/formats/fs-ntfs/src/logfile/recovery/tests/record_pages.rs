//! Record pages (`RCRD`).

use crate::logfile::parser::parse_restart_page;
use crate::logfile::recovery::parse_record_pages;
use crate::logfile::tests::support::{
    build_dummy_restart_info, build_synthetic_rstr_page, test_usize_from_u32,
};
use crate::logfile::{
    LFS_CLIENT_RECORD, LR_HEADER_SIZE, LR_OFF_CLIENT_DATA_LENGTH, LR_OFF_RECORD_TYPE,
    LR_OFF_THIS_LSN, LfsRestartInfo, NR_FIXED_HEADER_SIZE, NR_OFF_REDO_OP, RCRD_MIN_HEADER_SIZE,
    RCRD_OFF_NEXT_RECORD_OFFSET, RCRD_OFF_USA_COUNT, RCRD_OFF_USA_OFFSET, RECORD_PAGE_SIGNATURE,
    USA_STRIDE,
};
use crate::types::NtfsPosition;
use alloc::vec::Vec;
use fsmnt_parser_core::bytes::le_u16;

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
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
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
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
    assert_eq!(skipped, 1);
    assert_eq!(records.len(), 1);
}

#[test]
fn test_parse_record_pages_page_size_guard() {
    // page_size < RCRD_MIN_HEADER_SIZE -> empty result. Build a
    // restart_info with a tiny log_page_size.
    let mut ri = build_dummy_restart_info();
    ri.log_page_size = u32::try_from(RCRD_MIN_HEADER_SIZE - 1).expect("test value fits u32");
    let (records, skipped) = parse_record_pages(&[0u8; 4096], &ri, NtfsPosition::none()).unwrap();
    assert!(records.is_empty());
    assert_eq!(skipped, 0);

    // system_page_size == 0 -> also empty.
    let mut ri = build_dummy_restart_info();
    ri.system_page_size = 0;
    let (records, _) = parse_record_pages(&[0u8; 4096], &ri, NtfsPosition::none()).unwrap();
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
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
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
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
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

    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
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

    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
    // The oversized record is skipped; no records collected.
    assert!(records.is_empty());
}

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
    // second page is valid. The genuine `+= page_size`
    // must advance to the second page so its record is found. A `-=`/`*=`
    // mutant would underflow/panic or miss the second page.
    let page_size = 4096usize;
    let lpdo = 64usize;
    let p0 = build_rcrd_page(page_size, lpdo, &[(10, 0x1A)], true, false);
    let p1 = build_rcrd_page(page_size, lpdo, &[(20, 0x19)], false, false);
    let (blob, ri) = assemble_log_blob(&[p0, p1], page_size);
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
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
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
    assert_eq!(skipped, 1);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 30);
}

#[test]
fn test_parse_record_pages_next_record_offset_limits_scan() {
    // next_record_offset > log_page_data_offset selects next_rec as the
    // scan end (kills `> -> ==`/`>=`/`<`). Place a SECOND record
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
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
    // Only the first record (lsn 10) is within next_record_offset.
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 10);
}

#[test]
fn test_parse_record_pages_next_record_offset_zero_scans_full_page() {
    // next_record_offset (0) <= log_page_data_offset -> page_data_end =
    // page_size (full scan). Two records both found. Pins the else-branch
    // of the `>`.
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
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
    assert_eq!(records.len(), 2);
}

#[test]
fn test_parse_record_pages_multi_page_skip_then_record() {
    // First record on the page claims an oversized client_data_length
    // (spans pages) -> skipped via `record_offset += (total+7)&!7`.
    // The page is followed by a SECOND page with a valid record, which
    // must be found via page_offset advancement. This pins the
    // multi-page advance/`& !7`/`delete !` arithmetic: a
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
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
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
    let (records, skipped) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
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
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
    // Genuine `||`: system_page_size==0 -> early return empty.
    assert!(records.is_empty());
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
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 55);
}

#[test]
fn test_parse_record_pages_available_boundary_skip() {
    // A record whose client_data_length is exactly 1 byte more than the
    // available window must be skipped (`client_data_length >
    // available_in_page`). This pins available_in_page = page_data_end
    // - record_offset - LR_HEADER_SIZE (kills `- -> +`/`/`):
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
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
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
    let (records, _) = parse_record_pages(&blob, &ri, NtfsPosition::none()).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].lsn(), 88);
}
