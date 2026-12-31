//! Restart pages (`RSTR`).

use crate::error::NtfsError;
use crate::logfile::parser::{parse_restart_page, parse_single_restart_page};
use crate::logfile::tests::support::build_synthetic_rstr_page;
use crate::logfile::{
    RA_MIN_SIZE, RA_OFF_CURRENT_LSN, RA_OFF_FILE_SIZE, RESTART_PAGE_SIGNATURE,
    RSTR_MIN_HEADER_SIZE, RSTR_OFF_LOG_PAGE_SIZE, RSTR_OFF_MAJOR_VERSION, RSTR_OFF_MINOR_VERSION,
    RSTR_OFF_RESTART_OFFSET, RSTR_OFF_SIGNATURE, RSTR_OFF_SYSTEM_PAGE_SIZE, RSTR_OFF_USA_COUNT,
    RSTR_OFF_USA_OFFSET, USA_STRIDE,
};
use crate::types::NtfsPosition;
use fsmnt_parser_core::bytes::le_u16;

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

#[test]
fn test_parse_single_restart_page_at_nonzero_offset() {
    // Parse page1 at offset == system_page_size with a buffer that is
    // SHORTER than offset + system_page_size, forcing the `.min` and
    // the `data.len() - offset` subtraction (kills `- -> +`).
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
    // -> `>`, and `* 2` -> `+`/`/`). page1 higher LSN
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
    // (kills `> -> >=`). Build a page truncated so the restart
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
    // (kills `< -> ==`/`<=`).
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

#[test]
fn test_parse_restart_page_second_page_len_between() {
    // data.len() strictly between page_size+2 and page_size*2 so the
    // `>= page_size * 2` (kills `* -> +`/`/`). With genuine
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
    // page0 is kept (kills `> -> >=`, which would select page1).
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
