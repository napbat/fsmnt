//! The update sequence array fixup.

use crate::logfile::USA_STRIDE;
use crate::logfile::parser::apply_usa_fixup;
use crate::types::NtfsPosition;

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
