//! The transaction table dump and its selection.

use crate::logfile::recovery::{parse_transaction_table_dump, select_transaction_table_dump};
use crate::logfile::tests::support::build_transaction_table_entry;
use crate::logfile::{NtfsClientRestartArea, TTE_ALLOCATED_MARKER, TransactionTableDumpEntry};

#[test]
fn test_parse_transaction_table_dump_single() {
    let data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 1, 100, 200, 150);
    let entries = parse_transaction_table_dump(&data).unwrap();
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
    let entries = parse_transaction_table_dump(&data).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].entry_index(), 0);
    assert!(entries[0].is_active());
    assert_eq!(entries[1].entry_index(), 1);
    assert!(entries[1].is_committed());
}

#[test]
fn test_parse_transaction_table_dump_free_entry() {
    let data = build_transaction_table_entry(2, 0, 0, 0, 0);
    let entries = parse_transaction_table_dump(&data).unwrap();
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
    let entries = parse_transaction_table_dump(&data).unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].entry_index(), 0);
    assert_eq!(entries[1].entry_index(), 1);
    assert_eq!(entries[2].entry_index(), 2);
}

#[test]
fn test_parse_transaction_table_dump_truncated() {
    let mut data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 1, 100, 200, 150);
    data.extend([0u8; 10]);
    let entries = parse_transaction_table_dump(&data).unwrap();
    assert_eq!(entries.len(), 1);
}

#[test]
fn test_parse_transaction_table_dump_empty() {
    let entries = parse_transaction_table_dump(&[]).unwrap();
    assert!(entries.is_empty());
}

#[test]
fn test_parse_transaction_table_dump_unknown_state() {
    let data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 99, 100, 200, 150);
    let entries = parse_transaction_table_dump(&data).unwrap();
    assert_eq!(entries[0].raw_state(), 99);
    assert!(!entries[0].is_active());
    assert!(!entries[0].is_prepared());
    assert!(!entries[0].is_committed());
}

#[test]
fn test_parse_transaction_table_dump_prepared() {
    let data = build_transaction_table_entry(TTE_ALLOCATED_MARKER, 2, 100, 200, 150);
    let entries = parse_transaction_table_dump(&data).unwrap();
    assert!(entries[0].is_prepared());
}

fn tte_entry(index: u32) -> &'static [TransactionTableDumpEntry] {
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
    .leak()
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
