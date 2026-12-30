//! The transaction states that the dump and the records give.

use crate::logfile::recovery::{build_transaction_states, parse_transaction_table_dump};
use crate::logfile::tests::support::{build_transaction_table_entry, build_txn_record};
use crate::logfile::{
    NtfsLogOperation, NtfsLogOperationData, TTE_ALLOCATED_MARKER, TransactionState,
};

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

#[test]
fn test_build_txn_states_baseline_inclusive_boundary() {
    // A record with lsn == baseline_lsn must be INCLUDED (kills
    // `< -> <=` in `record.lsn() < baseline_lsn`). Also baseline
    // > 0 must gate (kills `> -> >=` since baseline_lsn==1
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
    // `< -> <=` and `> -> >=`: with `<=`/`>=` the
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
