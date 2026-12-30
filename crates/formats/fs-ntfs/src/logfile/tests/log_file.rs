//! The accessors of `NtfsLogFile`.

use crate::logfile::recovery::{build_transaction_states, parse_transaction_table_dump};
use crate::logfile::tests::support::{
    build_dummy_restart_info, build_ncr_bytes, build_transaction_table_entry, build_txn_record,
    parse_ncr,
};
use crate::logfile::{
    ATTR_TYPE_DATA, AttributeNameEntry, LogRecordType, NtfsLogFile, NtfsLogOperation,
    NtfsLogOperationData, OpenAttributeEntry, TTE_ALLOCATED_MARKER, TransactionEntry,
};
use alloc::string::String;
use alloc::vec::Vec;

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
        .map(TransactionEntry::transaction_id)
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
