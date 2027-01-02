//! The `$LogFile` of the testfs1 image.

use crate::logfile::parser::parse_restart_page;
use crate::logfile::recovery::parse_record_pages;
use crate::logfile::{
    FR_MIN_HEADER_SIZE, IE_HEADER_SIZE, LogRecordType, NtfsLogFile, NtfsLogOperationData,
    TransactionState,
};
use crate::ntfs::Ntfs;
use crate::types::NtfsPosition;
use alloc::vec::Vec;

fn test_u64_from_usize(value: usize) -> u64 {
    u64::try_from(value).expect("test value fits u64")
}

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

#[test]
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_parse_records_produces_results() {
    let Some(data) = read_logfile_data() else {
        return;
    };
    let pos = NtfsPosition::new(0);
    let restart = parse_restart_page(&data, pos).unwrap();
    let (records, skipped) = parse_record_pages(&data, &restart, pos).unwrap();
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
    let (records, _) = parse_record_pages(&data, &restart, pos).unwrap();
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
    let txns = logfile.transactions().unwrap();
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
    let txns = logfile.transactions().unwrap();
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
#[ignore = "testfs1 $LogFile is uninitialized (mkntfs)"]
fn test_logfile_pr1_no_raw_for_typed_ops() {
    let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
        return;
    };
    let ntfs = Ntfs::new(&mut testfs1).unwrap();
    let logfile = NtfsLogFile::load(&ntfs, &mut testfs1).expect("$LogFile should load");

    // Op codes with a typed payload: should never produce Raw.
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
                    !fields.name_string().unwrap().is_empty(),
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
    let recycled = states.iter().filter(|e| e.recycled()).count();

    eprintln!("Transaction dump entries: {}", dump.len());
    eprintln!("Transaction states: {}", states.len());
    eprintln!(
        "  Active: {}",
        states
            .iter()
            .filter(|e| e.state() == TransactionState::Active)
            .count()
    );
    eprintln!(
        "  Prepared: {}",
        states
            .iter()
            .filter(|e| e.state() == TransactionState::Prepared)
            .count()
    );
    eprintln!(
        "  Committed: {}",
        states
            .iter()
            .filter(|e| e.state() == TransactionState::Committed)
            .count()
    );
    eprintln!(
        "  Forgotten: {}",
        states
            .iter()
            .filter(|e| e.state() == TransactionState::Forgotten)
            .count()
    );
    eprintln!("  Incomplete: {}", incomplete.len());
    eprintln!("  Recycled: {recycled}");
}
