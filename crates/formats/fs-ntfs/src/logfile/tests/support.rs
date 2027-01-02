//! The synthetic pages and records that several test modules use.

use alloc::collections::BTreeMap;

use crate::logfile::recovery::build_transaction_states;
use crate::logfile::{
    ATTR_OFF_INSTANCE, ATTR_OFF_LENGTH, ATTR_OFF_NAME_LENGTH, ATTR_OFF_NAME_OFFSET,
    ATTR_OFF_NON_RESIDENT, ATTR_OFF_TYPE, CR_OFF_CLIENT_NAME, CR_OFF_CLIENT_NAME_LENGTH,
    FN_FIXED_SIZE, FN_OFF_ACCESS_TIME, FN_OFF_ALLOCATED_SIZE, FN_OFF_CREATION_TIME,
    FN_OFF_DATA_SIZE, FN_OFF_FILE_ATTRIBUTES, FN_OFF_MFT_MODIFIED, FN_OFF_MODIFICATION,
    FN_OFF_NAME_LENGTH, FN_OFF_NAMESPACE, FN_OFF_PARENT_REF, LfsRestartInfo, LogRecordType,
    NCR_MIN_SIZE, NCR_OFF_ATTR_NAMES_LSN, NCR_OFF_DIRTY_PAGE_TABLE_LSN, NCR_OFF_MAJOR_VERSION,
    NCR_OFF_MINOR_VERSION, NCR_OFF_OPEN_ATTR_TABLE_LSN, NCR_OFF_START_OF_CHECKPOINT_LSN,
    NCR_OFF_TRANSACTION_TABLE_LSN, NtfsClientRestartArea, NtfsLogOperation, NtfsLogOperationData,
    NtfsLogRecord, RA_MIN_SIZE, RA_OFF_CLIENT_ARRAY_OFFSET, RA_OFF_CURRENT_LSN, RA_OFF_FILE_SIZE,
    RA_OFF_FLAGS, RA_OFF_LOG_PAGE_DATA_OFFSET, RA_OFF_SEQ_NUMBER_BITS, RES_MIN_HEADER_SIZE,
    RES_OFF_VALUE_LENGTH, RES_OFF_VALUE_OFFSET, RESTART_CLEAN_DISMOUNT, RESTART_PAGE_SIGNATURE,
    RSTR_MIN_HEADER_SIZE, RSTR_OFF_LOG_PAGE_SIZE, RSTR_OFF_MAJOR_VERSION, RSTR_OFF_MINOR_VERSION,
    RSTR_OFF_RESTART_OFFSET, RSTR_OFF_SIGNATURE, RSTR_OFF_SYSTEM_PAGE_SIZE, RSTR_OFF_USA_COUNT,
    RSTR_OFF_USA_OFFSET, TTE_OFF_ALLOCATED, TTE_OFF_FIRST_LSN, TTE_OFF_PREVIOUS_LSN, TTE_OFF_STATE,
    TTE_OFF_UNDO_BYTES, TTE_OFF_UNDO_NEXT_LSN, TTE_OFF_UNDO_RECORDS, TTE_SIZE, USA_STRIDE,
};
use crate::logfile::{TransactionEntry, TransactionTableDumpEntry};
use alloc::string::String;
use alloc::vec::Vec;
use fsmnt_parser_core::bytes::{le_u32, le_u64};

pub(in crate::logfile) fn test_usize_from_u32(value: u32) -> usize {
    usize::try_from(value).expect("test value fits usize")
}

/// Build a synthetic RSTR page (4096 bytes) for unit testing.
///
/// Constructs a valid LFS v1.1 restart page with USA fixup,
/// a restart area, and a client record containing "NTFS".
pub(in crate::logfile) fn build_synthetic_rstr_page() -> Vec<u8> {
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
pub(in crate::logfile) fn build_dummy_restart_info() -> LfsRestartInfo {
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

/// Build a minimal resident attribute record (8-byte aligned).
///
/// `attr_type`: attribute type code (e.g., 0x80 for $DATA).
/// `instance`: attribute instance number.
/// `name`: optional UTF-16LE name (empty for unnamed).
/// `value`: the resident value bytes.
/// `non_resident`: 0 for resident, 1 for non-resident.
pub(in crate::logfile) fn build_resident_attr(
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

pub(in crate::logfile) fn build_file_name_blob(
    parent_ref: u64,
    name: &[u16],
    namespace: u8,
) -> Vec<u8> {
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

pub(in crate::logfile) fn build_transaction_table_entry(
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

pub(in crate::logfile) fn build_txn_record(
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

/// Build a synthetic NTFS client restart area buffer wrapped in a
/// `ClientRestart` log record's `Raw` redo payload. Used to drive
/// the `NtfsClientRestartArea` field accessors via the same parse
/// path `NtfsLogFile::load` uses.
pub(in crate::logfile) fn build_ncr_bytes(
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
pub(in crate::logfile) fn parse_ncr(buf: &[u8]) -> NtfsClientRestartArea {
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

/// The states of all transactions, by the ID of the transaction.
pub(in crate::logfile) fn states_by_id(
    dump: &[TransactionTableDumpEntry],
    records: &[NtfsLogRecord],
    baseline_lsn: u64,
) -> BTreeMap<u32, TransactionEntry> {
    build_transaction_states(dump, records, baseline_lsn)
        .unwrap()
        .into_iter()
        .map(|entry| (entry.transaction_id(), entry))
        .collect()
}
