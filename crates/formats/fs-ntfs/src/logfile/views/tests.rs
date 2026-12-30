//! Tests of the borrowed views.

mod file_name_update;
mod file_record;
mod index_entry;
mod log_record;
mod resident_data_patch;

use crate::logfile::{LogRecordType, NtfsLogOperation, NtfsLogOperationData, NtfsLogRecord};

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
