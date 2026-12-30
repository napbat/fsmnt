//! The operation codes.

use crate::logfile::NtfsLogOperation;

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
fn test_log_operation_display_matches_debug() {
    // Display delegates to Debug; the body returning Ok(default)
    // would emit nothing.
    let s = alloc::format!("{}", NtfsLogOperation::CommitTransaction);
    assert_eq!(s, "CommitTransaction");
    let s = alloc::format!("{}", NtfsLogOperation::Noop);
    assert_eq!(s, "Noop");
}
