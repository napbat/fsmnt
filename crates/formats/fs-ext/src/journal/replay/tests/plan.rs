//! Defaults and stop reasons of the replay plan.

use super::*;

#[test]
fn plan_default_is_empty() {
    let plan = ReplayPlan::default();
    assert!(plan.committed.is_empty());
    assert!(!plan.used_superblock_journal_backup);
    assert!(plan.stop.is_none());
    assert_eq!(plan.revocation_summary, RevocationSummary::default());
}

#[test]
fn stop_reason_is_non_exhaustive_compatible() {
    let reason = StopReason::BadMagic;
    let _ = match reason {
        StopReason::BadMagic => 0,
        StopReason::SequenceMismatch { .. } => 1,
        StopReason::DescriptorTailChecksumInvalid => 2,
        StopReason::CommitChecksumInvalid => 3,
        StopReason::RevocationTailChecksumInvalid => 4,
        StopReason::DataBlockChecksumInvalid { .. } => 5,
        StopReason::Truncated => 6,
        _ => 7,
    };
}
