//! What the program says about a source that is not as it should be.

use fsmnt::LayoutOrigin;
use fsmnt::device::ReadSubstitutions;
use tracing::{info, warn};

use crate::size::format_size_precise;
use crate::source::Source;

/// Say what the driver did that departs from a plain open.
pub(crate) fn warn_notices(notices: &[String]) {
    for notice in notices {
        warn!("{notice}");
    }
}

/// Say how much of the media that was read turned out not to be there
/// (distinct bytes, each counted once however often it was re-read), or
/// that none of it was missing.
pub(crate) fn report_substitutions(stats: &ReadSubstitutions) {
    if !stats.any() {
        info!("best-effort reads: every byte that was read was present in the source");
        return;
    }
    // Bytes in front of the medium are named separately, and only when
    // there are any: they were not lost to a defect or a short dump, the
    // acquisition simply began after the filesystem did, and a report has
    // to be able to say which of the three happened.
    let absent = stats.absent_bytes();
    let head = if absent == 0 {
        String::new()
    } else {
        format!(
            ", {} before the start of the medium (the filesystem began before the acquisition)",
            format_size_precise(absent),
        )
    };
    warn!(
        "best-effort reads: {} of the media that was read was not there and came back as zeros \
         — {} past the end of the source{head}, {} in sectors that failed to read ({} read \
         error(s))",
        format_size_precise(stats.missing_bytes() + stats.errored_bytes() + absent),
        format_size_precise(stats.missing_bytes()),
        format_size_precise(stats.errored_bytes()),
        stats.read_errors(),
    );
}

/// Warn when the opened filesystem is larger than the bytes behind it.
///
/// The mount itself succeeds — the superblock is at the front — so without
/// this the shortfall only shows up later as per-file read errors, which
/// read like corruption rather than like a partial acquisition.
pub(crate) fn warn_if_truncated(truncated_by: Option<u64>, available_bytes: u64, medium: &str) {
    let Some(missing) = truncated_by else {
        return;
    };
    let claimed = available_bytes.saturating_add(missing);
    warn!(
        "filesystem claims {} but only {} are present in the {medium} ({} missing); reads past \
         that point will fail",
        format_size_precise(claimed),
        format_size_precise(available_bytes),
        format_size_precise(missing),
    );
}

/// Say what a partition ordinal was resolved against, whenever that was not
/// simply the table at the front of the medium.
///
/// The provenance of an offset matters as much as the offset: a table read
/// from the media, a table recovered from its backup copy and a table
/// *invented* by a scan are three different claims, and a report that
/// repeats the ordinal has to be able to say which one it is repeating.
pub(crate) fn warn_layout_origin(
    origin: Option<LayoutOrigin>,
    partition: Option<usize>,
    source: &Source,
) {
    match origin {
        Some(LayoutOrigin::Scan { stride }) => warn!(
            "partition {} is an entry of a SYNTHETIC table reconstructed by scanning the media \
             every {stride} bytes — no partition table was read from {source}, and the number is \
             valid only for this {} at this stride",
            partition.unwrap_or_default(),
            source.describe(),
        ),
        Some(LayoutOrigin::BackupTable) => warn!(
            "the partition table was recovered from the GPT backup header in the last sector; the \
             primary at the front of {source} is damaged"
        ),
        Some(LayoutOrigin::Table | LayoutOrigin::None) | None => {}
    }
}
