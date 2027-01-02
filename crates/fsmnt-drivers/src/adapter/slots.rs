//! What FAT and exFAT have in common: directories that are lists of slots, and few facts
//! about a file.

use alloc::vec::Vec;
use core::ops::ControlFlow;

use chrono::{DateTime, TimeDelta, Utc};
use fsmnt_parser_core::memory::{OutOfMemory, try_push};
use fsmnt_vfs::{
    CaseRule, Detail, FileKind, FsDetails, FsEntry, FsError, FsResult, ListEntry, ListOutcome,
    ListPosition, NameLimit, NameUnit, TimeRule, VolumeFeatures, VolumeInfo,
};

use super::ListVisitor;

/// The entries that one read gets. A system asks for about as many at a time.
const PART: usize = 64;

/// Takes an entry and the number of the slot after it.
pub(crate) type SlotVisitor<'v> =
    dyn FnMut(FsEntry, u32) -> Result<ControlFlow<()>, OutOfMemory> + 'v;

/// Keeps all entries of a directory in `entries`.
pub(crate) fn keep_all(
    entries: &mut Vec<FsEntry>,
) -> impl FnMut(FsEntry, u32) -> Result<ControlFlow<()>, OutOfMemory> {
    |entry, _| {
        try_push(entries, entry)?;
        Ok(ControlFlow::Continue(()))
    }
}

/// Gives the entries from a position on to `visit`. A position is the number of a slot,
/// because an entry never moves to another one.
///
/// `read` gives the entries from a slot on, until its visitor breaks. `visit` runs
/// between two reads, so that it can use the volume.
pub(crate) fn list_slots(
    from: ListPosition,
    visit: &mut ListVisitor<'_>,
    mut read: impl FnMut(u32, &mut SlotVisitor<'_>) -> FsResult<()>,
) -> FsResult<ListOutcome> {
    let Ok(mut slot) = u32::try_from(from.to_raw()) else {
        return Ok(ListOutcome::End);
    };
    let mut part: Vec<(FsEntry, u32)> = Vec::new();
    part.try_reserve_exact(PART)
        .map_err(|_| FsError::OutOfMemory)?;
    loop {
        read(slot, &mut |entry, next| {
            part.push((entry, next));
            Ok(if part.len() == PART {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        })?;
        let is_end = part.len() < PART;
        for (entry, next) in part.drain(..) {
            let position = ListPosition::from_raw(next.into());
            let mut listed = ListEntry::new(&entry.name, position);
            listed.flags = entry.flags;
            listed.file_id = entry.file_id;
            listed.kind = Some(kind_of(entry.metadata.is_dir));
            listed.metadata = Some(&entry.metadata);
            if visit(&listed).is_break() {
                return Ok(ListOutcome::Stopped);
            }
            slot = next;
        }
        if is_end {
            return Ok(ListOutcome::End);
        }
    }
}

const fn kind_of(is_directory: bool) -> FileKind {
    if is_directory {
        FileKind::Directory
    } else {
        FileKind::File
    }
}

/// Returns the identifier of an object. An empty file has no cluster, so nothing
/// identifies it.
pub(crate) fn file_id(first_cluster: u32) -> Option<u64> {
    (first_cluster != 0).then(|| first_cluster.into())
}

/// Returns the facts about an object. The formats store no others.
pub(crate) fn details(is_directory: bool, file_id: Option<u64>) -> FsDetails {
    let mut details = FsDetails::default();
    details.kind = Detail::Known(kind_of(is_directory));
    details.mode = Detail::Absent;
    details.uid = Detail::Absent;
    details.gid = Detail::Absent;
    details.links = Detail::Absent;
    details.device = Detail::Absent;
    details.file_id = file_id.map_or(Detail::Absent, Detail::Known);
    details.changed = Detail::Absent;
    details
}

/// The steps of the times that a format stores.
pub(crate) struct TimeSteps {
    pub(crate) created: TimeDelta,
    pub(crate) modified: TimeDelta,
    pub(crate) accessed: TimeDelta,
}

/// The start of 1980 and the end of 2107 in seconds.
const TIMES: [i64; 2] = [315_532_800, 4_354_819_200];

fn instant(seconds: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(seconds, 0).unwrap_or_default()
}

/// Returns the nearest time that the formats can store, before they round it.
pub(crate) fn nearest_time(time: DateTime<Utc>) -> DateTime<Utc> {
    let [start, end] = TIMES.map(instant);
    time.clamp(start, end - TimeDelta::milliseconds(10))
}

pub(crate) fn volume_info(label: alloc::string::String, steps: &TimeSteps) -> VolumeInfo {
    let [first, end] = TIMES.map(instant);
    let rule = |step: TimeDelta| {
        Detail::Known(TimeRule {
            resolution: step.num_nanoseconds().unwrap_or(0).unsigned_abs(),
            first,
            last: end - step,
        })
    };
    let mut info = VolumeInfo::default();
    info.label = Detail::Known(label);
    info.name_limit = Detail::Known(NameLimit {
        length: 255,
        unit: NameUnit::Utf16,
    });
    info.case_rule = Detail::Known(CaseRule::Insensitive);
    info.attribute_names = Detail::Absent;
    info.created = rule(steps.created);
    info.modified = rule(steps.modified);
    info.accessed = rule(steps.accessed);
    info.changed = Detail::Absent;
    info.features = VolumeFeatures::STABLE_POSITIONS;
    info.missing = VolumeFeatures::all().difference(info.features);
    info
}
