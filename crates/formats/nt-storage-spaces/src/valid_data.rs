//! The table of the stripes with valid data (`SPVDT`) of a virtual disk with parity.
//!
//! Windows makes the parity of a stripe only when it writes the stripe. A stripe that
//! is not in the table has no data: it reads as zeros, and its parity can be wrong.
//! Windows never changes a valid stripe in place, so a stripe with data that Windows
//! confirmed is always in the table or in the write-back cache.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u16, le_u64};
use fsmnt_parser_core::memory::{TryMap, sort_by, try_collect};

use crate::error::{Result, Structure, malformed};
use crate::guid::Guid;
use crate::hidden::HiddenDisk;
use crate::layout::Region;
use crate::log::{Log, LogKind, Ranges, decode_ranges};
use crate::segments::{Layout, Segments};

const STRUCTURE: Structure = Structure::ValidData;
const KIND: LogKind = LogKind {
    signature: *b"SPVDT\0\0\0",
    structure: STRUCTURE,
};

/// The bytes of a change before its data.
const CHANGE_HEADER: usize = 12;

/// The valid stripes of each group.
pub(crate) struct ValidData {
    /// The bytes of a group of stripes.
    group: u64,
    /// The bytes of a stripe.
    stripe: u32,
    groups: TryMap<u64, Ranges>,
}

impl ValidData {
    /// Reads the table of the virtual disk `owner` with `length` bytes.
    pub(crate) fn read(disk: &HiddenDisk<'_>, owner: Guid, length: u64) -> Result<Self> {
        let error = |reason| malformed(STRUCTURE, reason);
        let log = Log::open(disk, KIND, owner)?;
        let (group, stripe, _) = log.values;
        let count = group
            .checked_div(u64::from(stripe))
            .and_then(|count| u32::try_from(count).ok())
            .filter(|&count| count != 0 && group.is_multiple_of(u64::from(stripe)));
        let count = count.ok_or(error("the size of its groups is impossible"))?;
        let mut groups = TryMap::default();
        log.replay(|bytes| {
            let (header, data) = bytes
                .split_first_chunk::<CHANGE_HEADER>()
                .ok_or(error("a change in its log is not complete"))?;
            let offset = le_u64(header, 0);
            let encoding = le_u16(header, 8);
            let data_length = usize::from(le_u16(header, 10));
            let data = data
                .get(..data_length)
                .ok_or(error("a change in its log is not complete"))?;
            if offset >= length || !offset.is_multiple_of(group) {
                return Err(error("a change in its log has an impossible offset"));
            }
            let ranges = decode_ranges(encoding, data, count, STRUCTURE)?;
            groups.insert(offset / group, ranges)?;
            // The next change starts at a multiple of 8.
            Ok((CHANGE_HEADER + data_length).next_multiple_of(8))
        })?;
        Ok(Self {
            group,
            stripe,
            groups,
        })
    }

    /// Copies a region with parity from `source` to `target`, with zeros in place of
    /// the stripes that are not valid.
    pub(crate) fn apply(
        &self,
        region: &Region,
        source: &Segments,
        target: &mut Segments,
    ) -> Result<()> {
        let end = region.start + region.length;
        if u64::from(self.stripe) != region.stripe || !region.start.is_multiple_of(self.group) {
            return Err(malformed(
                STRUCTURE,
                "its stripes are not the ones of the virtual disk",
            ));
        }
        let mut position = region.start;
        // Only the groups of the table can have valid stripes.
        let mut groups = self.groups_in(region.start, end)?;
        sort_by(&mut groups, Ord::cmp);
        for group in groups {
            let Some(ranges) = self.groups.get(&group) else {
                continue;
            };
            let start = group * self.group;
            for &(first, after) in ranges {
                let valid = start.saturating_add(u64::from(first) * u64::from(self.stripe));
                let valid_end = start.saturating_add(u64::from(after) * u64::from(self.stripe));
                let (valid, valid_end) = (valid.min(end), valid_end.min(end));
                target.push(position, valid - position, Layout::Zeros)?;
                source.copy_range(valid, valid, valid_end - valid, target)?;
                position = valid_end;
            }
        }
        target.push(position, end - position, Layout::Zeros)
    }

    fn groups_in(&self, start: u64, end: u64) -> Result<Vec<u64>> {
        let (first, after) = (start / self.group, end.div_ceil(self.group));
        let groups = self.groups.keys().copied();
        let groups = groups.filter(|group| (first..after).contains(group));
        Ok(try_collect(groups)?)
    }
}
