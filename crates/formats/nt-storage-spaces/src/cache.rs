//! The write-back cache (`SPCACHE`) of a virtual disk.
//!
//! The cache has newer data than the virtual disk, also after Windows stopped
//! normally. A line of the cache holds one stripe, and tells which of its sectors are
//! valid.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::{le_u16, le_u32, le_u64};
use fsmnt_parser_core::memory::TryMap;

use crate::error::{Result, Structure, malformed};
use crate::guid::Guid;
use crate::hidden::HiddenDisk;
use crate::log::{Log, LogKind, Ranges, decode_ranges};
use crate::segments::Segments;

const STRUCTURE: Structure = Structure::Cache;
const KIND: LogKind = LogKind {
    signature: *b"SPCACHE\0",
    structure: STRUCTURE,
};

/// The bytes of a change before its data.
const CHANGE_HEADER: usize = 16;

/// A flag in the offset of a change: the line has a copy of a parity chunk. It is for
/// a repair after a crash, and has no data of the virtual disk.
const PARITY: u64 = 1 << 63;

/// The number of a line that is free again.
const FREE: u32 = u32::MAX;

/// The lines with data.
pub(crate) struct Cache {
    /// The offset of the first line on the hidden disk.
    start: u64,
    /// The bytes of a line.
    line: u32,
    /// The bytes of a sector.
    sector: u32,
    /// The offset in the virtual disk, the number of the line, and its valid sectors,
    /// in order.
    lines: Vec<(u64, Line)>,
}

/// A line of the cache. Without a number it is free.
struct Line {
    number: Option<u32>,
    sectors: Ranges,
}

/// Reads the changes of the log.
struct Loader {
    line: u32,
    count: u32,
    sectors: u32,
    length: u64,
    /// The lines for the data and for the parity chunks.
    data: TryMap<u64, Line>,
    parity: TryMap<u64, Line>,
    /// Whether each line is in use.
    used: TryMap<u32, bool>,
}

impl Loader {
    /// Applies a change, and returns its length.
    fn apply(&mut self, bytes: &[u8]) -> Result<usize> {
        let error = |reason| malformed(STRUCTURE, reason);
        let (header, data) = bytes
            .split_first_chunk::<CHANGE_HEADER>()
            .ok_or(error("a change in its log is not complete"))?;
        let offset = le_u64(header, 0);
        let number = le_u32(header, 8);
        let encoding = le_u16(header, 12);
        let data_length = usize::from(le_u16(header, 14));
        let data = data
            .get(..data_length)
            .ok_or(error("a change in its log is not complete"))?;
        let is_parity = offset & PARITY != 0;
        let offset = offset & !PARITY;
        if offset >= self.length || !offset.is_multiple_of(u64::from(self.line)) {
            return Err(error("a change in its log has an impossible offset"));
        }
        let lines = if is_parity {
            &mut self.parity
        } else {
            &mut self.data
        };
        let old = lines.get(&offset).and_then(|line| line.number);
        let line = if number == FREE {
            if let Some(old) = old {
                self.used.insert(old, false)?;
            }
            Line {
                number: None,
                sectors: Ranges::new(),
            }
        } else {
            if number >= self.count {
                return Err(error("a change in its log has an impossible line"));
            }
            let is_used = self.used.get(&number).copied().unwrap_or(false);
            if old != Some(number) && (old.is_some() || is_used) {
                return Err(error("two changes in its log do not agree about a line"));
            }
            self.used.insert(number, true)?;
            Line {
                number: Some(number),
                sectors: decode_ranges(encoding, data, self.sectors, STRUCTURE)?,
            }
        };
        lines.insert(offset, line)?;
        // The next change starts at a multiple of 8.
        Ok((CHANGE_HEADER + data_length).next_multiple_of(8))
    }
}

impl Cache {
    /// Reads the lines of the cache of the virtual disk `owner` with `length` bytes.
    ///
    /// `has_start` tells that Windows always writes the first slot of the log.
    pub(crate) fn read(
        disk: &HiddenDisk<'_>,
        owner: Guid,
        length: u64,
        sector: u32,
        has_start: bool,
    ) -> Result<Self> {
        let error = |reason| malformed(STRUCTURE, reason);
        let log = Log::open(disk, KIND, owner)?;
        let (start, line, count) = log.values;
        let end = (u64::from(line) * u64::from(count)).checked_add(start);
        let is_valid = line != 0
            && line.is_multiple_of(sector)
            && count != 0
            && end.is_some_and(|end| end <= disk.length());
        if !is_valid {
            return Err(error("the places of its lines are impossible"));
        }
        let mut loader = Loader {
            line,
            count,
            sectors: line / sector,
            length,
            data: TryMap::default(),
            parity: TryMap::default(),
            used: TryMap::default(),
        };
        let has_log = log.replay(|bytes| loader.apply(bytes))?;
        if has_start && !has_log {
            return Err(error("its log is empty"));
        }
        let mut lines = loader.data.into_sorted();
        lines.retain(|(_, line)| line.number.is_some());
        let backups = loader.parity.into_sorted();
        let has_data = |offset: &u64| lines.binary_search_by_key(offset, |(key, _)| *key).is_ok();
        let is_alone = |(offset, line): &(u64, Line)| line.number.is_some() && !has_data(offset);
        if backups.iter().any(is_alone) {
            return Err(error("a copy of a parity has no data"));
        }
        Ok(Self {
            start,
            line,
            sector,
            lines,
        })
    }

    /// Returns the bytes of all valid sectors.
    pub(crate) fn valid_bytes(&self) -> u64 {
        let ranges = self.lines.iter().flat_map(|(_, line)| &line.sectors);
        let sectors: u64 = ranges.map(|(first, after)| u64::from(after - first)).sum();
        sectors * u64::from(self.sector)
    }

    /// Copies the virtual disk from `source`, with the bytes of the cache in place of
    /// the older ones.
    pub(crate) fn apply(
        &self,
        disk: &HiddenDisk<'_>,
        length: u64,
        source: &Segments,
    ) -> Result<Segments> {
        let mut target = Segments::default();
        let mut position = 0;
        for (offset, line) in &self.lines {
            let Some(number) = line.number else {
                continue;
            };
            let place = self.start + u64::from(number) * u64::from(self.line);
            for &(first, after) in &line.sectors {
                let first = u64::from(first) * u64::from(self.sector);
                let after = u64::from(after) * u64::from(self.sector);
                // A stripe can end after the virtual disk.
                let start = offset.saturating_add(first).min(length);
                let end = offset.saturating_add(after).min(length);
                source.copy_range(position, position, start - position, &mut target)?;
                let is_there =
                    disk.segments()
                        .copy_range(place + first, start, end - start, &mut target)?;
                if !is_there {
                    return Err(malformed(STRUCTURE, "a line is not on its disk"));
                }
                position = end;
            }
        }
        source.copy_range(position, position, length - position, &mut target)?;
        Ok(target)
    }
}
