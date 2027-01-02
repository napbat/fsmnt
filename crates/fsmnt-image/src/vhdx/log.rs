//! The log of a VHDX: the writes that it holds, and new entries.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::cmp::Reverse;

use fsmnt_parser_core::bytes::{le_u32, le_u64};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{OutOfMemory, try_push, try_zeroed};
use tracing::debug;

use super::VhdxError;
use super::format::{Guid, Header, LOG_SECTOR_SIZE, MIB, checksum, guid_at};
use crate::ImageError;
use crate::pages::ChangedPage;
use crate::util::put;

const MAX_LOG_LENGTH: usize = 256 * 1024 * 1024;
const ENTRY_HEADER_SIZE: usize = 64;
const DESCRIPTOR_SIZE: usize = 32;
const FIRST_SECTOR_DESCRIPTOR_CAPACITY: usize = 126;
const OTHER_SECTOR_DESCRIPTOR_CAPACITY: usize = 128;
/// Limits the search for the active sequence to a multiple of the log length.
///
/// The entries of a sequence do not overlap, and only the remains of older
/// sequences do. A hostile log can overlap thousands of entries. The search
/// would then read the whole log for each of them.
const LOG_SEARCH_FACTOR: usize = 16;

/// The most pages that one new entry can hold: the descriptors of this many are in
/// its first sector.
pub(super) const MAX_ENTRY_PAGES: usize = FIRST_SECTOR_DESCRIPTOR_CAPACITY;

/// The fields of a new entry. It is the only one of its sequence, so its tail is its
/// own place.
pub(super) struct NewEntry {
    pub(super) log_guid: Guid,
    pub(super) sequence: u64,
    /// Where the entry starts in the log.
    pub(super) offset: u32,
    /// The length of the file, which the device has.
    pub(super) file_length: u64,
}

/// Makes a log entry with a new content for some sectors of 4096 bytes. `pages` has at
/// most [`MAX_ENTRY_PAGES`].
pub(super) fn new_entry(new: &NewEntry, pages: &[ChangedPage]) -> Result<Vec<u8>, OutOfMemory> {
    let mut entry = try_zeroed((1 + pages.len()) * LOG_SECTOR_SIZE)?;
    let length = u32::try_from(entry.len()).expect("an entry has a limit");
    let count = u32::try_from(pages.len()).expect("an entry has a limit");
    let (head, sectors) = entry.split_at_mut(LOG_SECTOR_SIZE);
    put(head, 0, b"loge");
    put(head, 8, &length.to_le_bytes());
    put(head, 12, &new.offset.to_le_bytes());
    put(head, 16, &new.sequence.to_le_bytes());
    put(head, 24, &count.to_le_bytes());
    put(head, 32, &new.log_guid.0);
    put(head, 48, &new.file_length.to_le_bytes());
    put(head, 56, &new.file_length.to_le_bytes());

    let sequence = new.sequence.to_le_bytes();
    for (index, (page, sector)) in pages
        .iter()
        .zip(sectors.as_chunks_mut::<LOG_SECTOR_SIZE>().0)
        .enumerate()
    {
        // The descriptor holds the bytes that the marks of the sector replace.
        let descriptor = ENTRY_HEADER_SIZE + index * DESCRIPTOR_SIZE;
        put(head, descriptor, b"desc");
        put(head, descriptor + 4, &page.bytes[LOG_SECTOR_SIZE - 4..]);
        put(head, descriptor + 8, &page.bytes[..8]);
        put(head, descriptor + 16, &page.start.to_le_bytes());
        put(head, descriptor + 24, &sequence);
        sector.copy_from_slice(&page.bytes);
        put(sector, 0, b"data");
        put(sector, 4, &sequence[4..]);
        put(sector, LOG_SECTOR_SIZE - 4, &sequence[..4]);
    }
    let sum = checksum(&entry, 4);
    put(&mut entry, 4, &sum.to_le_bytes());
    Ok(entry)
}

#[derive(Debug)]
pub(super) enum OverlayRun {
    Data { offset: u64, bytes: Vec<u8> },
    Zero { offset: u64, length: u64 },
}

/// In-memory view of committed log writes, retained in replay order.
#[derive(Debug)]
pub(super) struct LogOverlay {
    runs: Vec<OverlayRun>,
    effective_file_length: u64,
}

impl LogOverlay {
    pub(super) const fn clean(file_length: u64) -> Self {
        Self {
            runs: Vec::new(),
            effective_file_length: file_length,
        }
    }

    /// Returns the writes in the order of the log.
    pub(super) fn runs(&self) -> &[OverlayRun] {
        &self.runs
    }

    pub(super) const fn effective_file_length(&self) -> u64 {
        self.effective_file_length
    }

    pub(super) fn patch(&self, buffer: &mut [u8], read_offset: u64) {
        if buffer.is_empty() {
            return;
        }
        let read_end = read_offset.saturating_add(u64::try_from(buffer.len()).unwrap_or(u64::MAX));
        for run in &self.runs {
            match run {
                OverlayRun::Data { offset, bytes } => {
                    patch_data(buffer, read_offset, read_end, *offset, bytes);
                }
                OverlayRun::Zero { offset, length } => {
                    patch_zero(buffer, read_offset, read_end, *offset, *length);
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct EntryInfo {
    offset: usize,
    length: usize,
    tail: usize,
    sequence: u64,
    flushed_file_offset: u64,
    last_file_offset: u64,
}

pub(super) fn build_overlay(
    reader: &impl ReadAt,
    header: &Header,
    file_length: u64,
) -> Result<LogOverlay, ImageError> {
    if header.log_guid.is_zero() {
        return Ok(LogOverlay::clean(file_length));
    }
    if header.log_length == 0 {
        return Err(VhdxError::Invalid("VHDX header has a log GUID but no log region").into());
    }
    let log_length = usize::try_from(header.log_length).map_err(|_| VhdxError::OutOfBounds)?;
    if log_length > MAX_LOG_LENGTH || !log_length.is_multiple_of(LOG_SECTOR_SIZE) {
        return Err(VhdxError::Invalid("invalid VHDX log length").into());
    }
    let log_end = header
        .log_offset
        .checked_add(u64::from(header.log_length))
        .ok_or(VhdxError::OutOfBounds)?;
    if log_end > file_length {
        return Err(VhdxError::OutOfBounds.into());
    }
    let mut log = try_zeroed(log_length)?;
    reader.read_exact_at(header.log_offset, &mut log)?;

    let entries = scan_valid_entries(&log, header.log_guid)?;
    let (tail, count) = find_active_sequence(&entries, log.len())?
        .ok_or(VhdxError::Invalid("no valid active VHDX log sequence"))?;
    let mut runs = Vec::new();
    let mut head = tail;
    for entry in entry_chain(&entries, tail, log.len()).take(count) {
        append_entry_runs(&log, entry, &mut runs)?;
        head = entry;
    }
    if file_length < head.flushed_file_offset {
        return Err(VhdxError::Invalid(
            "VHDX file is shorter than the active log's flushed length",
        )
        .into());
    }
    let effective_file_length = file_length.max(head.last_file_offset);
    debug!(
        entries = count,
        runs = runs.len(),
        effective_file_length,
        "replayed the VHDX log into an in-memory overlay"
    );
    Ok(LogOverlay {
        runs,
        effective_file_length,
    })
}

/// Returns the valid entries of a log, sorted by their offsets.
fn scan_valid_entries(log: &[u8], expected_guid: Guid) -> Result<Vec<EntryInfo>, ImageError> {
    let mut entries = Vec::new();
    let mut unchecked = log.len().saturating_mul(LOG_SEARCH_FACTOR);
    for offset in (0..log.len()).step_by(LOG_SECTOR_SIZE) {
        let Some(entry_length) = stated_entry_length(log, offset) else {
            continue;
        };
        unchecked = unchecked
            .checked_sub(entry_length)
            .ok_or(VhdxError::Invalid("too many VHDX log entries overlap"))?;
        let entry = circular_bytes(log, offset, entry_length)?;
        if let Some(entry) =
            entry.and_then(|entry| validate_entry(&entry, offset, log.len(), expected_guid))
        {
            try_push(&mut entries, entry)?;
        }
    }
    Ok(entries)
}

/// Finds the entry at `offset`.
fn entry_at(entries: &[EntryInfo], offset: usize) -> Option<&EntryInfo> {
    let index = entries.binary_search_by_key(&offset, |entry| entry.offset);
    entries.get(index.ok()?)
}

/// The length of the entry at `offset`, when the sector there has an entry
/// signature and a plausible length.
fn stated_entry_length(log: &[u8], offset: usize) -> Option<usize> {
    if circular_range(log, offset, 4)? != b"loge" {
        return None;
    }
    let header = circular_range(log, offset, ENTRY_HEADER_SIZE)?;
    let entry_length = usize::try_from(le_u32(header, 8)).ok()?;
    (entry_length >= LOG_SECTOR_SIZE
        && entry_length <= log.len()
        && entry_length.is_multiple_of(LOG_SECTOR_SIZE))
    .then_some(entry_length)
}

/// Reads the header of `entry`, which starts at `offset` in the log.
fn validate_entry(
    entry: &[u8],
    offset: usize,
    log_length: usize,
    expected_guid: Guid,
) -> Option<EntryInfo> {
    if !is_checksum(checksum(entry, 4), le_u32(entry, 4)) {
        return None;
    }
    if guid_at(entry, 32) != expected_guid {
        return None;
    }
    let tail = usize::try_from(le_u32(entry, 12)).ok()?;
    let sequence = le_u64(entry, 16);
    let flushed_file_offset = le_u64(entry, 48);
    let last_file_offset = le_u64(entry, 56);
    if sequence == 0
        || tail >= log_length
        || !tail.is_multiple_of(LOG_SECTOR_SIZE)
        || le_u32(entry, 28) != 0
        || !flushed_file_offset.is_multiple_of(MIB)
        || !last_file_offset.is_multiple_of(MIB)
    {
        return None;
    }
    validate_descriptors(entry, sequence)?;
    Some(EntryInfo {
        offset,
        length: entry.len(),
        tail,
        sequence,
        flushed_file_offset,
        last_file_offset,
    })
}

fn validate_descriptors(entry: &[u8], sequence: u64) -> Option<()> {
    let descriptor_count = usize::try_from(le_u32(entry, 24)).ok()?;
    let descriptor_sectors = descriptor_sector_count(descriptor_count);
    let descriptor_bytes = descriptor_sectors.checked_mul(LOG_SECTOR_SIZE)?;
    if descriptor_bytes > entry.len() {
        return None;
    }
    let mut data_count = 0_usize;
    for index in 0..descriptor_count {
        let offset = descriptor_offset(index)?;
        let end = offset.checked_add(DESCRIPTOR_SIZE)?;
        let descriptor = entry.get(offset..end)?;
        if le_u64(descriptor, 24) != sequence {
            return None;
        }
        match &descriptor[..4] {
            b"desc" => {
                if !le_u64(descriptor, 16).is_multiple_of(u64::try_from(LOG_SECTOR_SIZE).ok()?) {
                    return None;
                }
                data_count = data_count.checked_add(1)?;
            }
            b"zero" => {
                let zero_length = le_u64(descriptor, 8);
                let file_offset = le_u64(descriptor, 16);
                let alignment = u64::try_from(LOG_SECTOR_SIZE).ok()?;
                if le_u32(descriptor, 4) != 0
                    || zero_length == 0
                    || !zero_length.is_multiple_of(alignment)
                    || !file_offset.is_multiple_of(alignment)
                    || file_offset.checked_add(zero_length).is_none()
                {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let required_length = descriptor_bytes.checked_add(data_count.checked_mul(LOG_SECTOR_SIZE)?)?;
    if required_length > entry.len() {
        return None;
    }
    for index in 0..data_count {
        let offset = descriptor_bytes.checked_add(index.checked_mul(LOG_SECTOR_SIZE)?)?;
        let sector = entry.get(offset..offset + LOG_SECTOR_SIZE)?;
        let high = u64::from(le_u32(sector, 4));
        let low = u64::from(le_u32(sector, LOG_SECTOR_SIZE - 4));
        if sector[..4] != *b"data" || (high << 32 | low) != sequence {
            return None;
        }
    }
    Some(())
}

/// Finds the newest entry that a complete chain of entries connects to its
/// tail. Returns the tail and the number of entries in the chain.
fn find_active_sequence(
    entries: &[EntryInfo],
    log_length: usize,
) -> Result<Option<(&EntryInfo, usize)>, OutOfMemory> {
    let mut heads: Vec<&EntryInfo> = Vec::new();
    heads.try_reserve_exact(entries.len())?;
    heads.extend(entries);
    heads.sort_unstable_by_key(|head| (Reverse(head.sequence), head.offset));

    // The newest head of an intact log is complete, so the first walk finds
    // the sequence.
    let mut steps = entries.len().saturating_mul(LOG_SEARCH_FACTOR);
    for head in heads {
        let Some(tail) = entry_at(entries, head.tail) else {
            continue;
        };
        // Each entry adds one to the sequence number of the one before it.
        let Some(count) = head
            .sequence
            .checked_sub(tail.sequence)
            .and_then(|distance| usize::try_from(distance).ok())
            .and_then(|distance| distance.checked_add(1))
            .filter(|count| *count <= entries.len())
        else {
            continue;
        };
        let Some(left) = steps.checked_sub(count) else {
            return Ok(None);
        };
        steps = left;
        let mut chain = entry_chain(entries, tail, log_length);
        if chain
            .nth(count - 1)
            .is_some_and(|last| last.offset == head.offset)
        {
            return Ok(Some((tail, count)));
        }
    }
    Ok(None)
}

/// Follows adjacent entries with ascending sequence numbers.
fn entry_chain<'a>(
    entries: &'a [EntryInfo],
    tail: &'a EntryInfo,
    log_length: usize,
) -> impl Iterator<Item = &'a EntryInfo> {
    core::iter::successors(Some(tail), move |entry| {
        let next = entry.offset.checked_add(entry.length)? % log_length;
        let following = entry_at(entries, next)?;
        (entry.sequence.checked_add(1) == Some(following.sequence)).then_some(following)
    })
}

fn append_entry_runs(
    log: &[u8],
    info: &EntryInfo,
    runs: &mut Vec<OverlayRun>,
) -> Result<(), ImageError> {
    let entry = circular_bytes(log, info.offset, info.length)?.ok_or(VhdxError::OutOfBounds)?;
    let descriptor_count =
        usize::try_from(le_u32(&entry, 24)).map_err(|_| VhdxError::OutOfBounds)?;
    let data_offset = descriptor_sector_count(descriptor_count)
        .checked_mul(LOG_SECTOR_SIZE)
        .ok_or(VhdxError::OutOfBounds)?;
    let mut data_index = 0_usize;
    for index in 0..descriptor_count {
        let offset = descriptor_offset(index).ok_or(VhdxError::OutOfBounds)?;
        let descriptor = &entry[offset..offset + DESCRIPTOR_SIZE];
        match &descriptor[..4] {
            b"desc" => {
                let sector_offset = data_offset
                    .checked_add(
                        data_index
                            .checked_mul(LOG_SECTOR_SIZE)
                            .ok_or(VhdxError::OutOfBounds)?,
                    )
                    .ok_or(VhdxError::OutOfBounds)?;
                let sector = &entry[sector_offset..sector_offset + LOG_SECTOR_SIZE];
                let mut restored = try_zeroed(LOG_SECTOR_SIZE)?;
                restored[..8].copy_from_slice(&descriptor[8..16]);
                restored[8..LOG_SECTOR_SIZE - 4].copy_from_slice(&sector[8..LOG_SECTOR_SIZE - 4]);
                restored[LOG_SECTOR_SIZE - 4..].copy_from_slice(&descriptor[4..8]);
                let run = OverlayRun::Data {
                    offset: le_u64(descriptor, 16),
                    bytes: restored,
                };
                try_push(runs, run)?;
                data_index += 1;
            }
            b"zero" => {
                let run = OverlayRun::Zero {
                    offset: le_u64(descriptor, 16),
                    length: le_u64(descriptor, 8),
                };
                try_push(runs, run)?;
            }
            _ => {
                return Err(VhdxError::Invalid("invalid descriptor in active VHDX log").into());
            }
        }
    }
    Ok(())
}

fn descriptor_sector_count(descriptor_count: usize) -> usize {
    if descriptor_count <= FIRST_SECTOR_DESCRIPTOR_CAPACITY {
        1
    } else {
        1 + (descriptor_count - FIRST_SECTOR_DESCRIPTOR_CAPACITY)
            .div_ceil(OTHER_SECTOR_DESCRIPTOR_CAPACITY)
    }
}

fn descriptor_offset(index: usize) -> Option<usize> {
    if index < FIRST_SECTOR_DESCRIPTOR_CAPACITY {
        ENTRY_HEADER_SIZE.checked_add(index.checked_mul(DESCRIPTOR_SIZE)?)
    } else {
        let remaining = index - FIRST_SECTOR_DESCRIPTOR_CAPACITY;
        let sector = 1 + remaining / OTHER_SECTOR_DESCRIPTOR_CAPACITY;
        sector
            .checked_mul(LOG_SECTOR_SIZE)?
            .checked_add((remaining % OTHER_SECTOR_DESCRIPTOR_CAPACITY) * DESCRIPTOR_SIZE)
    }
}

fn circular_range(log: &[u8], offset: usize, length: usize) -> Option<&[u8]> {
    let end = offset.checked_add(length)?;
    if end <= log.len() {
        log.get(offset..end)
    } else {
        None
    }
}

/// Returns a range that can go past the end of the log and continue at its start.
/// Only such a range needs a copy.
fn circular_bytes(
    log: &[u8],
    offset: usize,
    length: usize,
) -> Result<Option<Cow<'_, [u8]>>, OutOfMemory> {
    if length > log.len() || offset >= log.len() {
        return Ok(None);
    }
    if let Some(bytes) = circular_range(log, offset, length) {
        return Ok(Some(bytes.into()));
    }
    let first_length = log.len() - offset;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length)?;
    bytes.extend_from_slice(&log[offset..]);
    bytes.extend_from_slice(&log[..length - first_length]);
    Ok(Some(bytes.into()))
}

fn patch_data(buffer: &mut [u8], read_start: u64, read_end: u64, run_start: u64, bytes: &[u8]) {
    let run_end = run_start.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
    let overlap_start = read_start.max(run_start);
    let overlap_end = read_end.min(run_end);
    if overlap_start >= overlap_end {
        return;
    }
    let destination = usize::try_from(overlap_start - read_start).unwrap_or(usize::MAX);
    let source = usize::try_from(overlap_start - run_start).unwrap_or(usize::MAX);
    let length = usize::try_from(overlap_end - overlap_start).unwrap_or(0);
    if destination != usize::MAX && source != usize::MAX {
        buffer[destination..destination + length].copy_from_slice(&bytes[source..source + length]);
    }
}

fn patch_zero(buffer: &mut [u8], read_start: u64, read_end: u64, run_start: u64, run_length: u64) {
    let run_end = run_start.saturating_add(run_length);
    let overlap_start = read_start.max(run_start);
    let overlap_end = read_end.min(run_end);
    if overlap_start >= overlap_end {
        return;
    }
    let destination = usize::try_from(overlap_start - read_start).unwrap_or(usize::MAX);
    let length = usize::try_from(overlap_end - overlap_start).unwrap_or(0);
    if destination != usize::MAX {
        buffer[destination..destination + length].fill(0);
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::pages::Pages;

    #[test]
    fn calculates_descriptor_sector_boundaries() {
        assert_eq!(descriptor_sector_count(0), 1);
        assert_eq!(descriptor_sector_count(126), 1);
        assert_eq!(descriptor_sector_count(127), 2);
        assert_eq!(descriptor_sector_count(254), 2);
        assert_eq!(descriptor_sector_count(255), 3);
        assert_eq!(descriptor_offset(0), Some(64));
        assert_eq!(descriptor_offset(125), Some(4064));
        assert_eq!(descriptor_offset(126), Some(4096));
    }

    /// An entry of one sector at sector `index` of a log.
    fn one_sector_entry(index: usize, sequence: u64, tail_index: usize) -> EntryInfo {
        let offset = index * LOG_SECTOR_SIZE;
        EntryInfo {
            offset,
            length: LOG_SECTOR_SIZE,
            tail: tail_index * LOG_SECTOR_SIZE,
            sequence,
            flushed_file_offset: 0,
            last_file_offset: 0,
        }
    }

    #[test]
    fn the_active_sequence_is_the_newest_complete_chain() {
        // Sectors 2, 3 and 0 hold entries 5 to 7, and the log wraps. Entry 9
        // is newer, but nothing connects it to its tail.
        let entries = [
            one_sector_entry(0, 7, 3),
            one_sector_entry(1, 9, 3),
            one_sector_entry(2, 5, 2),
            one_sector_entry(3, 6, 2),
        ];
        let length = 4 * LOG_SECTOR_SIZE;
        let (tail, count) = find_active_sequence(&entries, length)
            .expect("memory")
            .expect("active sequence");
        let sequences: Vec<u64> = entry_chain(&entries, tail, length)
            .take(count)
            .map(|entry| entry.sequence)
            .collect();
        assert_eq!(sequences, [6, 7]);
    }

    #[test]
    fn a_long_chain_without_a_valid_tail_is_searched_in_bounded_time() {
        // Entry n + 1 follows entry n, and each tail names a newer entry. A
        // search that starts at each entry takes cubic time.
        const COUNT: usize = 60_000;
        let entries: Vec<_> = (0..COUNT)
            .map(|index| one_sector_entry(index, index as u64 + 1, index + 1))
            .collect();
        let found = find_active_sequence(&entries, 2 * COUNT * LOG_SECTOR_SIZE);
        assert!(found.expect("memory").is_none());
    }

    #[test]
    fn overlapping_log_entries_are_rejected() {
        // Each sector claims to start an entry that covers the whole log.
        let mut log = vec![0_u8; 64 * LOG_SECTOR_SIZE];
        let length = u32::try_from(log.len()).expect("log length fits u32");
        for sector in log.as_chunks_mut::<LOG_SECTOR_SIZE>().0 {
            sector[..4].copy_from_slice(b"loge");
            sector[8..12].copy_from_slice(&length.to_le_bytes());
        }
        assert!(matches!(
            scan_valid_entries(&log, Guid([0x42; 16])),
            Err(ImageError::Vhdx(VhdxError::Invalid(_)))
        ));
    }

    #[test]
    fn applies_runs_in_replay_order() {
        let overlay = LogOverlay {
            runs: vec![
                OverlayRun::Data {
                    offset: 4,
                    bytes: vec![1, 2, 3, 4],
                },
                OverlayRun::Zero {
                    offset: 6,
                    length: 2,
                },
            ],
            effective_file_length: 8,
        };
        let mut bytes = [9_u8; 8];
        overlay.patch(&mut bytes, 0);
        assert_eq!(bytes, [9, 9, 9, 9, 1, 2, 0, 0]);
    }

    #[test]
    fn a_new_entry_gives_its_pages_back() {
        let pages = Pages::new(LOG_SECTOR_SIZE);
        let load = |start: u64, bytes: &mut [u8]| {
            for (byte, value) in bytes.iter_mut().zip((0..=u8::MAX).cycle().skip(7)) {
                *byte = value;
            }
            bytes[..8].copy_from_slice(&start.to_le_bytes());
            Ok(())
        };
        for start in [4 * MIB, 5 * MIB] {
            pages.change(start, load, |_| ()).expect("page");
        }
        let pages = pages.changed().expect("pages");
        let log_guid = Guid([0x42; 16]);
        let new = NewEntry {
            log_guid,
            sequence: (3 << 32) | 9,
            offset: 4096,
            file_length: 8 * MIB,
        };
        let mut log = vec![0; 8 * LOG_SECTOR_SIZE];
        let entry = new_entry(&new, &pages).expect("entry");
        log[LOG_SECTOR_SIZE..][..entry.len()].copy_from_slice(&entry);

        let entries = scan_valid_entries(&log, log_guid).expect("scan the log");
        let active = find_active_sequence(&entries, log.len()).expect("memory");
        let (entry, count) = active.expect("active log sequence");
        assert_eq!((entry.sequence, count), (new.sequence, 1));
        let mut runs = Vec::new();
        append_entry_runs(&log, entry, &mut runs).expect("reconstruct log write");
        let overlay = LogOverlay {
            runs,
            effective_file_length: entry.last_file_offset,
        };
        for page in &pages {
            let mut restored = vec![0_u8; LOG_SECTOR_SIZE];
            overlay.patch(&mut restored, page.start);
            assert!(restored == page.bytes);
        }

        log[2 * LOG_SECTOR_SIZE + 100] ^= 1;
        assert!(scan_valid_entries(&log, log_guid).expect("scan").is_empty());
    }
}
