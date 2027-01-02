//! Read-only VHDX transaction-log replay into a bounded in-memory overlay.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

use fsmnt_parser_core::crc32c;
use tracing::debug;

use super::VhdxError;
use super::format::{Guid, Header, LOG_SECTOR_SIZE, MIB, guid_at, le_u32, le_u64};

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

#[derive(Debug)]
enum OverlayRun {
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
    file: &mut File,
    header: &Header,
    file_length: u64,
) -> Result<LogOverlay, VhdxError> {
    if header.log_guid == [0_u8; 16] {
        return Ok(LogOverlay::clean(file_length));
    }
    if header.log_length == 0 {
        return Err(VhdxError::Invalid(
            "VHDX header has a log GUID but no log region",
        ));
    }
    let log_length = usize::try_from(header.log_length).map_err(|_| VhdxError::OutOfBounds)?;
    if log_length > MAX_LOG_LENGTH || !log_length.is_multiple_of(LOG_SECTOR_SIZE) {
        return Err(VhdxError::Invalid("invalid VHDX log length"));
    }
    let log_end = header
        .log_offset
        .checked_add(u64::from(header.log_length))
        .ok_or(VhdxError::OutOfBounds)?;
    if log_end > file_length {
        return Err(VhdxError::OutOfBounds);
    }
    let mut log = vec![0_u8; log_length];
    read_exact_at(file, header.log_offset, &mut log)?;

    let entries = scan_valid_entries(&log, header.log_guid)?;
    let active = find_active_sequence(&entries, log.len())
        .ok_or(VhdxError::Invalid("no valid active VHDX log sequence"))?;
    let head = active
        .last()
        .ok_or(VhdxError::Invalid("active VHDX log sequence is empty"))?;
    if file_length < head.flushed_file_offset {
        return Err(VhdxError::Invalid(
            "VHDX file is shorter than the active log's flushed length",
        ));
    }

    let mut runs = Vec::new();
    for entry in &active {
        append_entry_runs(&log, entry, &mut runs)?;
    }
    let effective_file_length = file_length.max(head.last_file_offset);
    debug!(
        entries = active.len(),
        runs = runs.len(),
        effective_file_length,
        "replayed the VHDX log into an in-memory overlay"
    );
    Ok(LogOverlay {
        runs,
        effective_file_length,
    })
}

fn scan_valid_entries(
    log: &[u8],
    expected_guid: Guid,
) -> Result<HashMap<usize, EntryInfo>, VhdxError> {
    let mut entries = HashMap::new();
    let mut unchecked = log.len().saturating_mul(LOG_SEARCH_FACTOR);
    for offset in (0..log.len()).step_by(LOG_SECTOR_SIZE) {
        let Some(entry_length) = stated_entry_length(log, offset) else {
            continue;
        };
        unchecked = unchecked
            .checked_sub(entry_length)
            .ok_or(VhdxError::Invalid("too many VHDX log entries overlap"))?;
        if let Some(entry) = validate_entry(log, offset, entry_length, expected_guid) {
            entries.insert(offset, entry);
        }
    }
    Ok(entries)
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

fn validate_entry(
    log: &[u8],
    offset: usize,
    entry_length: usize,
    expected_guid: Guid,
) -> Option<EntryInfo> {
    let mut entry = circular_bytes(log, offset, entry_length)?;
    let stored_checksum = le_u32(&entry, 4);
    entry[4..8].fill(0);
    if crc32c(&entry) != stored_checksum {
        return None;
    }
    if guid_at(&entry, 32) != expected_guid {
        return None;
    }
    let tail = usize::try_from(le_u32(&entry, 12)).ok()?;
    let sequence = le_u64(&entry, 16);
    let flushed_file_offset = le_u64(&entry, 48);
    let last_file_offset = le_u64(&entry, 56);
    if sequence == 0
        || tail >= log.len()
        || !tail.is_multiple_of(LOG_SECTOR_SIZE)
        || le_u32(&entry, 28) != 0
        || !flushed_file_offset.is_multiple_of(MIB)
        || !last_file_offset.is_multiple_of(MIB)
    {
        return None;
    }
    validate_descriptors(&entry, sequence)?;
    Some(EntryInfo {
        offset,
        length: entry_length,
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
/// tail, and returns that chain in replay order.
fn find_active_sequence(
    entries: &HashMap<usize, EntryInfo>,
    log_length: usize,
) -> Option<Vec<EntryInfo>> {
    let mut heads: Vec<&EntryInfo> = entries.values().collect();
    heads.sort_unstable_by_key(|head| (Reverse(head.sequence), head.offset));

    // The newest head of an intact log is complete, so the first walk finds
    // the sequence.
    let mut steps = entries.len().saturating_mul(LOG_SEARCH_FACTOR);
    for head in heads {
        let Some(tail) = entries.get(&head.tail) else {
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
        steps = steps.checked_sub(count)?;
        if let Some(chain) = entry_chain(entries, tail, count, log_length)
            && chain.last().is_some_and(|last| last.offset == head.offset)
        {
            return Some(chain);
        }
    }
    None
}

/// Follows `count` adjacent entries with ascending sequence numbers.
fn entry_chain(
    entries: &HashMap<usize, EntryInfo>,
    tail: &EntryInfo,
    count: usize,
    log_length: usize,
) -> Option<Vec<EntryInfo>> {
    let mut chain = Vec::new();
    let mut entry = tail;
    loop {
        chain.push(entry.clone());
        if chain.len() == count {
            return Some(chain);
        }
        let next = entry.offset.checked_add(entry.length)? % log_length;
        let following = entries.get(&next)?;
        if entry.sequence.checked_add(1) != Some(following.sequence) {
            return None;
        }
        entry = following;
    }
}

fn append_entry_runs(
    log: &[u8],
    info: &EntryInfo,
    runs: &mut Vec<OverlayRun>,
) -> Result<(), VhdxError> {
    let entry = circular_bytes(log, info.offset, info.length).ok_or(VhdxError::OutOfBounds)?;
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
                let mut restored = vec![0_u8; LOG_SECTOR_SIZE];
                restored[..8].copy_from_slice(&descriptor[8..16]);
                restored[8..LOG_SECTOR_SIZE - 4].copy_from_slice(&sector[8..LOG_SECTOR_SIZE - 4]);
                restored[LOG_SECTOR_SIZE - 4..].copy_from_slice(&descriptor[4..8]);
                runs.push(OverlayRun::Data {
                    offset: le_u64(descriptor, 16),
                    bytes: restored,
                });
                data_index += 1;
            }
            b"zero" => runs.push(OverlayRun::Zero {
                offset: le_u64(descriptor, 16),
                length: le_u64(descriptor, 8),
            }),
            _ => {
                return Err(VhdxError::Invalid("invalid descriptor in active VHDX log"));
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

fn circular_bytes(log: &[u8], offset: usize, length: usize) -> Option<Vec<u8>> {
    if length > log.len() || offset >= log.len() {
        return None;
    }
    if let Some(bytes) = circular_range(log, offset, length) {
        return Some(bytes.to_vec());
    }
    let first_length = log.len() - offset;
    let mut bytes = Vec::with_capacity(length);
    bytes.extend_from_slice(&log[offset..]);
    bytes.extend_from_slice(&log[..length - first_length]);
    Some(bytes)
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

fn read_exact_at(file: &mut File, offset: u64, buffer: &mut [u8]) -> std::io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_log_entry(log_guid: Guid, file_offset: u64) -> Vec<u8> {
        const ENTRY_LENGTH: usize = 2 * LOG_SECTOR_SIZE;
        const SEQUENCE: u64 = 7;
        let mut entry = vec![0_u8; ENTRY_LENGTH];
        entry[..4].copy_from_slice(b"loge");
        entry[8..12].copy_from_slice(
            &u32::try_from(ENTRY_LENGTH)
                .expect("log entry length fits u32")
                .to_le_bytes(),
        );
        entry[12..16].copy_from_slice(&0_u32.to_le_bytes());
        entry[16..24].copy_from_slice(&SEQUENCE.to_le_bytes());
        entry[24..28].copy_from_slice(&1_u32.to_le_bytes());
        entry[32..48].copy_from_slice(&log_guid);
        entry[48..56].copy_from_slice(&(8 * MIB).to_le_bytes());
        entry[56..64].copy_from_slice(&(8 * MIB).to_le_bytes());

        let descriptor = &mut entry[ENTRY_HEADER_SIZE..ENTRY_HEADER_SIZE + DESCRIPTOR_SIZE];
        descriptor[..4].copy_from_slice(b"desc");
        descriptor[4..8].copy_from_slice(&[0xf1, 0xf2, 0xf3, 0xf4]);
        descriptor[8..16].copy_from_slice(&[0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8]);
        descriptor[16..24].copy_from_slice(&file_offset.to_le_bytes());
        descriptor[24..32].copy_from_slice(&SEQUENCE.to_le_bytes());

        let data = &mut entry[LOG_SECTOR_SIZE..2 * LOG_SECTOR_SIZE];
        data[..4].copy_from_slice(b"data");
        data[4..8].copy_from_slice(
            &u32::try_from(SEQUENCE >> 32)
                .expect("high sequence bits fit u32")
                .to_le_bytes(),
        );
        data[8..LOG_SECTOR_SIZE - 4].fill(0x5a);
        data[LOG_SECTOR_SIZE - 4..].copy_from_slice(
            &u32::try_from(SEQUENCE & u64::from(u32::MAX))
                .expect("low sequence bits fit u32")
                .to_le_bytes(),
        );
        let checksum = crc32c(&entry);
        entry[4..8].copy_from_slice(&checksum.to_le_bytes());
        entry
    }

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
    fn one_sector_entry(index: usize, sequence: u64, tail_index: usize) -> (usize, EntryInfo) {
        let offset = index * LOG_SECTOR_SIZE;
        let info = EntryInfo {
            offset,
            length: LOG_SECTOR_SIZE,
            tail: tail_index * LOG_SECTOR_SIZE,
            sequence,
            flushed_file_offset: 0,
            last_file_offset: 0,
        };
        (offset, info)
    }

    #[test]
    fn the_active_sequence_is_the_newest_complete_chain() {
        // Sectors 2, 3 and 0 hold entries 5 to 7, and the log wraps. Entry 9
        // is newer, but nothing connects it to its tail.
        let entries = HashMap::from([
            one_sector_entry(2, 5, 2),
            one_sector_entry(3, 6, 2),
            one_sector_entry(0, 7, 3),
            one_sector_entry(1, 9, 3),
        ]);
        let chain = find_active_sequence(&entries, 4 * LOG_SECTOR_SIZE).expect("active sequence");
        let sequences: Vec<u64> = chain.iter().map(|entry| entry.sequence).collect();
        assert_eq!(sequences, [6, 7]);
    }

    #[test]
    fn a_long_chain_without_a_valid_tail_is_searched_in_bounded_time() {
        // Entry n + 1 follows entry n, and each tail names a newer entry. A
        // search that starts at each entry takes cubic time.
        const COUNT: usize = 60_000;
        let entries: HashMap<_, _> = (0..COUNT)
            .map(|index| one_sector_entry(index, index as u64 + 1, index + 1))
            .collect();
        assert!(find_active_sequence(&entries, 2 * COUNT * LOG_SECTOR_SIZE).is_none());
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
            scan_valid_entries(&log, [0x42; 16]),
            Err(VhdxError::Invalid(_))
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
    fn validates_and_reconstructs_a_data_log_entry() {
        const FILE_OFFSET: u64 = 4 * MIB;
        let log_guid = [0x42; 16];
        let entry = data_log_entry(log_guid, FILE_OFFSET);
        let info = validate_entry(&entry, 0, entry.len(), log_guid).expect("valid log entry");
        let entries = scan_valid_entries(&entry, log_guid).expect("scan the log");
        let sequence = find_active_sequence(&entries, entry.len()).expect("active log sequence");
        assert_eq!(sequence.len(), 1);

        let mut runs = Vec::new();
        append_entry_runs(&entry, &info, &mut runs).expect("reconstruct log write");
        let overlay = LogOverlay {
            runs,
            effective_file_length: 8 * MIB,
        };
        let mut restored = vec![0_u8; LOG_SECTOR_SIZE];
        overlay.patch(&mut restored, FILE_OFFSET);
        assert_eq!(
            &restored[..8],
            &[0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8]
        );
        assert!(
            restored[8..LOG_SECTOR_SIZE - 4]
                .iter()
                .all(|byte| *byte == 0x5a)
        );
        assert_eq!(&restored[LOG_SECTOR_SIZE - 4..], &[0xf1, 0xf2, 0xf3, 0xf4]);
    }
}
