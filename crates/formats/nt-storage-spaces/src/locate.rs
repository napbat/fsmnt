//! Finds the partition of the pool on a disk.

use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::try_zeroed;
use fsmnt_parser_core::partition::{GptHeader, GptPartitionEntry, Mbr, MbrPartitionEntry};

use crate::error::{Feature, Result, SpacesError, Structure, malformed};
use crate::field::{BLOCK, Block};

/// The GPT type of a pool partition, `E75CAF8F-F680-4CEE-AFA3-B001E56EFC2D`.
const GPT_TYPE: [u8; 16] = [
    0x8F, 0xAF, 0x5C, 0xE7, 0x80, 0xF6, 0xEE, 0x4C, 0xAF, 0xA3, 0xB0, 0x01, 0xE5, 0x6E, 0xFC, 0x2D,
];

/// The MBR type of a pool partition.
const MBR_TYPE: u8 = 0xE7;

/// A range of a disk in bytes. It is inside the disk.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Partition {
    pub(crate) start: u64,
    pub(crate) length: u64,
}

impl Partition {
    /// Returns the first byte after the partition.
    pub(crate) const fn end(self) -> u64 {
        // The partition is inside the disk, whose length has 64 bits.
        self.start + self.length
    }
}

/// Returns the pool partition of a disk of `length` bytes, if there is one.
pub(crate) fn pool_partition(
    source: &dyn ReadAt,
    length: u64,
    sector_size: u64,
    block: &mut Block,
) -> Result<Option<Partition>> {
    if length < BLOCK as u64 {
        return Ok(None);
    }
    source.read_exact_at(0, block)?;
    let Some(mbr) = Mbr::from_bytes(block).filter(|mbr| mbr.is_valid()) else {
        return Ok(None);
    };
    let is_gpt = mbr
        .partitions
        .iter()
        .any(MbrPartitionEntry::is_gpt_protective);
    if !is_gpt {
        let in_mbr = mbr
            .partitions
            .iter()
            .any(|entry| entry.partition_type == MBR_TYPE);
        return if in_mbr {
            Err(SpacesError::Unsupported(Feature::MbrPartition))
        } else {
            Ok(None)
        };
    }
    let Some((first, last)) = gpt_sectors(source, length, sector_size, block)? else {
        return Ok(None);
    };
    let outside = malformed(
        Structure::DiskHeader,
        "the partition of the pool is not on the disk",
    );
    let end = last
        .checked_add(1)
        .and_then(|end| end.checked_mul(sector_size));
    match (first.checked_mul(sector_size), end) {
        (Some(start), Some(end)) if start < end && end <= length => Ok(Some(Partition {
            start,
            length: end - start,
        })),
        _ => Err(outside),
    }
}

/// Returns the first and the last sector of the pool partition in a GPT.
fn gpt_sectors(
    source: &dyn ReadAt,
    length: u64,
    sector_size: u64,
    block: &mut Block,
) -> Result<Option<(u64, u64)>> {
    // The second header is a backup in the last sector.
    let backup = (length / sector_size).saturating_sub(1) * sector_size;
    for offset in [sector_size, backup] {
        if !fits(offset, BLOCK as u64, length) {
            continue;
        }
        source.read_exact_at(offset, block)?;
        let Some(header) = GptHeader::from_bytes(block)
            .filter(|header| header.is_valid() && header.has_plausible_entry_array())
        else {
            continue;
        };
        let entry_size = u64::from(header.partition_entry_size.get());
        let array_length = entry_size * u64::from(header.num_partition_entries.get());
        let Some(array_offset) = header
            .partition_entry_lba
            .get()
            .checked_mul(sector_size)
            .filter(|&array_offset| fits(array_offset, array_length, length))
        else {
            continue;
        };
        // `has_plausible_entry_array` limits both values to 4 MiB.
        let (Ok(entry_size), Ok(array_length)) =
            (usize::try_from(entry_size), usize::try_from(array_length))
        else {
            continue;
        };
        let mut entries = try_zeroed(array_length)?;
        source.read_exact_at(array_offset, &mut entries)?;
        return Ok(entries
            .chunks_exact(entry_size)
            .filter_map(GptPartitionEntry::from_bytes)
            .find(|entry| entry.type_guid == GPT_TYPE)
            .map(|entry| (entry.start_lba.get(), entry.end_lba.get())));
    }
    Ok(None)
}

/// Whether a range is inside a disk.
fn fits(offset: u64, size: u64, length: u64) -> bool {
    offset.checked_add(size).is_some_and(|end| end <= length)
}
