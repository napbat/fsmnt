//! Finds the places of the private header through the partition table.

use alloc::vec;
use alloc::vec::Vec;

use fsmnt_parser_core::io::{Read, Seek};
use fsmnt_parser_core::partition::{GptHeader, GptPartitionEntry, Mbr, MbrPartitionEntry};

use crate::error::Result;
use crate::field::{BLOCK, read_at, read_block};

/// The MBR type of each partition of a dynamic disk.
const MBR_TYPE_LDM: u8 = 0x42;

/// The GPT type of the partition that holds the private region,
/// `5808C8AA-7E8F-42E0-85D2-E1E90434CFB3`.
const METADATA_TYPE: [u8; 16] = [
    0xAA, 0xC8, 0x08, 0x58, 0x8F, 0x7E, 0xE0, 0x42, 0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3,
];

/// The sector of the first private header of an MBR disk.
const MBR_HEADER_SECTOR: u64 = 6;

/// The sectors of the private region that hold a private header. A private region
/// of Windows has 2048 sectors.
const LAST_HEADER: u64 = 2047;
const MIDDLE_HEADER: u64 = 1856;

/// Where the private header can be.
pub(crate) struct Places {
    /// The offsets in bytes, the primary one first.
    pub(crate) offsets: Vec<u64>,
    /// Whether the partition table is a proof that the disk is dynamic.
    ///
    /// The MBR type of LDM is not a proof, because other systems used it before.
    pub(crate) certain: bool,
}

/// Returns the places of the private header, or `None` if the partition table is
/// not the one of a dynamic disk.
pub(crate) fn private_headers<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    sector_size: u64,
) -> Result<Option<Places>> {
    if length < BLOCK as u64 {
        return Ok(None);
    }
    let sector = read_block(reader, 0)?;
    let Some(mbr) = Mbr::from_bytes(&sector).filter(|mbr| mbr.is_valid()) else {
        return Ok(None);
    };
    let mut places = if mbr
        .partitions
        .iter()
        .any(|entry| entry.partition_type == MBR_TYPE_LDM)
    {
        let last = (length / sector_size).saturating_sub(1);
        Places {
            offsets: [
                Some(MBR_HEADER_SECTOR),
                Some(last),
                last.checked_sub(LAST_HEADER - MIDDLE_HEADER),
            ]
            .into_iter()
            .flatten()
            .filter_map(|lba| lba.checked_mul(sector_size))
            .collect(),
            certain: false,
        }
    } else if mbr
        .partitions
        .iter()
        .any(MbrPartitionEntry::is_gpt_protective)
    {
        let Some((first, last)) = metadata_partition(reader, length, sector_size)? else {
            return Ok(None);
        };
        Places {
            offsets: [Some(last), first.checked_add(MIDDLE_HEADER)]
                .into_iter()
                .flatten()
                .filter_map(|lba| lba.checked_mul(sector_size))
                .collect(),
            certain: true,
        }
    } else {
        return Ok(None);
    };
    places
        .offsets
        .retain(|&offset| fits(offset, BLOCK as u64, length));
    Ok(Some(places))
}

/// Returns the first and the last sector of the partition with the private region.
fn metadata_partition<R: Read + Seek>(
    reader: &mut R,
    length: u64,
    sector_size: u64,
) -> Result<Option<(u64, u64)>> {
    // The second header is a backup in the last sector.
    let backup = (length / sector_size).saturating_sub(1) * sector_size;
    for offset in [sector_size, backup] {
        if !fits(offset, BLOCK as u64, length) {
            continue;
        }
        let sector = read_block(reader, offset)?;
        let Some(header) = GptHeader::from_bytes(&sector)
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
        let mut entries = vec![0; array_length];
        read_at(reader, array_offset, &mut entries)?;
        return Ok(entries
            .chunks_exact(entry_size)
            .filter_map(GptPartitionEntry::from_bytes)
            .find(|entry| entry.type_guid == METADATA_TYPE)
            .map(|entry| (entry.start_lba.get(), entry.end_lba.get())));
    }
    Ok(None)
}

/// Whether a range is inside a disk.
pub(crate) fn fits(offset: u64, size: u64, length: u64) -> bool {
    offset.checked_add(size).is_some_and(|end| end <= length)
}
