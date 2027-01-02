//! Resolution of logical partitions from extended-MBR chains.

use alloc::vec::Vec;

use fsmnt_parser_core::io::{self, ErrorKind, ReadAt};
use fsmnt_parser_core::io_error_kind;
use fsmnt_parser_core::memory::{OutOfMemory, try_push, try_zeroed};
use thiserror::Error;
use tracing::debug;

use super::ResolvedMbrPartition;
use crate::{Mbr, MbrPartitionEntry};

/// The longest chain that the reader follows. The limit bounds the memory for
/// a damaged chain in which each link is different.
const MAX_RECORDS: usize = 4096;

/// Why the chain of an extended partition stops early.
#[derive(Debug, Error)]
enum ChainError {
    #[error("cannot read an EBR: {0}")]
    Io(#[from] io::Error),
    #[error("the EBR at LBA {0} is outside of its extended partition")]
    Outside(u64),
    #[error("the chain comes back to the EBR at LBA {0}")]
    Loop(u64),
    #[error("the chain has more than {MAX_RECORDS} EBRs")]
    TooLong,
    #[error("the EBR at LBA {0} has no signature")]
    Signature(u64),
    #[error("the logical partition at LBA {0} is not inside its extended partition")]
    Extent(u64),
    #[error("out of memory")]
    OutOfMemory(#[from] OutOfMemory),
}

/// Resolve primary data entries and every readable EBR chain.
///
/// # Errors
///
/// Returns an error only if the system has no memory. The list would then miss
/// partitions that are on the disk.
pub(super) fn resolve_volumes(
    source: &(impl ReadAt + ?Sized),
    mbr: &Mbr,
    sector_size: u32,
) -> Result<Vec<ResolvedMbrPartition>, OutOfMemory> {
    let mut volumes = Vec::new();
    for entry in mbr.partitions.iter().filter(|entry| is_data_entry(entry)) {
        let volume = ResolvedMbrPartition {
            entry: *entry,
            start_lba: u64::from(entry.start_lba.get()),
            logical: false,
        };
        try_push(&mut volumes, volume)?;
    }

    for extended in mbr
        .partitions
        .iter()
        .filter(|entry| entry.is_extended() && entry.sector_count.get() != 0)
    {
        match read_ebr_chain(source, extended, sector_size, &mut volumes) {
            Ok(()) => {}
            Err(ChainError::OutOfMemory(error)) => return Err(error),
            Err(ChainError::Io(error)) if io_error_kind(&error) == ErrorKind::OutOfMemory => {
                return Err(OutOfMemory);
            }
            Err(error) => debug!(
                start_lba = extended.start_lba.get(),
                sectors = extended.sector_count.get(),
                error = %error,
                "could not finish an MBR extended-partition chain"
            ),
        }
    }
    Ok(volumes)
}

fn is_data_entry(entry: &MbrPartitionEntry) -> bool {
    !entry.is_empty()
        && !entry.is_gpt_protective()
        && !entry.is_extended()
        && entry.sector_count.get() != 0
}

/// Walk one extended partition's linked EBR records.
///
/// Each validated logical extent is appended immediately. If a later link
/// is corrupt, already resolved partitions remain available to forensic
/// callers while the structural failure is reported to the trace.
fn read_ebr_chain(
    source: &(impl ReadAt + ?Sized),
    extended: &MbrPartitionEntry,
    sector_size: u32,
    volumes: &mut Vec<ResolvedMbrPartition>,
) -> Result<(), ChainError> {
    // Each LBA is a sum of two 32-bit numbers, and the sector size is a 32-bit
    // power of two. So no sum and no byte offset below goes past 64 bits.
    let base_lba = u64::from(extended.start_lba.get());
    let end_lba = base_lba + u64::from(extended.sector_count.get());

    let mut sector = try_zeroed(sector_size as usize)?;
    // The LBAs of the records so far, in their order.
    let mut visited = Vec::new();
    let mut ebr_lba = base_lba;
    loop {
        if ebr_lba >= end_lba {
            return Err(ChainError::Outside(ebr_lba));
        }
        let Err(place) = visited.binary_search(&ebr_lba) else {
            return Err(ChainError::Loop(ebr_lba));
        };
        if visited.len() == MAX_RECORDS {
            return Err(ChainError::TooLong);
        }
        visited.try_reserve(1).map_err(OutOfMemory::from)?;
        visited.insert(place, ebr_lba);

        source.read_exact_at(ebr_lba * u64::from(sector_size), &mut sector)?;
        let ebr = Mbr::from_bytes(&sector)
            .filter(|table| table.is_valid())
            .ok_or(ChainError::Signature(ebr_lba))?;

        if let Some(entry) = ebr.partitions.iter().find(|entry| is_data_entry(entry)) {
            let start_lba = ebr_lba + u64::from(entry.start_lba.get());
            if start_lba + u64::from(entry.sector_count.get()) > end_lba {
                return Err(ChainError::Extent(start_lba));
            }
            let volume = ResolvedMbrPartition {
                entry: *entry,
                start_lba,
                logical: true,
            };
            try_push(volumes, volume)?;
        }

        let Some(link) = ebr
            .partitions
            .iter()
            .find(|entry| entry.is_extended() && entry.sector_count.get() != 0)
        else {
            return Ok(());
        };
        ebr_lba = base_lba + u64::from(link.start_lba.get());
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::{DiskLayout, DiskReader};

    const SECTOR_SIZE: usize = 512;

    fn write_partition_entry(
        sector: &mut [u8],
        slot: usize,
        partition_type: u8,
        start_lba: u32,
        sector_count: u32,
    ) {
        let start = 446 + slot * 16;
        sector[start + 4] = partition_type;
        sector[start + 8..start + 12].copy_from_slice(&start_lba.to_le_bytes());
        sector[start + 12..start + 16].copy_from_slice(&sector_count.to_le_bytes());
    }

    fn finish_mbr(sector: &mut [u8]) {
        sector[510] = 0x55;
        sector[511] = 0xAA;
    }

    fn extended_mbr_image() -> Vec<u8> {
        let mut image = vec![0_u8; SECTOR_SIZE * 128];
        write_partition_entry(&mut image[..SECTOR_SIZE], 0, 0x4D, 8, 4);
        write_partition_entry(&mut image[..SECTOR_SIZE], 1, 0xB1, 12, 8);
        write_partition_entry(&mut image[..SECTOR_SIZE], 2, 0xB2, 20, 8);
        write_partition_entry(&mut image[..SECTOR_SIZE], 3, 0x85, 32, 64);
        finish_mbr(&mut image[..SECTOR_SIZE]);

        let first_ebr = 32 * SECTOR_SIZE;
        write_partition_entry(
            &mut image[first_ebr..first_ebr + SECTOR_SIZE],
            0,
            0xB1,
            1,
            8,
        );
        write_partition_entry(
            &mut image[first_ebr..first_ebr + SECTOR_SIZE],
            1,
            0x85,
            16,
            48,
        );
        finish_mbr(&mut image[first_ebr..first_ebr + SECTOR_SIZE]);

        let second_ebr = 48 * SECTOR_SIZE;
        write_partition_entry(
            &mut image[second_ebr..second_ebr + SECTOR_SIZE],
            0,
            0xB2,
            1,
            8,
        );
        finish_mbr(&mut image[second_ebr..second_ebr + SECTOR_SIZE]);
        image
    }

    #[test]
    fn extended_containers_are_replaced_by_their_logical_partitions() {
        let disk = DiskReader::new(extended_mbr_image()).expect("open MBR image");
        assert!(matches!(disk.layout(), DiskLayout::Mbr { .. }));
        assert_eq!(disk.partition_count(), 4);

        let partitions = disk.resolved_mbr_partitions().collect::<Vec<_>>();
        assert_eq!(partitions.len(), 5);
        assert_eq!(
            partitions
                .iter()
                .map(|partition| partition.start_lba())
                .collect::<Vec<_>>(),
            [8, 12, 20, 33, 49]
        );
        assert_eq!(
            partitions
                .iter()
                .map(|partition| partition.entry().partition_type)
                .collect::<Vec<_>>(),
            [0x4D, 0xB1, 0xB2, 0xB1, 0xB2]
        );
        assert_eq!(
            partitions
                .iter()
                .map(|partition| partition.is_logical())
                .collect::<Vec<_>>(),
            [false, false, false, true, true]
        );
        assert!(
            partitions
                .iter()
                .all(|partition| !partition.entry().is_extended())
        );

        let reader = disk
            .resolved_mbr_partition_reader(4)
            .expect("second logical partition reader");
        assert_eq!(reader.base_offset(), 49 * 512);
        assert_eq!(reader.length(), 8 * 512);
    }

    #[test]
    fn a_looping_chain_keeps_the_logical_extent_already_resolved() {
        let mut image = extended_mbr_image();
        let first_ebr = 32 * SECTOR_SIZE;
        write_partition_entry(
            &mut image[first_ebr..first_ebr + SECTOR_SIZE],
            1,
            0x85,
            0,
            64,
        );
        let disk = DiskReader::new(image).expect("open MBR image");

        assert_eq!(disk.partition_count(), 4);
        let partitions = disk.resolved_mbr_partitions().collect::<Vec<_>>();
        assert_eq!(partitions.len(), 4);
        assert_eq!(
            partitions.last().map(|partition| partition.start_lba()),
            Some(33)
        );
        assert!(
            partitions
                .last()
                .is_some_and(|partition| partition.is_logical())
        );
    }
}
