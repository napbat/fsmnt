//! Synthetic partition tables, boot sectors and device members.

/// Create a device member backed by owned in-memory bytes.
///
/// # Errors
///
/// Returns [`fsmnt_device::DeviceSetError`] when `sector_size` is not a
/// non-zero power of two.
#[cfg(feature = "device")]
pub fn memory_device_member(
    id: impl Into<String>,
    bytes: Vec<u8>,
    sector_size: u32,
) -> Result<fsmnt_device::DeviceMember, fsmnt_device::DeviceSetError> {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    fsmnt_device::DeviceMember::new(
        fsmnt_device::SourceMemberId::Synthetic(id.into()),
        Box::new(nostdio::Cursor::new(bytes)),
        length,
        sector_size,
    )
}

/// Encode one inactive MBR partition-table slot.
///
/// The complete 16-byte entry is initialized with zeroed boot and CHS fields.
/// `start_lba` is relative to the table containing the entry, so the helper
/// works for both primary MBR records and logical records in an EBR fixture.
///
/// # Panics
///
/// Panics if `entry` is shorter than the 16-byte MBR entry size.
pub fn write_mbr_partition_entry(
    entry: &mut [u8],
    partition_type: u8,
    start_lba: u32,
    sector_count: u32,
) {
    let entry = entry
        .get_mut(..16)
        .expect("an MBR partition entry needs 16 bytes");
    entry.fill(0);
    entry[4] = partition_type;
    entry[8..12].copy_from_slice(&start_lba.to_le_bytes());
    entry[12..16].copy_from_slice(&sector_count.to_le_bytes());
}

/// Write the fields that identify an NTFS boot sector with 512-byte sectors
/// and 4096-byte clusters.
///
/// The other bytes of `sector` stay the same. The result passes the boot-sector
/// detection, but it holds no volume.
///
/// # Panics
///
/// Panics if `sector` is shorter than 512 bytes.
pub fn write_ntfs_boot_sector(sector: &mut [u8]) {
    sector[0..3].copy_from_slice(&[0xeb, 0x52, 0x90]);
    sector[3..11].copy_from_slice(b"NTFS    ");
    sector[0x0b..0x0d].copy_from_slice(&512_u16.to_le_bytes());
    sector[0x0d] = 8;
    sector[510..512].copy_from_slice(&[0x55, 0xaa]);
}

/// Wrap one byte buffer in a legacy MBR with a single primary partition.
///
/// The partition begins at `start_lba`; its declared length is rounded up
/// to a whole logical sector and zero-padded accordingly.
///
/// # Errors
///
/// Returns an invalid-input error if the sector size is below the 512-byte
/// MBR minimum, the partition is empty, or calculated capacities overflow.
pub fn single_partition_mbr(
    partition: &[u8],
    partition_type: u8,
    start_lba: u32,
    sector_size: u32,
) -> std::io::Result<Vec<u8>> {
    if sector_size < 512 || partition.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "an MBR partition needs non-empty data and sectors of at least 512 bytes",
        ));
    }

    let sector_size_u64 = u64::from(sector_size);
    let partition_length = u64::try_from(partition.len()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "partition length exceeds u64",
        )
    })?;
    let partition_sectors = partition_length
        .checked_add(sector_size_u64 - 1)
        .map(|length| length / sector_size_u64)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "partition sector count overflow",
            )
        })?;
    let partition_sectors_u32 = u32::try_from(partition_sectors).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "partition needs more than u32 sectors",
        )
    })?;
    let total_sectors = u64::from(start_lba)
        .checked_add(partition_sectors)
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "disk sector count overflow",
            )
        })?;
    let disk_length = total_sectors
        .checked_mul(sector_size_u64)
        .and_then(|length| usize::try_from(length).ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "disk length exceeds usize",
            )
        })?;
    let partition_offset = u64::from(start_lba)
        .checked_mul(sector_size_u64)
        .and_then(|offset| usize::try_from(offset).ok())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "partition offset exceeds usize",
            )
        })?;

    let mut disk = vec![0_u8; disk_length];
    let entry = &mut disk[446..462];
    write_mbr_partition_entry(entry, partition_type, start_lba, partition_sectors_u32);
    disk[510] = 0x55;
    disk[511] = 0xaa;
    let partition_end = partition_offset
        .checked_add(partition.len())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "partition data end overflow",
            )
        })?;
    disk[partition_offset..partition_end].copy_from_slice(partition);
    Ok(disk)
}

#[cfg(test)]
mod tests {
    use super::{single_partition_mbr, write_mbr_partition_entry};

    #[cfg(feature = "device")]
    #[test]
    fn memory_member_uses_nostdio_cursor() {
        let mut member =
            super::memory_device_member("memory", vec![1, 2, 3], 512).expect("memory member");
        let mut bytes = [0_u8; 3];
        member.reader_mut().read_exact(&mut bytes).expect("read");
        assert_eq!(bytes, [1, 2, 3]);
    }

    #[test]
    fn single_partition_mbr_records_and_copies_partition() {
        let partition = [0x5a; 700];
        let disk = single_partition_mbr(&partition, 0x83, 2, 512).expect("MBR disk");

        assert_eq!(&disk[510..512], [0x55, 0xaa]);
        assert_eq!(disk[450], 0x83);
        assert_eq!(&disk[454..458], &2_u32.to_le_bytes());
        assert_eq!(&disk[1024..1724], partition);
    }

    #[test]
    fn single_partition_mbr_rejects_empty_partition() {
        assert!(single_partition_mbr(&[], 0x83, 1, 512).is_err());
    }

    #[test]
    fn partition_entry_writer_initializes_the_complete_record() {
        let mut entry = [0xff; 16];
        write_mbr_partition_entry(&mut entry, 0x07, 8, 16);

        assert_eq!(entry[0], 0);
        assert_eq!(entry[4], 0x07);
        assert_eq!(&entry[8..12], &8_u32.to_le_bytes());
        assert_eq!(&entry[12..16], &16_u32.to_le_bytes());
    }
}
