//! Disk and partition abstraction.
//!
//! [`DiskReader`] is a thin wrapper over any [`ReadAt`] source (a raw block
//! device opened via a platform crate, or a disk image file) that:
//!
//! - Detects the disk layout (bare filesystem vs GPT vs MBR)
//! - Caches minimal header info (GPT header or MBR)
//! - Resolves MBR extended-partition chains
//! - Provides bounded partition readers
//!
//! Partition entries are read on demand using the raw [`GptPartitionEntry`]
//! / [`MbrPartitionEntry`] types.  Filesystem detection is left to the
//! caller (see [`DiskReader::detect_boot_sector_at`]).

mod mbr;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::io::{self, ErrorKind, ReadAt};
use fsmnt_parser_core::memory::{try_box, try_zeroed};
use thiserror::Error;
use tracing::debug;

use crate::reader::{PartitionReader, SectorError};
use crate::{
    BOOT_SECTOR_SIZE, DetectedBootSector, GptError, GptHeader, GptPartitionEntry, Mbr,
    MbrPartitionEntry, read_gpt_header,
};

/// Why a [`DiskReader`] cannot give a partition.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PartitionError {
    /// The entry could not be read.
    #[error("cannot read the partition entry: {0}")]
    Io(#[from] io::Error),
    /// The disk has no GPT.
    #[error("the disk has no GPT")]
    NotGpt,
    /// The table has no partition at this index.
    #[error("the disk has no partition at index {index}")]
    NotFound {
        /// The index in the table.
        index: usize,
    },
    /// The entry has an extent that cannot be on a disk.
    #[error("the entry of partition {index} has an invalid extent")]
    Extent {
        /// The index in the table.
        index: usize,
    },
}

impl From<PartitionError> for io::Error {
    fn from(error: PartitionError) -> Self {
        let kind = match error {
            PartitionError::Io(error) => return error,
            PartitionError::NotGpt | PartitionError::NotFound { .. } => ErrorKind::InvalidInput,
            PartitionError::Extent { .. } => ErrorKind::InvalidData,
        };
        kind.with_error(error)
    }
}

/// The layout/structure of a disk.
#[derive(Debug, Clone)]
pub enum DiskLayout {
    /// Whole disk is a single filesystem (no partition table).
    Bare(DetectedBootSector),
    /// GPT partitioned disk — header cached for partition lookup.
    Gpt {
        /// The validated GPT header: read from LBA 1, or — when the primary
        /// is damaged — the backup copy in the disk's last sector, whose
        /// entry array sits just before it.
        header: GptHeader,
        /// Whether the header came from the backup at the end of the disk
        /// because the primary at LBA 1 was unreadable or invalid. The
        /// partitions it describes are the same; the front of the disk is
        /// what is damaged.
        from_backup: bool,
    },
    /// MBR partitioned disk — MBR cached for partition lookup.
    Mbr {
        /// The parsed MBR sector.
        mbr: Box<Mbr>,
    },
    /// Unknown/unrecognized layout.
    Unknown,
}

/// Default sector size (standard for most disks).
const DEFAULT_SECTOR_SIZE: u32 = 512;

/// A disk or image that may contain partitions or a direct filesystem.
///
/// This wrapper detects the disk layout and provides on-demand access to
/// partitions. MBR extended-partition records are resolved while the disk is
/// opened so logical partitions have stable absolute offsets. GPT entries and
/// filesystem detection remain on demand.
pub struct DiskReader<R> {
    reader: R,
    layout: DiskLayout,
    /// Mountable MBR data extents, with extended containers replaced by
    /// the logical partitions in their EBR chains.
    mbr_volumes: Vec<ResolvedMbrPartition>,
    /// Logical sector size in bytes (typically 512 or 4096).
    sector_size: u32,
}

impl<R> fmt::Debug for DiskReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskReader")
            .field("layout", &self.layout)
            .field("sector_size", &self.sector_size)
            .finish_non_exhaustive()
    }
}

/// One mountable data extent resolved from an MBR or EBR entry.
///
/// Raw [`MbrPartitionEntry`] LBAs are relative to the table containing the
/// entry. This type preserves that entry while carrying the absolute LBA a
/// disk reader needs, including for logical partitions in an EBR chain.
#[derive(Clone, Copy, Debug)]
pub struct ResolvedMbrPartition {
    entry: MbrPartitionEntry,
    start_lba: u64,
    logical: bool,
}

impl ResolvedMbrPartition {
    /// The raw 16-byte entry that described this extent.
    #[must_use]
    pub const fn entry(&self) -> &MbrPartitionEntry {
        &self.entry
    }

    /// Absolute start LBA measured from the beginning of the disk.
    #[must_use]
    pub const fn start_lba(&self) -> u64 {
        self.start_lba
    }

    /// Whether the extent came from an EBR rather than the primary MBR.
    #[must_use]
    pub const fn is_logical(&self) -> bool {
        self.logical
    }

    /// Absolute byte offset for a disk with `bytes_per_sector` sectors.
    #[must_use]
    pub fn start_offset(&self, bytes_per_sector: u32) -> u64 {
        self.start_lba.saturating_mul(u64::from(bytes_per_sector))
    }

    /// Extent length in bytes for a disk with `bytes_per_sector` sectors.
    #[must_use]
    pub fn size_bytes(&self, bytes_per_sector: u32) -> u64 {
        self.entry.size_bytes(bytes_per_sector)
    }
}

impl<R: ReadAt> DiskReader<R> {
    /// Open a disk and auto-detect its layout.
    ///
    /// Reads the start of the disk to determine whether it contains a
    /// direct filesystem (FAT, NTFS, …), an MBR partition table, or a GPT
    /// partition table.
    ///
    /// Uses the default sector size of 512 bytes.  For 4Kn drives or when
    /// the sector size is known, use [`with_sector_size`](Self::with_sector_size).
    ///
    /// # Errors
    ///
    /// Returns an error if the disk cannot be read or is smaller than the
    /// detection probe.
    pub fn new(reader: R) -> io::Result<Self> {
        Self::with_sector_size(reader, DEFAULT_SECTOR_SIZE)
    }

    /// Open a disk with a specific sector size.
    ///
    /// Use this when the sector size is known from OS enumeration (e.g.
    /// `IOCTL_DISK_GET_DRIVE_GEOMETRY` on Windows or sysfs on Linux).
    ///
    /// # Errors
    ///
    /// Returns an error if the disk cannot be read or is smaller than the
    /// detection probe, or if the sector size is not a power of two of at
    /// least 512 bytes.
    pub fn with_sector_size(reader: R, sector_size: u32) -> io::Result<Self> {
        if !sector_size.is_power_of_two() || sector_size < DEFAULT_SECTOR_SIZE {
            return Err(SectorError::Size(sector_size).into());
        }
        let layout = Self::detect_layout(&reader, sector_size)?;
        let mbr_volumes = match &layout {
            DiskLayout::Mbr { mbr } => mbr::resolve_volumes(&reader, mbr, sector_size)?,
            DiskLayout::Bare(_) | DiskLayout::Gpt { .. } | DiskLayout::Unknown => Vec::new(),
        };
        let disk = Self {
            reader,
            layout,
            mbr_volumes,
            sector_size,
        };
        let table = match &disk.layout {
            DiskLayout::Gpt {
                from_backup: false, ..
            } => "GPT",
            DiskLayout::Gpt {
                from_backup: true, ..
            } => "GPT recovered from the backup header",
            DiskLayout::Mbr { .. } => "MBR",
            DiskLayout::Bare(_) => "none, the whole disk is one filesystem",
            DiskLayout::Unknown => "unknown",
        };
        debug!(
            table,
            sector_size,
            entries = disk.partition_count(),
            "classified the disk layout"
        );
        Ok(disk)
    }

    /// The sector size in bytes.
    #[must_use]
    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// The detected disk layout.
    #[must_use]
    pub fn layout(&self) -> &DiskLayout {
        &self.layout
    }

    /// Whether this disk has a partition table.
    #[must_use]
    pub fn is_partitioned(&self) -> bool {
        matches!(self.layout, DiskLayout::Gpt { .. } | DiskLayout::Mbr { .. })
    }

    /// The number of partition entries.
    ///
    /// For GPT this is the size of the partition entry array, including empty
    /// entries. For MBR this is the number of non-empty entries in the primary
    /// table. Use [`resolved_mbr_partitions`](Self::resolved_mbr_partitions)
    /// for mountable primary and logical extents.
    #[must_use]
    pub fn partition_count(&self) -> usize {
        match &self.layout {
            DiskLayout::Gpt { header, .. } => {
                usize::try_from(header.num_partition_entries.get()).unwrap_or(usize::MAX)
            }
            DiskLayout::Mbr { mbr } => mbr.valid_partitions().count(),
            _ => 0,
        }
    }

    /// Read a GPT partition entry by index (on demand).
    ///
    /// Only valid when [`layout`](Self::layout) is [`DiskLayout::Gpt`].
    ///
    /// # Errors
    ///
    /// Returns an error if the disk is not GPT, the index is out of range,
    /// or the entry cannot be read.
    pub fn gpt_partition(&self, index: usize) -> Result<GptPartitionEntry, PartitionError> {
        let DiskLayout::Gpt { header, .. } = &self.layout else {
            return Err(PartitionError::NotGpt);
        };
        let entry = u32::try_from(index)
            .ok()
            .filter(|entry| *entry < header.num_partition_entries.get())
            .ok_or(PartitionError::NotFound { index })?;
        let offset = header
            .entry_offset(entry, self.sector_size)
            .ok_or(PartitionError::Extent { index })?;

        // A raw disk can need whole sectors. The size of an entry is a power of
        // two from 128 bytes, so its first 128 bytes are in one sector.
        let within = offset % u64::from(self.sector_size);
        let mut sector = try_zeroed(self.sector_size as usize).map_err(io::Error::from)?;
        self.reader.read_exact_at(offset - within, &mut sector)?;
        usize::try_from(within)
            .ok()
            .and_then(|within| GptPartitionEntry::from_bytes(&sector[within..]))
            .copied()
            .ok_or(PartitionError::Extent { index })
    }

    /// Get an MBR partition entry by index (from the cached MBR).
    ///
    /// Only valid when [`layout`](Self::layout) is [`DiskLayout::Mbr`].
    #[must_use]
    pub fn mbr_partition(&self, index: usize) -> Option<&MbrPartitionEntry> {
        match &self.layout {
            DiskLayout::Mbr { mbr } => mbr.partitions.get(index),
            _ => None,
        }
    }

    /// Iterate over MBR partitions (from the cached MBR).
    ///
    /// Only valid when [`layout`](Self::layout) is [`DiskLayout::Mbr`].
    /// Yields only non-empty, non-GPT-protective partitions.
    pub fn mbr_partitions(&self) -> impl Iterator<Item = &MbrPartitionEntry> {
        let table = match &self.layout {
            DiskLayout::Mbr { mbr } => Some(mbr),
            _ => None,
        };
        table
            .into_iter()
            .flat_map(|mbr| mbr.valid_partitions())
            .filter(|entry| !entry.is_gpt_protective())
    }

    /// Iterate over mountable MBR data partitions in ordinal order.
    ///
    /// Extended containers are omitted and replaced with the logical
    /// partitions resolved from their EBR chains. Primary data partitions
    /// precede logical partitions, matching conventional MBR numbering.
    pub fn resolved_mbr_partitions(&self) -> impl Iterator<Item = &ResolvedMbrPartition> {
        self.mbr_volumes.iter()
    }

    /// Get a resolved MBR data partition by mountable ordinal.
    ///
    /// The ordinal covers primary data partitions followed by logical
    /// partitions. Extended containers are not represented.
    #[must_use]
    pub fn resolved_mbr_partition(&self, index: usize) -> Option<&ResolvedMbrPartition> {
        self.mbr_volumes.get(index)
    }

    /// Borrow the underlying reader.
    pub const fn reader(&self) -> &R {
        &self.reader
    }

    /// Consume and return the underlying reader.
    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Create a [`PartitionReader`] for a GPT partition by index.
    ///
    /// # Errors
    ///
    /// Returns an error if the disk is not GPT, the index is out of range,
    /// or the partition entry is empty or has an invalid extent.
    pub fn gpt_partition_reader(
        &self,
        index: usize,
    ) -> Result<PartitionReader<&R>, PartitionError> {
        let entry = self.gpt_partition(index)?;
        if entry.is_empty() {
            return Err(PartitionError::NotFound { index });
        }
        let offset = entry.start_offset(self.sector_size);
        let size = entry.size_bytes(self.sector_size);
        let (offset, size) = offset.zip(size).ok_or(PartitionError::Extent { index })?;
        Ok(PartitionReader::new(&self.reader, offset, size))
    }

    /// Create a [`PartitionReader`] for an MBR partition by index.
    ///
    /// # Errors
    ///
    /// Returns an error if the disk is not MBR or the index has no
    /// partition entry.
    pub fn mbr_partition_reader(
        &self,
        index: usize,
    ) -> Result<PartitionReader<&R>, PartitionError> {
        let entry = self
            .mbr_partition(index)
            .ok_or(PartitionError::NotFound { index })?;
        let offset = entry.start_offset(self.sector_size);
        let size = entry.size_bytes(self.sector_size);
        Ok(PartitionReader::new(&self.reader, offset, size))
    }

    /// Create a [`PartitionReader`] for a resolved MBR data partition.
    ///
    /// Unlike [`mbr_partition_reader`](Self::mbr_partition_reader), this
    /// accepts mountable ordinals from
    /// [`resolved_mbr_partitions`](Self::resolved_mbr_partitions), including
    /// logical partitions from EBR chains.
    ///
    /// # Errors
    ///
    /// Returns an error if `index` has no resolved data partition.
    pub fn resolved_mbr_partition_reader(
        &self,
        index: usize,
    ) -> Result<PartitionReader<&R>, PartitionError> {
        let partition = self
            .resolved_mbr_partition(index)
            .ok_or(PartitionError::NotFound { index })?;
        let offset = partition.start_offset(self.sector_size);
        let size = partition.size_bytes(self.sector_size);
        Ok(PartitionReader::new(&self.reader, offset, size))
    }

    /// Detect the disk layout by classifying the first sectors.
    fn detect_layout(reader: &R, sector_size: u32) -> io::Result<DiskLayout> {
        let probe = crate::detection::probe_at(reader, 0)?;
        if probe.prefix.len() < BOOT_SECTOR_SIZE {
            return Err(ErrorKind::UnexpectedEof.into());
        }

        let detected = probe.detected;

        match detected {
            DetectedBootSector::Ntfs
            | DetectedBootSector::Fat12
            | DetectedBootSector::Fat16
            | DetectedBootSector::Fat32
            | DetectedBootSector::ExFat
            | DetectedBootSector::BitLocker
            | DetectedBootSector::Ext
            | DetectedBootSector::Apfs
            | DetectedBootSector::Btrfs
            | DetectedBootSector::F2fs
            | DetectedBootSector::Qnx6 => Ok(DiskLayout::Bare(detected)),

            DetectedBootSector::GptPartitioned => {
                match read_gpt_header(reader, u64::from(sector_size)) {
                    Ok(header) => Ok(DiskLayout::Gpt {
                        header,
                        from_backup: false,
                    }),
                    // The boot sector promised GPT but LBA 1 does not hold
                    // a valid header: the copy at the end may.
                    Err(error) => {
                        Self::backup_gpt_layout(reader, sector_size)?.ok_or_else(|| error.into())
                    }
                }
            }

            DetectedBootSector::MbrPartitioned => {
                let mbr = Mbr::from_bytes(&probe.prefix).ok_or(ErrorKind::InvalidData)?;
                // A protective MBR whose GPT header at LBA 1 is gone is a
                // wiped-front GPT disk, not an MBR disk with one 0xEE
                // partition; the backup header at the end says which.
                if mbr.is_gpt_protective()
                    && let Some(layout) = Self::backup_gpt_layout(reader, sector_size)?
                {
                    return Ok(layout);
                }
                Ok(DiskLayout::Mbr {
                    mbr: try_box(*mbr)?,
                })
            }

            DetectedBootSector::Unknown => {
                Ok(Self::backup_gpt_layout(reader, sector_size)?.unwrap_or(DiskLayout::Unknown))
            }
        }
    }

    /// The GPT layout described by the backup header in the last sector, if
    /// one is there and stands up.
    ///
    /// GPT writes a second copy of the header into the disk's last LBA and
    /// the entry array into the sectors before it, precisely so a damaged
    /// first track (`dd if=/dev/zero of=/dev/sdX count=64`, a bootloader
    /// gone wrong, a partial acquisition) does not lose the table. The copy
    /// is trusted only when its signature, its own header CRC-32, and its
    /// self-address (`current_lba` naming the last sector) all agree; the
    /// entry array it points at is read on demand like the primary's.
    ///
    /// # Errors
    ///
    /// Returns an error when the source's length cannot be determined or
    /// the last sector cannot be read.
    fn backup_gpt_layout(reader: &R, sector_size: u32) -> io::Result<Option<DiskLayout>> {
        let sector = u64::from(sector_size);
        let length = reader.size()?;
        // Nobody knows where a source of `u64::MAX` bytes ends.
        if length < sector * 2 || length == u64::MAX {
            return Ok(None);
        }
        let last_lba = length / sector - 1;
        let offset = last_lba * sector;
        let header = match read_gpt_header(reader, offset) {
            Ok(header) if header.current_lba.get() == last_lba => header,
            Err(GptError::Io(error)) => return Err(error),
            Ok(_) | Err(_) => return Ok(None),
        };
        // Header CRC covers `header_size` bytes with the CRC field zeroed;
        // GPT headers are 92 bytes in every implementation that matters, and
        // a claimed size outside a sector is corruption, not a longer header.
        let header_size = header.header_size.get() as usize;
        if !(92..=512).contains(&header_size) {
            return Ok(None);
        }
        let mut covered = [0u8; 512];
        reader.read_exact_at(offset, &mut covered[..header_size])?;
        covered[16..20].fill(0);
        if crc32fast::hash(&covered[..header_size]) != header.header_crc32.get() {
            return Ok(None);
        }
        // The entry array must precede the backup header, on the disk.
        if header.partition_entry_lba.get() >= last_lba {
            return Ok(None);
        }
        Ok(Some(DiskLayout::Gpt {
            header,
            from_backup: true,
        }))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn empty_image(size: usize) -> Vec<u8> {
        vec![0u8; size]
    }

    #[test]
    fn unknown_layout_for_zeroed_image() {
        let disk = DiskReader::new(empty_image(4096)).expect("open");
        assert!(matches!(disk.layout(), DiskLayout::Unknown));
        assert!(!disk.is_partitioned());
        assert_eq!(disk.partition_count(), 0);
    }

    #[test]
    fn default_sector_size_is_512() {
        let disk = DiskReader::new(empty_image(4096)).expect("open");
        assert_eq!(disk.sector_size(), 512);
    }

    #[test]
    fn custom_sector_size() {
        let disk = DiskReader::with_sector_size(empty_image(4096), 4096).expect("open");
        assert_eq!(disk.sector_size(), 4096);
    }

    #[test]
    fn gpt_partition_on_non_gpt_errors() {
        let disk = DiskReader::new(empty_image(4096)).expect("open");
        assert!(matches!(disk.gpt_partition(0), Err(PartitionError::NotGpt)));
    }

    #[test]
    fn mbr_partition_on_non_mbr_returns_none() {
        let disk = DiskReader::new(empty_image(4096)).expect("open");
        assert!(disk.mbr_partition(0).is_none());
    }

    #[test]
    fn mbr_partitions_empty_on_non_mbr() {
        let disk = DiskReader::new(empty_image(4096)).expect("open");
        assert_eq!(disk.mbr_partitions().count(), 0);
    }

    #[test]
    fn too_small_image_errors() {
        let result = DiskReader::new(empty_image(100));
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod backup_gpt_tests {
    use alloc::vec;

    use fsmnt_parser_core::io_error_kind;

    use super::*;

    const SECTOR: usize = 512;
    /// 128 sectors: protective MBR, primary header, 32-sector entry array,
    /// data, 32-sector backup entry array, backup header in the last sector.
    const SECTORS: usize = 128;

    /// A GPT header for `current`/`backup` LBAs whose entry array (4 entries
    /// of 128 bytes) starts at `entries_lba`, with a correct header CRC.
    fn gpt_header(current: u64, backup: u64, entries_lba: u64) -> [u8; 92] {
        let mut h = [0u8; 92];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000_u32.to_le_bytes());
        h[12..16].copy_from_slice(&92_u32.to_le_bytes());
        h[24..32].copy_from_slice(&current.to_le_bytes());
        h[32..40].copy_from_slice(&backup.to_le_bytes());
        h[40..48].copy_from_slice(&34_u64.to_le_bytes()); // first usable
        h[48..56].copy_from_slice(&30_u64.to_le_bytes()); // last usable
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&4_u32.to_le_bytes());
        h[84..88].copy_from_slice(&128_u32.to_le_bytes());
        let crc = crc32fast::hash(&h);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        h
    }

    /// One partition entry: Linux filesystem type, LBAs 8..=15.
    fn entry() -> [u8; 128] {
        let mut e = [0u8; 128];
        e[0..16].copy_from_slice(&GptPartitionEntry::LINUX_FILESYSTEM_GUID);
        e[16..32].copy_from_slice(&[0x22; 16]);
        e[32..40].copy_from_slice(&8_u64.to_le_bytes());
        e[40..48].copy_from_slice(&15_u64.to_le_bytes());
        e
    }

    /// A complete GPT disk with primary and backup structures.
    fn gpt_disk() -> Vec<u8> {
        let mut disk = vec![0u8; SECTOR * SECTORS];
        let last = (SECTORS - 1) as u64;
        // Protective MBR.
        disk[446] = 0x00;
        disk[446 + 4] = 0xEE;
        disk[446 + 8..446 + 12].copy_from_slice(&1_u32.to_le_bytes());
        disk[446 + 12..446 + 16].copy_from_slice(&0xFFFF_FFFF_u32.to_le_bytes());
        disk[510] = 0x55;
        disk[511] = 0xAA;
        // Primary header at LBA 1, entries at LBA 2.
        disk[SECTOR..SECTOR + 92].copy_from_slice(&gpt_header(1, last, 2));
        disk[SECTOR * 2..SECTOR * 2 + 128].copy_from_slice(&entry());
        // Backup entries at last-32, backup header in the last sector.
        let backup_entries = SECTOR * (SECTORS - 33);
        disk[backup_entries..backup_entries + 128].copy_from_slice(&entry());
        let backup_header = SECTOR * (SECTORS - 1);
        disk[backup_header..backup_header + 92].copy_from_slice(&gpt_header(
            last,
            1,
            (SECTORS - 33) as u64,
        ));
        disk
    }

    #[test]
    fn a_partition_with_an_invalid_lba_range_is_an_error() {
        let mut image = gpt_disk();
        // The last LBA of entry 0 is before its first LBA.
        image[SECTOR * 2 + 40..SECTOR * 2 + 48].copy_from_slice(&1_u64.to_le_bytes());
        let disk = DiskReader::new(image).expect("open");
        let error = disk
            .gpt_partition_reader(0)
            .expect_err("an inverted range has no extent");
        assert!(matches!(error, PartitionError::Extent { index: 0 }));
        assert_eq!(io_error_kind(&error.into()), ErrorKind::InvalidData);
    }

    #[test]
    fn an_absurd_primary_entry_count_falls_back_to_the_backup_header() {
        let mut image = gpt_disk();
        image[SECTOR + 80..SECTOR + 84].copy_from_slice(&u32::MAX.to_le_bytes());
        let disk = DiskReader::new(image).expect("open");
        assert!(matches!(
            disk.layout(),
            DiskLayout::Gpt {
                from_backup: true,
                ..
            }
        ));
        assert_eq!(disk.partition_count(), 4);
    }

    #[test]
    fn a_partition_that_is_not_there_is_an_error() {
        let disk = DiskReader::new(gpt_disk()).expect("open");
        for index in [1, 4, usize::MAX] {
            assert!(matches!(
                disk.gpt_partition_reader(index),
                Err(PartitionError::NotFound { index: missing }) if missing == index
            ));
        }
        assert!(matches!(
            disk.mbr_partition_reader(0),
            Err(PartitionError::NotFound { index: 0 })
        ));
    }

    #[test]
    fn an_impossible_sector_size_is_an_error() {
        for sector_size in [0, 128, 513] {
            let error = DiskReader::with_sector_size(gpt_disk(), sector_size)
                .expect_err("the sector size is not valid");
            assert_eq!(io_error_kind(&error), ErrorKind::InvalidInput);
        }
    }

    fn first_partition_extent(disk: &DiskReader<Vec<u8>>) -> (u64, u64) {
        let e = disk.gpt_partition(0).expect("entry 0");
        (
            e.start_offset(512).expect("valid start"),
            e.size_bytes(512).expect("valid size"),
        )
    }

    #[test]
    fn intact_disk_uses_the_primary_header() {
        let disk = DiskReader::new(gpt_disk()).expect("open");
        assert!(matches!(
            disk.layout(),
            DiskLayout::Gpt {
                from_backup: false,
                ..
            }
        ));
        assert_eq!(first_partition_extent(&disk), (8 * 512, 8 * 512));
    }

    #[test]
    fn wiped_front_falls_back_to_the_backup_header() {
        // Zero the whole first track: MBR, primary header, primary entries.
        let mut image = gpt_disk();
        image[..SECTOR * 34].fill(0);
        let disk = DiskReader::new(image).expect("open");
        assert!(
            matches!(
                disk.layout(),
                DiskLayout::Gpt {
                    from_backup: true,
                    ..
                }
            ),
            "backup header must be found: {:?}",
            disk.layout()
        );
        assert_eq!(disk.partition_count(), 4);
        assert_eq!(first_partition_extent(&disk), (8 * 512, 8 * 512));
    }

    #[test]
    fn protective_mbr_with_dead_primary_header_uses_the_backup() {
        // Only LBA 1..=33 wiped; the protective MBR survives, which used to
        // classify as an MBR disk with a single 0xEE partition.
        let mut image = gpt_disk();
        image[SECTOR..SECTOR * 34].fill(0);
        let disk = DiskReader::new(image).expect("open");
        assert!(matches!(
            disk.layout(),
            DiskLayout::Gpt {
                from_backup: true,
                ..
            }
        ));
    }

    #[test]
    fn a_corrupt_backup_header_is_not_trusted() {
        let mut image = gpt_disk();
        image[..SECTOR * 34].fill(0);
        // Flip a byte inside the backup header's covered region: the CRC no
        // longer matches, so it must be rejected rather than half-trusted.
        let backup_header = SECTOR * (SECTORS - 1);
        image[backup_header + 40] ^= 0x01;
        let disk = DiskReader::new(image).expect("open");
        assert!(matches!(disk.layout(), DiskLayout::Unknown));
    }
}
