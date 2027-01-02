use alloc::string::String;
use core::fmt;

use crate::dir_entry::{FatDirEntries, FatDirEntry};
use crate::error::{FatError, Result};
use crate::file::FatFile;
use crate::io::{Read, Seek, SeekFrom};

use fsmnt_parser_core::boot_sector::{
    BOOT_SECTOR_SIZE, BOOT_SIGNATURE, DosBpb, Fat16BootSector, Fat32BootSector,
};
use fsmnt_parser_core::io::{BlockCache, ClusterChains};
use fsmnt_parser_core::memory::{try_lossy_string, try_zeroed};
use zerocopy::FromBytes;

/// A type of FAT filesystem.
///
/// `FatType` values are based on the size of File Allocation Table entry.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Hash)]
pub enum FatType {
    /// FAT12 filesystem.
    Fat12,
    /// FAT16 filesystem.
    Fat16,
    /// FAT32 filesystem.
    Fat32,
}

impl FatType {
    /// The bits that a table entry uses.
    pub(crate) const fn mask(self) -> u32 {
        match self {
            FatType::Fat12 => 0x0FFF,
            FatType::Fat16 => 0xFFFF,
            FatType::Fat32 => 0x0FFF_FFFF,
        }
    }

    /// The number of bits from one table entry to the next.
    pub(crate) const fn entry_bits(self) -> u32 {
        match self {
            FatType::Fat12 => 12,
            FatType::Fat16 => 16,
            FatType::Fat32 => 32,
        }
    }

    /// The offset and the length of the bytes that hold a table entry.
    pub(crate) fn entry_position(self, cluster: u32) -> (u64, usize) {
        let offset = u64::from(cluster) * u64::from(self.entry_bits()) / 8;
        (offset, if self == FatType::Fat32 { 4 } else { 2 })
    }

    /// Takes the value of an entry from the bytes at its position.
    pub(crate) fn entry_value(self, cluster: u32, bytes: [u8; 4]) -> u32 {
        let value = u32::from_le_bytes(bytes);
        // Two entries of FAT12 share the middle byte.
        let shift = if self == FatType::Fat12 && cluster & 1 == 1 {
            4
        } else {
            0
        };
        (value >> shift) & self.mask()
    }

    /// Interprets the entry of `cluster`: the next cluster, or `None` at the end.
    pub(crate) fn link(self, cluster: u32, value: u32) -> Result<Option<u32>> {
        let bad = self.mask() - 8;
        match value {
            value if value > bad => Ok(None),
            value if value == bad => Err(FatError::BadCluster { cluster }),
            value => Ok(Some(value)),
        }
    }

    const FAT16_MIN_CLUSTERS: u32 = 0x0FF5;
    const FAT32_MIN_CLUSTERS: u32 = 0xFFF5;

    pub(crate) fn from_clusters(total_clusters: u32) -> Self {
        if total_clusters < Self::FAT16_MIN_CLUSTERS {
            FatType::Fat12
        } else if total_clusters < Self::FAT32_MIN_CLUSTERS {
            FatType::Fat16
        } else {
            FatType::Fat32
        }
    }
}

impl fmt::Display for FatType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FatType::Fat12 => write!(f, "FAT12"),
            FatType::Fat16 => write!(f, "FAT16"),
            FatType::Fat32 => write!(f, "FAT32"),
        }
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for FatType {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        // Use the `int_in_range` helper rather than `arbitrary::<usize>() %
        // variants.len()` — the modulo form generates cargo-mutants `% with
        // /` and `% with +` mutants that are extremely awkward to test
        // deterministically (the survivors either match the original by
        // chance, panic via index-out-of-bounds, or are functionally
        // indistinguishable on the inputs the fuzzer actually feeds in).
        match u.int_in_range(0u8..=2u8)? {
            0 => Ok(FatType::Fat12),
            1 => Ok(FatType::Fat16),
            _ => Ok(FatType::Fat32),
        }
    }
}

/// Root structure describing a FAT filesystem.
#[derive(Clone, Debug)]
#[expect(
    clippy::struct_field_names,
    reason = "the fields retain canonical FAT specification names such as fat_type, sectors_per_fat, and fat_start_sector"
)]
pub struct Fat {
    /// The type of FAT filesystem (FAT12, FAT16, or FAT32).
    fat_type: FatType,
    /// The size of a single cluster, in bytes.
    cluster_size: u32,
    /// The size of a single sector, in bytes.
    sector_size: u16,
    /// Size of the filesystem, in bytes.
    size: u64,
    /// Number of sectors per FAT.
    sectors_per_fat: u32,
    /// First sector of the FAT region.
    fat_start_sector: u32,
    /// Number of copies of the table.
    fat_count: u8,
    /// The one copy in use, if the volume does not keep the copies equal.
    active_fat: Option<u8>,
    /// Sector of the `FSInfo` structure (FAT32 only, 0 for none).
    fs_info_sector: u16,
    /// Sector of the copy of the boot sector, or 0.
    backup_boot_sector: u16,
    /// Number of sectors in the root directory (FAT12/16 only, 0 for FAT32).
    root_dir_sectors: u32,
    /// First data sector (where cluster 2 begins).
    first_data_sector: u32,
    /// Total number of data clusters.
    total_clusters: u32,
    /// Root directory cluster (FAT32) or 0 (FAT12/16 uses fixed location).
    root_cluster: u32,
    /// Volume serial number.
    serial_number: u32,
}

/// Compact filesystem geometry needed while reading one file's cluster chain.
///
/// Keeping this snapshot separate from [`Fat`] lets file-value handles own
/// their traversal state without retaining a borrow or copying unrelated
/// volume metadata.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FatFileGeometry {
    kind: FatType,
    cluster_size: u32,
    sector_size: u16,
    table_start_sector: u32,
    data_start_sector: u32,
    cluster_count: u32,
    /// The clusters follow each other, because the table does not have them any more.
    pub(crate) is_contiguous: bool,
}

impl FatFileGeometry {
    fn new(fat: &Fat) -> Self {
        Self {
            kind: fat.fat_type,
            cluster_size: fat.cluster_size,
            sector_size: fat.sector_size,
            table_start_sector: fat.table_start_sector(),
            data_start_sector: fat.first_data_sector,
            cluster_count: fat.total_clusters,
            is_contiguous: false,
        }
    }

    /// Reads the entry of a cluster from the table.
    pub(crate) fn table_value<T: Read + Seek>(
        &self,
        fs: &mut T,
        cluster: u32,
        cache: &mut BlockCache,
    ) -> Result<u32> {
        if cluster < 2 || cluster > self.cluster_count.saturating_add(1) {
            return Err(FatError::InvalidCluster { cluster });
        }
        let (offset, length) = self.kind.entry_position(cluster);
        let start = u64::from(self.table_start_sector) * u64::from(self.sector_size);
        let mut bytes = [0_u8; 4];
        cache.reserve()?;
        cache.read_exact_at(fs, start + offset, &mut bytes[..length])?;
        Ok(self.kind.entry_value(cluster, bytes))
    }
}

impl ClusterChains for FatFileGeometry {
    type Error = FatError;

    fn cluster_size(&self) -> u32 {
        self.cluster_size
    }

    fn table_block(&self) -> usize {
        usize::from(self.sector_size)
    }

    fn cluster_offset(&self, cluster: u32) -> Result<u64> {
        if cluster < 2 || cluster > self.cluster_count.saturating_add(1) {
            return Err(FatError::InvalidCluster { cluster });
        }
        let relative = u64::from(cluster - 2) * u64::from(self.cluster_size);
        Ok(u64::from(self.data_start_sector) * u64::from(self.sector_size) + relative)
    }

    fn next_cluster<T>(
        &self,
        fs: &mut T,
        cluster: u32,
        cache: &mut BlockCache,
    ) -> Result<Option<u32>>
    where
        T: Read + Seek,
    {
        if self.is_contiguous {
            return Ok(Some(cluster + 1));
        }
        let value = self.table_value(fs, cluster, cache)?;
        self.kind.link(cluster, value)
    }

    fn check_index(&self, index: u32) -> Result<()> {
        if index < self.cluster_count {
            Ok(())
        } else {
            Err(FatError::ClusterChainLoop {
                max_clusters: self.cluster_count,
            })
        }
    }
}

impl Fat {
    /// Creates a new [`Fat`] object from a reader and validates its boot sector information.
    ///
    /// The reader must cover the entire FAT partition, not more and not less.
    /// It will be rewound to the beginning before reading anything.
    ///
    /// # Errors
    ///
    /// Returns an error when the boot sector is unreadable, malformed, internally
    /// inconsistent, or identifies a `BitLocker` container.
    pub fn new<T>(fs: &mut T) -> Result<Self>
    where
        T: Read + Seek,
    {
        // Read the boot sector
        fs.rewind()?;
        let mut boot_sector_bytes = [0u8; BOOT_SECTOR_SIZE];
        fs.read_exact(&mut boot_sector_bytes)?;

        // Validate boot signature
        let signature = u16::from_le_bytes([boot_sector_bytes[510], boot_sector_bytes[511]]);
        if signature != BOOT_SIGNATURE {
            return Err(FatError::InvalidBootSignature { actual: signature });
        }

        // Check for BitLocker-encrypted volume (BitLocker-to-Go on removable
        // media uses FAT). Detect before BPB parsing so the error is clear.
        if &boot_sector_bytes[3..11] == b"-FVE-FS-" {
            let mut oem_id = [0u8; 8];
            oem_id.copy_from_slice(&boot_sector_bytes[3..11]);
            return Err(FatError::BitLockerEncrypted { oem_id });
        }

        // Parse the DOS BPB to determine if this is FAT32 or FAT12/16
        let bpb = DosBpb::ref_from_bytes(&boot_sector_bytes[0x0B..0x24])
            .map_err(|_| FatError::BpbParseFailed)?;

        // Validate bytes per sector
        let sector_size = bpb.bytes_per_sector.get();
        if !matches!(sector_size, 512 | 1024 | 2048 | 4096) {
            return Err(FatError::InvalidBytesPerSector {
                actual: sector_size,
            });
        }

        // FAT32 is identified by sectors_per_fat_16 being 0 and root_entry_count being 0
        let is_fat32 = bpb.sectors_per_fat_16.get() == 0 && bpb.root_entry_count.get() == 0;

        if is_fat32 {
            Self::new_fat32(&boot_sector_bytes, bpb, sector_size)
        } else {
            Self::new_fat12_16(&boot_sector_bytes, bpb, sector_size)
        }
    }

    /// Returns the root directory of this FAT volume as a [`FatFile`].
    ///
    /// For FAT12/16, the root directory is at a fixed location.
    /// For FAT32, the root directory starts at `root_cluster`.
    #[must_use]
    pub fn root_directory(&self) -> FatFile<'_> {
        match self.fat_type {
            FatType::Fat12 | FatType::Fat16 => {
                // FAT12/16: root directory has no cluster, it's at a fixed location
                FatFile::new(self, None, true, 0)
            }
            FatType::Fat32 => {
                // FAT32: root directory starts at root_cluster
                FatFile::new(self, Some(self.root_cluster), true, 0)
            }
        }
    }

    /// Returns an iterator over the entries in the root directory.
    ///
    /// This is a convenience method that creates a [`FatDirEntries`] iterator
    /// for the root directory.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let fat = Fat::new(&mut fs)?;
    /// let mut entries = fat.root_dir_entries();
    /// while let Some(entry) = entries.try_next(&mut fs)? {
    ///     println!("Found: {:?}", entry.name);
    /// }
    /// ```
    #[must_use]
    pub fn root_dir_entries(&self) -> FatDirEntries<'_> {
        match self.fat_type {
            FatType::Fat12 | FatType::Fat16 => {
                // FAT12/16: root directory is at a fixed location
                FatDirEntries::new_fixed(self, self.root_dir_offset(), self.root_dir_size())
            }
            FatType::Fat32 => {
                // FAT32: root directory is a cluster chain
                FatDirEntries::new_cluster_chain(self, self.root_cluster)
            }
        }
    }

    /// Validates that `sectors_per_cluster` is a power of 2 (1, 2, 4, 8, 16, 32, 64, 128).
    //
    // The two clauses must reject independently:
    //   `== 0`         catches a zero spc (which is_power_of_two would
    //                  itself reject in principle, but the explicit
    //                  guard makes the intent visible and resilient
    //                  to upstream API drift);
    //   `!is_power_of_two()` catches non-power-of-two values.
    // The `||` cannot collapse to `&&` because a zero spc is not a
    // power of two anyway, so the AND form would never reject when
    // either condition is true alone. The boundary tests in the
    // `tests` module assert both arms by feeding spc=0 and spc=3.
    fn validate_sectors_per_cluster(sectors_per_cluster: u8) -> Result<()> {
        if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
            return Err(FatError::InvalidSectorsPerCluster {
                actual: sectors_per_cluster,
            });
        }
        Ok(())
    }

    /// Parse a FAT32 boot sector
    fn new_fat32(boot_sector_bytes: &[u8], bpb: &DosBpb, sector_size: u16) -> Result<Self> {
        let boot_sector = Fat32BootSector::ref_from_bytes(boot_sector_bytes)
            .map_err(|_| FatError::BootSectorParseFailed)?;
        let ebpb = &boot_sector.ebpb;

        // FAT32 has no fixed root directory
        let mut fat = Self::from_bpb(
            bpb,
            sector_size,
            ebpb.sectors_per_fat_32.get(),
            0,
            ebpb.root_cluster.get(),
            ebpb.volume_serial_number.get(),
        )?;
        // The layout decides, as in Windows and Linux. Tools also make FAT32
        // volumes that are smaller than the specification permits.
        fat.fat_type = FatType::Fat32;
        let flags = ebpb.ext_flags.get();
        let active = flags.to_le_bytes()[0] & 0x0F;
        if flags & 0x80 != 0 && active < bpb.num_fats {
            fat.active_fat = Some(active);
        }
        fat.fs_info_sector = ebpb.fs_info_sector.get();
        fat.backup_boot_sector = ebpb.backup_boot_sector.get();
        Ok(fat)
    }

    /// Parse a FAT12/FAT16 boot sector
    fn new_fat12_16(boot_sector_bytes: &[u8], bpb: &DosBpb, sector_size: u16) -> Result<Self> {
        let boot_sector = Fat16BootSector::ref_from_bytes(boot_sector_bytes)
            .map_err(|_| FatError::BootSectorParseFailed)?;
        let ebpb = &boot_sector.ebpb;

        // FAT12/16 have a fixed root directory of 32-byte entries. They have no root
        // cluster field.
        let root_dir_bytes = u32::from(bpb.root_entry_count.get()) * 32;
        let fat = Self::from_bpb(
            bpb,
            sector_size,
            u32::from(bpb.sectors_per_fat_16.get()),
            root_dir_bytes.div_ceil(u32::from(sector_size)),
            0,
            ebpb.volume_serial_number.get(),
        )?;
        if fat.fat_type == FatType::Fat32 {
            return Err(FatError::InvalidFatType {
                cluster_count: fat.total_clusters,
            });
        }
        Ok(fat)
    }

    /// Calculates the geometry that the FAT types share.
    fn from_bpb(
        bpb: &DosBpb,
        sector_size: u16,
        sectors_per_fat: u32,
        root_dir_sectors: u32,
        root_cluster: u32,
        serial_number: u32,
    ) -> Result<Self> {
        Self::validate_sectors_per_cluster(bpb.sectors_per_cluster)?;

        let sectors_per_cluster = u32::from(bpb.sectors_per_cluster);
        let cluster_size = u32::from(sector_size)
            .checked_mul(sectors_per_cluster)
            .ok_or(FatError::BpbOverflow)?;
        let total_sectors = bpb.total_sectors();

        // Calculate first data sector (use checked arithmetic to reject
        // crafted BPBs whose field products overflow u32).
        let fat_start_sector = u32::from(bpb.reserved_sectors.get());
        let first_data_sector = u32::from(bpb.num_fats)
            .checked_mul(sectors_per_fat)
            .and_then(|fat_area| fat_area.checked_add(fat_start_sector))
            .and_then(|sectors| sectors.checked_add(root_dir_sectors))
            .ok_or(FatError::BpbOverflow)?;

        // The cluster count determines the FAT type.
        let data_sectors = total_sectors.saturating_sub(first_data_sector);
        let total_clusters = data_sectors / sectors_per_cluster;

        Ok(Self {
            fat_type: FatType::from_clusters(total_clusters),
            cluster_size,
            sector_size,
            size: u64::from(total_sectors) * u64::from(sector_size),
            sectors_per_fat,
            fat_start_sector,
            fat_count: bpb.num_fats,
            active_fat: None,
            fs_info_sector: 0,
            backup_boot_sector: 0,
            root_dir_sectors,
            first_data_sector,
            total_clusters,
            root_cluster,
            serial_number,
        })
    }

    /// Returns the type of FAT filesystem (FAT12, FAT16, or FAT32).
    #[must_use]
    pub fn fat_type(&self) -> FatType {
        self.fat_type
    }

    /// Returns the size of a single cluster, in bytes.
    #[must_use]
    pub fn cluster_size(&self) -> u32 {
        self.cluster_size
    }

    /// Returns the size of a single sector, in bytes.
    #[must_use]
    pub fn sector_size(&self) -> u16 {
        self.sector_size
    }

    /// Returns the partition size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns the number of sectors per FAT.
    #[must_use]
    pub fn sectors_per_fat(&self) -> u32 {
        self.sectors_per_fat
    }

    /// Returns the first sector of the FAT region.
    #[must_use]
    pub fn fat_start_sector(&self) -> u32 {
        self.fat_start_sector
    }

    /// Returns the number of copies of the FAT.
    #[must_use]
    pub fn fat_count(&self) -> u8 {
        self.fat_count
    }

    /// Returns the one copy of the FAT in use, if the volume does not keep the
    /// copies equal.
    #[must_use]
    pub fn active_fat(&self) -> Option<u8> {
        self.active_fat
    }

    /// Returns the sector of the `FSInfo` structure, which only FAT32 has.
    #[must_use]
    pub fn fs_info_sector(&self) -> Option<u16> {
        (self.fs_info_sector != 0).then_some(self.fs_info_sector)
    }

    /// Returns the sector of the copy of the boot sector, which only FAT32 has.
    #[must_use]
    pub fn backup_boot_sector(&self) -> Option<u16> {
        let sector = self.backup_boot_sector;
        (sector != 0 && u32::from(sector) < self.fat_start_sector).then_some(sector)
    }

    /// The first sector of the copy to read.
    fn table_start_sector(&self) -> u32 {
        match self.active_fat {
            // `first_data_sector` is beyond all copies, so this fits.
            Some(copy) => self.fat_start_sector + u32::from(copy) * self.sectors_per_fat,
            None => self.fat_start_sector,
        }
    }

    /// The byte offset of the copy of the FAT to read.
    pub(crate) fn table_offset(&self) -> u64 {
        u64::from(self.table_start_sector()) * u64::from(self.sector_size)
    }

    /// The offset and the length of the first copy of the FAT to write, and the number
    /// of copies.
    pub(crate) fn written_tables(&self) -> (u64, u64, u8) {
        let length = u64::from(self.sectors_per_fat) * u64::from(self.sector_size);
        let copies = match self.active_fat {
            Some(_) => 1,
            None => self.fat_count(),
        };
        (self.table_offset(), length, copies)
    }

    /// Returns the number of sectors in the root directory (FAT12/16 only).
    ///
    /// For FAT32, this returns 0 as the root directory is stored in the data region.
    #[must_use]
    pub fn root_dir_sectors(&self) -> u32 {
        self.root_dir_sectors
    }

    /// Returns the first data sector (where cluster 2 begins).
    #[must_use]
    pub fn first_data_sector(&self) -> u32 {
        self.first_data_sector
    }

    /// Returns the total number of data clusters.
    #[must_use]
    pub fn total_clusters(&self) -> u32 {
        self.total_clusters
    }

    pub(crate) fn file_geometry(&self) -> FatFileGeometry {
        FatFileGeometry::new(self)
    }

    /// Returns the root directory cluster number (FAT32 only).
    ///
    /// For FAT12/16, this returns 0 as the root directory is at a fixed location.
    #[must_use]
    pub fn root_cluster(&self) -> u32 {
        self.root_cluster
    }

    /// Returns the 32-bit volume serial number.
    #[must_use]
    pub fn serial_number(&self) -> u32 {
        self.serial_number
    }

    /// Returns the byte offset on disk for the given cluster number.
    ///
    /// Cluster numbers start at 2 (clusters 0 and 1 are reserved).
    ///
    /// # Errors
    ///
    /// Returns an error if `cluster` is less than 2 (reserved cluster numbers)
    /// or exceeds the total number of clusters in the filesystem.
    pub fn cluster_offset(&self, cluster: u32) -> Result<u64> {
        self.file_geometry().cluster_offset(cluster)
    }

    /// Returns the byte offset of the root directory for FAT12/16.
    ///
    /// For FAT32, use `root_cluster()` and `cluster_offset()` instead.
    #[must_use]
    pub fn root_dir_offset(&self) -> u64 {
        // Root directory is located just before the first data sector
        // Use saturating_sub to prevent underflow on corrupted filesystems
        u64::from(self.first_data_sector.saturating_sub(self.root_dir_sectors))
            * u64::from(self.sector_size)
    }

    /// Returns the size of the root directory in bytes for FAT12/16.
    ///
    /// For FAT32, the root directory size is not fixed.
    #[must_use]
    pub fn root_dir_size(&self) -> u32 {
        self.root_dir_sectors * u32::from(self.sector_size)
    }

    /// Reads the next cluster number from the FAT table.
    ///
    /// Returns `Ok(Some(next))` if there is a next cluster in the chain,
    /// `Ok(None)` if this is the end of the chain, or an error if the
    /// cluster is invalid or marked as bad.
    ///
    /// # Errors
    ///
    /// Returns an error if `cluster` is outside the data region, is marked bad,
    /// or if the allocation-table entry cannot be read.
    pub fn next_cluster<T>(&self, fs: &mut T, cluster: u32) -> Result<Option<u32>>
    where
        T: Read + Seek,
    {
        // Validate cluster number: must be >= 2 (0 and 1 are reserved) and
        // <= total_clusters + 1 (since total_clusters counts data clusters starting at 2)
        if cluster < 2 || cluster > self.total_clusters + 1 {
            return Err(FatError::InvalidCluster { cluster });
        }

        let (offset, length) = self.fat_type.entry_position(cluster);
        fs.seek(SeekFrom::Start(self.table_offset() + offset))?;
        let mut bytes = [0_u8; 4];
        fs.read_exact(&mut bytes[..length])?;
        self.fat_type
            .link(cluster, self.fat_type.entry_value(cluster, bytes))
    }

    pub(crate) fn next_cluster_cached<T>(
        &self,
        fs: &mut T,
        cluster: u32,
        cache: &mut BlockCache,
    ) -> Result<Option<u32>>
    where
        T: Read + Seek,
    {
        self.file_geometry().next_cluster(fs, cluster, cache)
    }

    /// Returns the number of free clusters. It reads the whole table.
    ///
    /// # Errors
    ///
    /// Returns an error if the table cannot be read.
    pub fn free_clusters<T>(&self, fs: &mut T) -> Result<u32>
    where
        T: Read + Seek,
    {
        // Two entries of FAT12 share three bytes, so each block holds whole
        // entries of every type.
        const BLOCK: u16 = 24 * 1024;
        let bits = u64::from(self.fat_type.entry_bits());
        // The first two entries do not belong to a cluster.
        let entries = u64::from(self.total_clusters) + 2;
        let mut left = (entries * bits).div_ceil(8);
        let mut entries_left = entries;
        let mut reserved = 2;
        let mut free = 0;
        let mut block = try_zeroed(usize::from(BLOCK))?;

        fs.seek(SeekFrom::Start(self.table_offset()))?;
        while left > 0 {
            let length = u16::try_from(left).map_or(BLOCK, |left| left.min(BLOCK));
            let bytes = &mut block[..usize::from(length)];
            fs.read_exact(bytes)?;
            left -= u64::from(length);

            let mut count = |is_free: bool| {
                if reserved > 0 {
                    reserved -= 1;
                } else if entries_left > 2 {
                    entries_left -= 1;
                    free += u32::from(is_free);
                }
            };
            match self.fat_type {
                FatType::Fat12 => {
                    for pair in bytes.chunks(3) {
                        count(
                            pair[0] == 0
                                && pair.get(1).is_some_and(|byte| byte.trailing_zeros() >= 4),
                        );
                        if let [_, middle, last] = pair {
                            count(middle & 0xF0 == 0 && *last == 0);
                        }
                    }
                }
                FatType::Fat16 => bytes
                    .as_chunks()
                    .0
                    .iter()
                    .for_each(|entry: &[u8; 2]| count(*entry == [0; 2])),
                // The high four bits are reserved.
                FatType::Fat32 => bytes
                    .as_chunks()
                    .0
                    .iter()
                    .for_each(|entry| count(u32::from_le_bytes(*entry).trailing_zeros() >= 28)),
            }
        }
        Ok(free)
    }

    /// Returns the volume name (label) from the root directory, if present.
    ///
    /// The volume name is stored as a directory entry with the `VOLUME_ID` attribute
    /// in the root directory. If no volume name is found, returns `Ok(None)`.
    ///
    /// # Example
    ///
    /// ```ignore
    /// let fat = Fat::new(&mut fs)?;
    /// if let Some(name) = fat.volume_name(&mut fs)? {
    ///     println!("Volume name: {}", name);
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if the root directory or its cluster chain cannot be read.
    pub fn volume_name<T>(&self, fs: &mut T) -> Result<Option<String>>
    where
        T: Read + Seek,
    {
        let mut entries = self.root_dir_entries();

        while let Some(entry) = entries.next(fs) {
            let entry = entry?;
            if entry.is_volume_id() {
                // Extract the 11-byte name field and convert to string
                let name = entry.short_name();

                // Find the end of the label (trim trailing spaces)
                let end = name
                    .iter()
                    .rposition(|&b| b != b' ' && b != 0)
                    .map_or(0, |i| i + 1);

                // Convert to string (volume labels are ASCII in FAT)
                return Ok(Some(try_lossy_string(&name[..end])?));
            }
        }

        Ok(None)
    }

    /// Opens a file or directory at the given path.
    ///
    /// It follows the rules of [`find`](Self::find).
    ///
    /// # Example
    ///
    /// ```ignore
    /// let fat = Fat::new(&mut fs)?;
    /// let file = fat.open(&mut fs, "/Documents/readme.txt")?;
    /// println!("File size: {}", file.file_size());
    /// ```
    ///
    /// # Errors
    ///
    /// See [`find`](Self::find).
    pub fn open<T>(&self, fs: &mut T, path: &str) -> Result<FatFile<'_>>
    where
        T: Read + Seek,
    {
        Ok(match self.find(fs, path)? {
            None => self.root_directory(),
            Some(entry) => FatFile::new(
                self,
                Some(entry.first_cluster()),
                entry.is_directory(),
                entry.file_size(),
            ),
        })
    }

    /// Finds the entry of a path. The root directory has none.
    ///
    /// The path can use either `/` or `\` as separators, and starts at the root
    /// directory. `.` means nothing, and `..` is the directory that the entry of
    /// this name states.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::NotFound`] if the path does not exist,
    /// [`FatError::NotADirectory`] if a file is in the middle of it, and another
    /// error if a directory cannot be read.
    pub fn find<T>(&self, fs: &mut T, path: &str) -> Result<Option<FatDirEntry>>
    where
        T: Read + Seek,
    {
        let mut found: Option<FatDirEntry> = None;
        for name in path.split(['/', '\\']) {
            if name.is_empty() || name == "." {
                continue;
            }
            let mut entries = match &found {
                Some(directory) => self.dir_entries_of(directory)?,
                None => self.root_dir_entries(),
            };
            found = match entries.find_by_name(fs, name).transpose()? {
                // The cluster 0 stands for the root directory.
                Some(entry) if entry.is_directory() && entry.first_cluster() == 0 => None,
                Some(entry) => Some(entry),
                // The root directory has no entry `..`.
                None if name == ".." => None,
                None => return Err(FatError::NotFound),
            };
        }
        Ok(found)
    }

    /// Returns an iterator over the entries of the directory with this entry.
    ///
    /// # Errors
    ///
    /// Returns an error if the entry is not a directory.
    pub fn dir_entries_of(&self, directory: &FatDirEntry) -> Result<FatDirEntries<'_>> {
        match directory.first_cluster() {
            _ if !directory.is_directory() => Err(FatError::NotADirectory),
            0 => Ok(self.root_dir_entries()),
            cluster => Ok(FatDirEntries::new_cluster_chain(self, cluster)),
        }
    }
}

#[cfg(test)]
mod tests;
