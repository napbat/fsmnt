use alloc::vec::Vec;

use crate::attribute::NtfsAttributeType;
use crate::boot_sector::{BootSector, BootSectorExt};
use crate::cluster::bitmap::NtfsClusterBitmap;
use crate::data_run_map::DataRunMap;
use crate::error::{NtfsError, Result};
use crate::file::{KnownNtfsFileRecordNumber, NtfsFile};
use crate::io::{Read, Seek, SeekFrom};
use crate::metafiles::NtfsAttrDef;
use crate::metafiles::NtfsBadClusters;
use crate::mft::{self, NtfsMftEntries};
use crate::structured_values::{NtfsVolumeInformation, NtfsVolumeName};
use crate::types::NtfsPosition;
use crate::upcase_table::UpcaseTable;
use fsmnt_parser_core::boot_sector::BOOT_SECTOR_SIZE;
use fsmnt_parser_core::io::FsReadSeek;
use zerocopy::FromBytes;

/// Root structure describing an NTFS filesystem.
///
/// Many threads can use one [`Ntfs`] at the same time. Each call gets a reader of
/// its own, for example a [`ReadCursor`](crate::io::ReadCursor) over a shared
/// source.
#[derive(Debug)]
pub struct Ntfs {
    /// The size of a single cluster, in bytes. This is usually 4096.
    cluster_size: u32,
    /// The size of a single sector, in bytes. This is usually 512.
    sector_size: u16,
    /// Size of the filesystem, in bytes.
    size: u64,
    /// Absolute position of the Master File Table (MFT), in bytes.
    mft_position: NtfsPosition,
    /// Absolute position of the MFT Mirror ($`MFTMirr`), in bytes.
    mft_mirror_position: NtfsPosition,
    /// Size of a single File Record, in bytes.
    file_record_size: u32,
    /// Serial number of the NTFS volume.
    serial_number: u64,
    /// Where the File Records are, if the Master File Table has an Attribute List.
    /// Otherwise, its first record tells it.
    mft_map: Option<DataRunMap>,
    /// Table of Unicode uppercase characters (only required for case-insensitive comparisons).
    upcase_table: Option<UpcaseTable>,
}

impl Ntfs {
    /// Creates a new [`Ntfs`] object from a reader and validates its boot sector information.
    ///
    /// The reader must cover the entire NTFS partition, not more and not less.
    /// It will be rewinded to the beginning before reading anything.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn new<T>(fs: &mut T) -> Result<Self>
    where
        T: Read + Seek,
    {
        // Read and validate the boot sector.
        fs.rewind()?;
        let mut boot_sector_bytes = [0u8; BOOT_SECTOR_SIZE];
        fs.read_exact(&mut boot_sector_bytes)?;
        let boot_sector = BootSector::ref_from_bytes(&boot_sector_bytes).map_err(|_| {
            NtfsError::BufferTooSmall {
                expected: BOOT_SECTOR_SIZE,
                actual: boot_sector_bytes.len(),
            }
        })?;
        boot_sector.validate()?;

        let cluster_size = boot_sector.cluster_size()?;
        let sector_size = boot_sector.sector_size()?;
        let total_sectors = boot_sector.total_sectors();
        let size = total_sectors
            .checked_mul(u64::from(sector_size))
            .ok_or(NtfsError::TotalSectorsTooBig { total_sectors })?;
        let mft_position = NtfsPosition::none();
        let mft_mirror_position = NtfsPosition::none();
        let file_record_size = boot_sector.file_record_size()?;
        let serial_number = boot_sector.serial_number();
        let upcase_table = None;

        let mut ntfs = Self {
            cluster_size,
            sector_size,
            size,
            mft_position,
            mft_mirror_position,
            file_record_size,
            serial_number,
            mft_map: None,
            upcase_table,
        };
        ntfs.mft_position = boot_sector.mft_lcn()?.position(&ntfs)?;
        ntfs.mft_mirror_position = boot_sector.mft_mirr_lcn()?.position(&ntfs)?;
        ntfs.mft_map = mft::load_table(&ntfs, fs)?;

        Ok(ntfs)
    }

    /// Returns the size of a single cluster, in bytes.
    #[must_use]
    pub fn cluster_size(&self) -> u32 {
        self.cluster_size
    }

    /// Returns the [`NtfsFile`] for the given NTFS File Record Number.
    ///
    /// The first few NTFS files have fixed indexes and contain filesystem
    /// management information (see the [`KnownNtfsFileRecordNumber`] enum).
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn file<'n, T>(&'n self, fs: &mut T, file_record_number: u64) -> Result<NtfsFile<'n>>
    where
        T: Read + Seek,
    {
        let offset = file_record_number
            .checked_mul(u64::from(self.file_record_size))
            .ok_or(NtfsError::InvalidFileRecordNumber { file_record_number })?;

        let invalid = || NtfsError::InvalidFileRecordNumber { file_record_number };
        let mut buffer = Vec::new();
        if let Some(map) = &self.mft_map {
            let (position, _) = map.resolve_position(offset).ok_or_else(invalid)?;
            let position = position.value().ok_or_else(invalid)?;
            return NtfsFile::read(self, fs, position, file_record_number, &mut buffer);
        }

        // The MFT may be split into multiple data runs, referenced by its $DATA attribute.
        // We therefore read it just like any other non-resident attribute value.
        let mft_position = self.mft_position.value().ok_or(NtfsError::InvalidMftLcn)?;
        let mft = NtfsFile::read(self, fs, mft_position, 0, &mut buffer)?;
        let position = {
            let mft_data_attribute =
                mft.find_resident_attribute(NtfsAttributeType::Data, None, None)?;
            let mut mft_data_value = mft_data_attribute.non_resident_value()?;
            mft_data_value.seek(fs, SeekFrom::Start(offset))?;
            mft_data_value.data_position()
        };
        let position = position.value().ok_or_else(invalid)?;

        buffer = mft.into_buffer();
        NtfsFile::read(self, fs, position, file_record_number, &mut buffer)
    }

    /// See [`mft::load_table`].
    pub(crate) fn mft_map(&self) -> Option<&DataRunMap> {
        self.mft_map.as_ref()
    }

    /// Returns the size of a File Record of this NTFS filesystem, in bytes.
    #[must_use]
    pub fn file_record_size(&self) -> u32 {
        self.file_record_size
    }

    /// Returns a sequential iterator over all MFT file records.
    ///
    /// This is much more efficient than calling [`Ntfs::file`] in a loop,
    /// because it opens the MFT `$DATA` attribute only once and caches its
    /// physical layout.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn mft_entries<T>(&self, fs: &mut T) -> Result<NtfsMftEntries>
    where
        T: Read + Seek,
    {
        NtfsMftEntries::new(self, fs)
    }

    /// Loads the attribute definition table (`$AttrDef`, MFT entry 4).
    ///
    /// Returns an [`NtfsAttrDef`] that can be queried for attribute type
    /// metadata such as human-readable names, flags, and size constraints.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn attr_def<T: Read + Seek>(&self, fs: &mut T) -> Result<NtfsAttrDef> {
        NtfsAttrDef::load(self, fs)
    }

    /// Loads the bad cluster list (`$BadClus`, MFT entry 8).
    ///
    /// Returns an [`NtfsBadClusters`] that can report whether the volume
    /// has any bad clusters and enumerate their locations.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn bad_clusters<T: Read + Seek>(&self, fs: &mut T) -> Result<NtfsBadClusters> {
        NtfsBadClusters::load(self, fs)
    }

    /// Create a scanner for deleted (not-in-use) MFT records.
    ///
    /// Loads the cluster bitmap and MFT entry iterator, then yields
    /// deleted files one at a time via [`NtfsDeletedFileScanner::next`](crate::NtfsDeletedFileScanner::next).
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn deleted_files<T: Read + Seek>(
        &self,
        fs: &mut T,
    ) -> Result<crate::deleted_files::NtfsDeletedFileScanner> {
        crate::deleted_files::NtfsDeletedFileScanner::new(self, fs)
    }

    /// Loads and parses the `$LogFile` (MFT entry 2).
    ///
    /// Returns an [`NtfsLogFile`](crate::NtfsLogFile) containing all parsed log records,
    /// restart information, and the open attribute table.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn logfile<T: Read + Seek>(&self, fs: &mut T) -> Result<crate::logfile::NtfsLogFile> {
        crate::logfile::NtfsLogFile::load(self, fs)
    }

    /// Loads the cluster allocation bitmap (`$Bitmap`, MFT entry 6).
    ///
    /// Returns an [`NtfsClusterBitmap`] that can be used to query whether
    /// individual clusters are allocated or free.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn cluster_bitmap<T: Read + Seek>(&self, fs: &mut T) -> Result<NtfsClusterBitmap> {
        NtfsClusterBitmap::load(self, fs)
    }

    /// Creates a signature-based carver for unallocated clusters.
    ///
    /// Returns an [`NtfsClusterCarver`](crate::NtfsClusterCarver) that scans clusters the `$Bitmap`
    /// reports as free for known file signatures, recovering content
    /// even when the originating MFT records have been reused.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn carve_unallocated<T: Read + Seek>(
        &self,
        fs: &mut T,
    ) -> Result<crate::cluster::carving::NtfsClusterCarver> {
        crate::cluster::carving::NtfsClusterCarver::new(self, fs)
    }

    /// Builds an [`NtfsParentMap`](crate::NtfsParentMap) by scanning the entire MFT.
    ///
    /// This is a convenience wrapper around [`NtfsParentMap::build`](crate::NtfsParentMap::build).
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn build_parent_map<T: Read + Seek>(
        &self,
        fs: &mut T,
    ) -> Result<crate::parent_map::NtfsParentMap> {
        crate::parent_map::NtfsParentMap::build(self, fs)
    }

    /// Returns the absolute byte position of the Master File Table (MFT).
    ///
    /// This [`NtfsPosition`] is guaranteed to be nonzero.
    #[must_use]
    pub fn mft_position(&self) -> NtfsPosition {
        self.mft_position
    }

    /// Returns the absolute byte position of the MFT Mirror ($`MFTMirr`).
    ///
    /// This [`NtfsPosition`] is guaranteed to be nonzero.
    #[must_use]
    pub fn mft_mirror_position(&self) -> NtfsPosition {
        self.mft_mirror_position
    }

    /// Validates the MFT Mirror ($`MFTMirr`) against the primary MFT.
    ///
    /// Compares records 0-3 byte-for-byte (post-fixup) and returns
    /// per-record match/mismatch status.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn mft_mirr_validation<T>(
        &self,
        fs: &mut T,
    ) -> Result<crate::analysis::NtfsMftMirrValidation>
    where
        T: Read + Seek,
    {
        crate::analysis::validate_mft_mirror(self, fs)
    }

    /// Reads the $`UpCase` file from the filesystem and stores it in this [`Ntfs`] object.
    ///
    /// This function only needs to be called if case-insensitive comparisons are later performed
    /// (i.e. finding files).
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn read_upcase_table<T>(&mut self, fs: &mut T) -> Result<()>
    where
        T: Read + Seek,
    {
        let upcase_table = UpcaseTable::read(self, fs)?;
        self.upcase_table = Some(upcase_table);
        Ok(())
    }

    /// Returns the root directory of this NTFS volume as an [`NtfsFile`].
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn root_directory<'n, T>(&'n self, fs: &mut T) -> Result<NtfsFile<'n>>
    where
        T: Read + Seek,
    {
        self.file(fs, KnownNtfsFileRecordNumber::RootDirectory.as_u64())
    }

    /// Returns the size of a single sector in bytes.
    #[must_use]
    pub fn sector_size(&self) -> u16 {
        self.sector_size
    }

    /// Returns the 64-bit serial number of this NTFS volume.
    #[must_use]
    pub fn serial_number(&self) -> u64 {
        self.serial_number
    }

    /// Returns the partition size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Returns the stored [`UpcaseTable`].
    ///
    /// # Panics
    ///
    /// Panics if [`read_upcase_table`][Ntfs::read_upcase_table] had not been called.
    pub(crate) fn upcase_table(&self) -> &UpcaseTable {
        self.upcase_table
            .as_ref()
            .expect("You need to call read_upcase_table first")
    }

    /// Builds an [`Ntfs`] with a caller-supplied [`UpcaseTable`] and
    /// otherwise default 512-byte cluster geometry, for unit tests that
    /// need case-insensitive comparison without a real `$UpCase` file.
    #[cfg(test)]
    pub(crate) fn with_upcase_table_for_test(upcase_table: UpcaseTable) -> Self {
        Self {
            cluster_size: 512,
            sector_size: 512,
            size: 0,
            mft_position: NtfsPosition::none(),
            mft_mirror_position: NtfsPosition::none(),
            file_record_size: 1024,
            serial_number: 0,
            mft_map: None,
            upcase_table: Some(upcase_table),
        }
    }

    /// Returns an [`NtfsVolumeInformation`] containing general information about
    /// the volume, like the NTFS version.
    ///
    /// # Errors
    ///
    /// Returns an error if required NTFS metadata is malformed or cannot be read from the underlying stream.
    pub fn volume_info<T>(&self, fs: &mut T) -> Result<NtfsVolumeInformation>
    where
        T: Read + Seek,
    {
        let volume_file = self.file(fs, KnownNtfsFileRecordNumber::Volume.as_u64())?;
        volume_file.find_resident_attribute_structured_value::<NtfsVolumeInformation>(None)
    }

    /// Returns an [`NtfsVolumeName`] to read the volume name (also called volume label)
    /// of this NTFS volume.
    ///
    /// Note that a volume may also have no label, which is why the return value is further
    /// encapsulated in an `Option`.
    pub fn volume_name<T>(&self, fs: &mut T) -> Option<Result<NtfsVolumeName>>
    where
        T: Read + Seek,
    {
        let volume_file = iter_try!(self.file(fs, KnownNtfsFileRecordNumber::Volume.as_u64()));

        match volume_file.find_resident_attribute_structured_value::<NtfsVolumeName>(None) {
            Ok(volume_name) => Some(Ok(volume_name)),
            Err(NtfsError::AttributeNotFound { .. }) => None,
            Err(e) => Some(Err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::synthetic::Geometry;

    #[test]
    fn test_basics() {
        let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
            return;
        };
        let ntfs = Ntfs::new(&mut testfs1).unwrap();
        assert_eq!(ntfs.cluster_size(), 512);
        assert_eq!(ntfs.sector_size(), 512);
        // 8MB filesystem: 8388608 bytes total, 8388096 bytes usable (minus boot sector backup)
        assert_eq!(ntfs.size(), 8_388_096);
    }

    #[test]
    fn test_volume_info() {
        let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
            return;
        };
        let ntfs = Ntfs::new(&mut testfs1).unwrap();
        let volume_info = ntfs.volume_info(&mut testfs1).unwrap();
        assert_eq!(volume_info.major_version(), 3);
        assert_eq!(volume_info.minor_version(), 1);
    }

    #[test]
    fn test_volume_name() {
        let Some(mut testfs1) = crate::helpers::tests::testfs1() else {
            return;
        };
        let ntfs = Ntfs::new(&mut testfs1).unwrap();
        let volume_name = ntfs.volume_name(&mut testfs1).unwrap().unwrap();
        assert_eq!(volume_name.name_length(), 14);
        assert_eq!(volume_name.name(), "mylabel");
    }

    /// Builds a minimal but valid 512-byte NTFS boot sector with explicit,
    /// distinct geometry so each accessor returns an unmistakable value.
    fn build_ntfs_fs() -> fsmnt_testkit::Cursor<[u8; 512]> {
        let geometry = Geometry {
            sectors_per_cluster: 2,
            total_sectors: 2048,
            mft_lcn: 4,
            mft_mirror_lcn: 8,
            serial_number: 0x0123_4567_89AB_CDEF,
        };
        fsmnt_testkit::Cursor::new(geometry.boot_sector())
    }

    #[test]
    fn synthetic_boot_sector_geometry() {
        let mut fs = build_ntfs_fs();
        let ntfs = Ntfs::new(&mut fs).unwrap();

        // cluster_size = sector_size * sectors_per_cluster = 512 * 2.
        assert_eq!(ntfs.cluster_size(), 1024);
        // sector_size from the BPB.
        assert_eq!(ntfs.sector_size(), 512);
        // file_record_size = 2^10 from clusters_per_mft_record = -10.
        assert_eq!(ntfs.file_record_size(), 1024);
        // size = total_sectors * sector_size = 2048 * 512.
        assert_eq!(ntfs.size(), 1_048_576);
        // serial number verbatim from offset 0x48.
        assert_eq!(ntfs.serial_number(), 0x0123_4567_89AB_CDEF);
        // MFT position = mft_lcn * cluster_size = 4 * 1024.
        assert_eq!(ntfs.mft_position().value().unwrap().get(), 4 * 1024);
    }
}
