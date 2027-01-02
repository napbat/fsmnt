//! FAT12/16/32 adapter over the vendored `fs-fat` parser.
//!
//! [`FatFilesystem`] exposes a raw FAT volume through
//! [`TargetFilesystem`]; [`FatDriver`] registers it for the
//! [`DetectedBootSector::Fat12`] / [`Fat16`](DetectedBootSector::Fat16) /
//! [`Fat32`](DetectedBootSector::Fat32) variants. [`WritableFatFilesystem`] is
//! the same volume over a source that can change.

mod write;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chrono::{DateTime, Utc};
use fs_fat::{Fat, FatAttributes, FatDirEntries, FatDirEntry, FatError, FatFileValue, FatTime};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{FilesystemDriver, FilesystemOpenOptions};
use fsmnt_parser_core::io::{Read, ReadAt, ReadCursor, Seek, WriteAt};
use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_parser_core::memory::try_push;
use fsmnt_vfs::{
    DeletedFile, FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, Progress, TargetFilesystem,
    relative_path,
};
use tracing::debug;

use crate::adapter::{
    AtPath, Format, FormatFilesystem, NodeKind, deleted_files, fat_error, open_writable,
    root_metadata,
};
use crate::boot_backup;
use crate::identity;

pub use write::WritableFatFilesystem;

fat_error!(FatError);

/// Convert a [`FatTime`] to `DateTime<Utc>`, mapping the "not recorded"
/// encoding to `None`.
///
/// A zero packed date decodes to month 0 / day 0, which is not a real
/// date; FAT writers use it for fields they do not record (most often the
/// access date, and the creation time on older implementations). Without
/// this guard the conversion silently falls back to the FAT epoch,
/// 1980-01-01, and an unset field would be reported as a real timestamp.
fn fat_time_to_datetime(ft: FatTime) -> Option<DateTime<Utc>> {
    if ft.raw_date() == 0 {
        return None;
    }
    Some(DateTime::<Utc>::from(ft))
}

/// Build [`FsMetadata`] from one directory entry.
fn metadata_of(entry: &FatDirEntry) -> FsMetadata {
    let attributes = entry.attributes();
    let is_dir = entry.is_directory();
    FsMetadata {
        size: if is_dir {
            0
        } else {
            u64::from(entry.file_size())
        },
        allocated: None,
        is_dir,
        is_symlink: false,
        created: fat_time_to_datetime(entry.creation_time()),
        modified: fat_time_to_datetime(entry.modification_time()),
        accessed: fat_time_to_datetime(entry.access_date()),
        readonly: attributes.contains(FatAttributes::READ_ONLY),
        hidden: attributes.contains(FatAttributes::HIDDEN),
        system: attributes.contains(FatAttributes::SYSTEM),
    }
}

/// Read all entries of a directory.
fn list<T: Read + Seek>(
    mut entries: FatDirEntries<'_>,
    reader: &mut T,
) -> Result<Vec<FsEntry>, FatError> {
    let mut listing = Vec::new();
    while let Some(entry) = entries.try_next(reader)? {
        // `.`/`..` are real on-disk entries in FAT, and the volume
        // label is filesystem metadata rather than a child.
        if entry.is_dot_or_dotdot() || entry.is_volume_id() {
            continue;
        }

        let first_cluster = entry.first_cluster();
        let found = FsEntry {
            name: entry.name()?,
            flags: FsEntryFlags::empty(),
            // Cluster 0 means "no allocation yet" (an empty file), so
            // it identifies nothing.
            file_id: (first_cluster != 0).then(|| u64::from(first_cluster)),
            metadata: metadata_of(&entry),
        };
        try_push(&mut listing, found)?;
    }
    Ok(listing)
}

/// The FAT part of a [`FatFilesystem`].
pub struct FatFormat<T> {
    reader: T,
    fat: Fat,
}

impl<T> fmt::Debug for FatFormat<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FatFormat")
            .field("size", &self.fat.size())
            .finish_non_exhaustive()
    }
}

/// A raw FAT12/16/32 volume exposed as a [`TargetFilesystem`].
pub type FatFilesystem<T> = FormatFilesystem<FatFormat<T>>;

impl<T: ReadAt> FormatFilesystem<FatFormat<T>> {
    /// Open a FAT volume from `reader` (offset 0 = start of the volume).
    ///
    /// # Errors
    ///
    /// Returns an error if the BPB cannot be parsed as FAT12, FAT16 or
    /// FAT32.
    pub fn new(reader: T) -> FsResult<Self> {
        let fat = Fat::new(&mut ReadCursor::new(&reader)).at("/")?;
        debug!(
            fat_type = ?fat.fat_type(),
            cluster_size = fat.cluster_size(),
            sector_size = fat.sector_size(),
            total_clusters = fat.total_clusters(),
            size_bytes = fat.size(),
            "opened a FAT volume"
        );
        Self::from_format(FatFormat { reader, fat })
    }

    /// The underlying parser handle, for callers that need FAT-specific
    /// details the [`TargetFilesystem`] interface does not expose.
    #[must_use]
    pub fn fat(&self) -> &Fat {
        &self.format.fat
    }
}

/// The root directory has no entry.
impl<T: ReadAt> Format for FatFormat<T> {
    type Node = Option<FatDirEntry>;
    type Stream = FatFileValue;
    type Error = FatError;

    fn resolve(&self, path: &str) -> FsResult<Self::Node> {
        let mut reader = ReadCursor::new(&self.reader);
        self.fat.find(&mut reader, relative_path(path)).at(path)
    }

    fn kind(&self, node: &Self::Node, _path: &str) -> FsResult<NodeKind> {
        let is_directory = node.as_ref().is_none_or(FatDirEntry::is_directory);
        Ok(NodeKind::directory_or_file(is_directory))
    }

    fn metadata(&self, node: &Self::Node, _path: &str) -> FsResult<FsMetadata> {
        Ok(node.as_ref().map_or_else(root_metadata, metadata_of))
    }

    fn list(&self, node: &Self::Node, path: &str) -> FsResult<Vec<FsEntry>> {
        let entries = match node {
            None => self.fat.root_dir_entries(),
            Some(entry) => self.fat.dir_entries_of(entry).at(path)?,
        };
        list(entries, &mut ReadCursor::new(&self.reader)).at(path)
    }

    fn open_stream(&self, node: &Self::Node, path: &str) -> FsResult<FatFileValue> {
        let entry = node
            .as_ref()
            .filter(|entry| !entry.is_directory())
            .ok_or_else(|| FsError::with_path(FsError::NotAFile, path))?;
        let first = Some(entry.first_cluster());
        let size = u64::from(entry.file_size());
        Ok(FatFileValue::new(&self.fat, first, size))
    }

    fn length(node: &Self::Node, _stream: &FatFileValue) -> u64 {
        node.as_ref()
            .map_or(0, |entry| u64::from(entry.file_size()))
    }

    fn read_at(
        &self,
        _node: &Self::Node,
        stream: &FatFileValue,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, FatError> {
        stream.read_at(&mut ReadCursor::new(&self.reader), offset, buffer)
    }

    fn deleted_files(&self, progress: &mut dyn Progress) -> FsResult<Vec<DeletedFile>> {
        let mut reader = ReadCursor::new(&self.reader);
        let found = self.fat.deleted_files(&mut reader, progress).at("/")?;
        Ok(deleted_files(found, |times| {
            fat_time_to_datetime(times.modified)
        })?)
    }

    fn open_deleted(&self, file: &DeletedFile) -> FsResult<(Self::Node, Self::Stream)> {
        let mut reader = ReadCursor::new(&self.reader);
        let opened = self.fat.open_deleted(&mut reader, file.id);
        let (entry, stream) = opened.at(&file.path)?;
        // Another entry can be there after a change of the volume.
        if u64::from(entry.file_size()) != file.size {
            return Err(FsError::with_path(FsError::NotFound, &file.path));
        }
        Ok((Some(entry), stream))
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.fat.size())
    }

    fn free_space(&self) -> Option<u64> {
        let clusters = self
            .fat
            .free_clusters(&mut ReadCursor::new(&self.reader))
            .ok()?;
        Some(u64::from(clusters) * u64::from(self.fat.cluster_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::fat_serial(self.fat.serial_number()).ok()
    }
}

/// [`FilesystemDriver`] for FAT12, FAT16 and FAT32 volumes.
#[derive(Debug)]
pub struct FatDriver;

impl FilesystemDriver for FatDriver {
    fn name(&self) -> &'static str {
        "fat"
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        matches!(
            detected,
            DetectedBootSector::Fat12 | DetectedBootSector::Fat16 | DetectedBootSector::Fat32
        )
    }

    /// Opens the volume normally when sector 0 is a healthy boot sector, and
    /// through the format's backup boot region when it is not (see
    /// `boot_backup`); the fallback is reported through
    /// [`TargetFilesystem::notices`].
    fn open(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        let (reader, notice) = boot_backup::repair(reader, boot_backup::Family::Fat)?;
        let mut fs = FatFilesystem::new(reader)?;
        if let Some(notice) = notice {
            fs.add_notice(&notice)?;
        }
        fs.boxed()
    }

    /// A volume with a damaged boot sector only opens for reads, because a
    /// checker must repair it first.
    fn open_writable(
        &self,
        device: Box<dyn WriteAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        open_writable::<FatFormat<_>>(self.name(), boot_backup::Family::Fat, device, options)
    }
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use super::*;
    use crate::adapter::FormatError;
    use fsmnt_testkit::CountingReader;
    use fsmnt_testkit::fat::{THREE_CLUSTER_FILE_PATH, three_cluster_fat16_image};

    #[test]
    fn unrecorded_timestamp_is_treated_as_unset() {
        // A zero packed date is month 0 / day 0 — "not recorded".
        assert!(fat_time_to_datetime(FatTime::new(0, 0, 0)).is_none());
        assert!(fat_time_to_datetime(FatTime::from_date(0)).is_none());
    }

    #[test]
    fn fat_epoch_timestamp_is_kept() {
        // 1980-01-01 is a genuine date (packed 0x0021), unlike a zero date.
        let dt = fat_time_to_datetime(FatTime::new(0x0021, 0, 0)).expect("real date");
        assert_eq!(dt.to_string(), "1980-01-01 00:00:00 UTC");
    }

    #[test]
    fn a_handle_reads_the_table_one_time() {
        let (image, payload) = three_cluster_fat16_image();
        let fs = FatFilesystem::new(CountingReader::new(image)).expect("a FAT16 volume");
        let file = fs.open(THREE_CLUSTER_FILE_PATH).expect("open");
        let file = file.into_file().expect("a file");

        let mut content = [0_u8; 20];
        fs.read_open_file(&file, 500, &mut content).expect("read");
        assert_eq!(content, payload[500..520]);

        fs.format.reader.reset_stats();
        let mut later = [0_u8; 40];
        fs.read_open_file(&file, 1_000, &mut later).expect("read");
        assert_eq!(later, payload[1_000..1_040]);
        let stats = fs.format.reader.stats();
        assert_eq!(stats.read_calls(), 1, "the clusters follow each other");
        assert_eq!(stats.bytes_read(), 40, "the sector of the FAT is cached");
        assert_eq!(fs.read(THREE_CLUSTER_FILE_PATH).expect("read"), payload);
    }

    #[test]
    fn error_mapping_preserves_semantic_variants() {
        assert!(matches!(FatError::NotFound.at("/a"), FsError::NotFound(p) if p == "/a"));
        assert!(matches!(
            FatError::NotADirectory.at("/a"),
            FsError::NotADirectory(_)
        ));
        assert!(matches!(
            FatError::IsADirectory.at("/a"),
            FsError::NotAFile(_)
        ));
        assert!(matches!(FatError::DiskFull.at("/a"), FsError::NoSpace));
        let FsError::Format(error) = FatError::InvalidTime.at("/a") else {
            panic!("the error of the parser must stay");
        };
        assert!(matches!(error.downcast_ref(), Some(FatError::InvalidTime)));
    }
}
