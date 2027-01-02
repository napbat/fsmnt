//! `exFAT` adapter over the vendored `fs-exfat` parser.
//!
//! [`ExFatFilesystem`] exposes a raw `exFAT` volume through
//! [`TargetFilesystem`]; [`ExFatDriver`] registers it for
//! [`DetectedBootSector::ExFat`]. [`WritableExFatFilesystem`] is the same volume
//! over a source that can change.
//!
//! The up-case table and allocation bitmap are loaded at open time: the
//! former is required for `exFAT`'s case-insensitive name lookups, the
//! latter backs [`free_space`](TargetFilesystem::free_space).

mod write;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chrono::{DateTime, Utc};
use fs_exfat::{
    ExFat, ExFatDirEntries, ExFatDirItem, ExFatEntrySet, ExFatError, ExFatFile,
    ExFatFileAttributes, ExFatTimestamp,
};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::{FilesystemDriver, FilesystemOpenOptions};
use fsmnt_parser_core::io::{Read, ReadAt, ReadCursor, Seek, WriteAt};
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

pub use write::WritableExFatFilesystem;

fat_error!(ExFatError);

/// Convert an [`ExFatTimestamp`] to UTC.
///
/// Returns `None` for the all-zero timestamp, whose month and day of 0 are
/// not a representable date — `exFAT`'s "not set" encoding.
fn ts_to_utc(ts: ExFatTimestamp) -> Option<DateTime<Utc>> {
    ts.to_chrono().map(|dt| dt.with_timezone(&Utc))
}

/// Build [`FsMetadata`] from an entry set.
fn metadata_of(entry: &ExFatEntrySet, cluster_size: u32) -> FsMetadata {
    let attributes = entry.file_attributes();
    let is_dir = entry.is_directory();
    FsMetadata {
        // A directory's data_length covers its dirent blocks, which is not
        // a meaningful file size; report 0 as the other adapters do.
        size: if is_dir { 0 } else { entry.data_length() },
        // Cluster 0 means that the entry has no clusters.
        allocated: if entry.first_cluster() == 0 {
            Some(0)
        } else {
            entry
                .data_length()
                .checked_next_multiple_of(u64::from(cluster_size))
        },
        is_dir,
        is_symlink: false,
        created: ts_to_utc(entry.create_timestamp()),
        modified: ts_to_utc(entry.modify_timestamp()),
        accessed: ts_to_utc(entry.access_timestamp()),
        readonly: attributes.contains(ExFatFileAttributes::READ_ONLY),
        hidden: attributes.contains(ExFatFileAttributes::HIDDEN),
        system: attributes.contains(ExFatFileAttributes::SYSTEM),
    }
}

/// The `exFAT` part of an [`ExFatFilesystem`].
pub struct ExFatFormat<T> {
    reader: T,
    exfat: ExFat,
}

impl<T> fmt::Debug for ExFatFormat<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExFatFormat")
            .field("cluster_count", &self.exfat.cluster_count())
            .finish_non_exhaustive()
    }
}

/// A raw `exFAT` volume exposed as a [`TargetFilesystem`].
pub type ExFatFilesystem<T> = FormatFilesystem<ExFatFormat<T>>;

impl<T: ReadAt> FormatFilesystem<ExFatFormat<T>> {
    /// Open an `exFAT` volume from `reader` (offset 0 = start of the
    /// volume).
    ///
    /// # Errors
    ///
    /// Returns an error if the boot sector is not a valid `exFAT` VBR, or
    /// if the allocation bitmap / up-case table cannot be loaded from the
    /// root directory.
    pub fn new(reader: T) -> FsResult<Self> {
        let mut cursor = ReadCursor::new(&reader);
        let mut exfat = ExFat::new(&mut cursor).at("/")?;
        // Path lookups are case-insensitive through the up-case table, and
        // free_space() needs the bitmap; both are loaded together.
        exfat.load_metadata(&mut cursor).at("/")?;
        debug!(
            cluster_size = exfat.cluster_size(),
            sector_size = exfat.bytes_per_sector(),
            cluster_count = exfat.cluster_count(),
            root_cluster = exfat.root_directory_cluster(),
            boot_checksum_valid = exfat.boot_checksum_valid(),
            "opened an exFAT volume"
        );
        Self::from_format(ExFatFormat { reader, exfat })
    }

    /// The underlying parser handle, for callers that need `exFAT`-specific
    /// details the [`TargetFilesystem`] interface does not expose.
    #[must_use]
    pub fn exfat(&self) -> &ExFat {
        &self.format.exfat
    }
}

/// Read all entries of a directory.
fn list<T: Read + Seek>(
    mut items: ExFatDirEntries<'_>,
    reader: &mut T,
    cluster_size: u32,
) -> Result<Vec<FsEntry>, ExFatError> {
    let mut entries = Vec::new();
    while let Some(item) = items.next(reader) {
        // Volume labels, benign and deleted entries are filtered by the
        // iterator's default options; only file entry sets arrive here.
        let ExFatDirItem::FileEntry(entry) = item? else {
            continue;
        };
        let first_cluster = entry.first_cluster();
        let found = FsEntry {
            name: entry.name_string()?,
            flags: FsEntryFlags::empty(),
            // Cluster 0 means "no allocation yet" (an empty file), so
            // it identifies nothing.
            file_id: (first_cluster != 0).then(|| u64::from(first_cluster)),
            metadata: metadata_of(&entry, cluster_size),
        };
        try_push(&mut entries, found)?;
    }
    Ok(entries)
}

/// The root directory has no entry set.
impl<T: ReadAt> Format for ExFatFormat<T> {
    type Node = Option<ExFatEntrySet>;
    type Stream = ExFatFile;
    type Error = ExFatError;

    fn resolve(&self, path: &str) -> FsResult<Self::Node> {
        let relative = relative_path(path);
        if relative.is_empty() {
            return Ok(None);
        }
        let mut reader = ReadCursor::new(&self.reader);
        self.exfat.open(&mut reader, relative).map(Some).at(path)
    }

    fn kind(&self, node: &Self::Node, _path: &str) -> FsResult<NodeKind> {
        let is_directory = node.as_ref().is_none_or(ExFatEntrySet::is_directory);
        Ok(NodeKind::directory_or_file(is_directory))
    }

    fn metadata(&self, node: &Self::Node, _path: &str) -> FsResult<FsMetadata> {
        Ok(node.as_ref().map_or_else(root_metadata, |entry| {
            metadata_of(entry, self.exfat.cluster_size())
        }))
    }

    fn list(&self, node: &Self::Node, path: &str) -> FsResult<Vec<FsEntry>> {
        let entries = match node {
            None => self.exfat.root_dir_entries(),
            Some(entry) if entry.is_directory() => self.exfat.dir_entries_of(entry),
            Some(_) => return Err(FsError::with_path(FsError::NotADirectory, path)),
        };
        let mut reader = ReadCursor::new(&self.reader);
        list(entries, &mut reader, self.exfat.cluster_size()).at(path)
    }

    fn open_stream(&self, node: &Self::Node, path: &str) -> FsResult<ExFatFile> {
        let entry = node
            .as_ref()
            .filter(|entry| !entry.is_directory())
            .ok_or_else(|| FsError::with_path(FsError::NotAFile, path))?;
        ExFatFile::from_entry(&self.exfat, &mut ReadCursor::new(&self.reader), entry).at(path)
    }

    fn length(node: &Self::Node, _stream: &ExFatFile) -> u64 {
        node.as_ref().map_or(0, ExFatEntrySet::data_length)
    }

    fn read_at(
        &self,
        _node: &Self::Node,
        stream: &ExFatFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, ExFatError> {
        stream.read_at(&mut ReadCursor::new(&self.reader), offset, buffer)
    }

    fn deleted_files(&self, progress: &mut dyn Progress) -> FsResult<Vec<DeletedFile>> {
        let mut reader = ReadCursor::new(&self.reader);
        let found = self.exfat.deleted_files(&mut reader, progress).at("/")?;
        Ok(deleted_files(found, |details| ts_to_utc(details.modified))?)
    }

    fn open_deleted(&self, file: &DeletedFile) -> FsResult<(Self::Node, Self::Stream)> {
        let mut reader = ReadCursor::new(&self.reader);
        let opened = self.exfat.open_deleted(&mut reader, file.id);
        let (entry, stream) = opened.at(&file.path)?;
        // Another entry can be there after a change of the volume.
        if entry.data_length() != file.size {
            return Err(FsError::with_path(FsError::NotFound, &file.path));
        }
        Ok((Some(entry), stream))
    }

    fn total_size(&self) -> Option<u64> {
        // The boot sector's volume length is not exposed, but the cluster
        // heap is the last region on the volume, so its end is the volume
        // size to within the final partial cluster.
        Some(
            self.exfat.cluster_heap_offset()
                + u64::from(self.exfat.cluster_count()) * u64::from(self.exfat.cluster_size()),
        )
    }

    fn free_space(&self) -> Option<u64> {
        let bitmap = self.exfat.bitmap()?;
        Some(u64::from(bitmap.free_count()) * u64::from(self.exfat.cluster_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::fat_serial(self.exfat.volume_serial_number()).ok()
    }
}

/// [`FilesystemDriver`] for `exFAT` volumes.
#[derive(Debug)]
pub struct ExFatDriver;

impl FilesystemDriver for ExFatDriver {
    fn name(&self) -> &'static str {
        "exfat"
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::ExFat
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
        let (reader, notice) = boot_backup::repair(reader, boot_backup::Family::ExFat)?;
        let mut fs = ExFatFilesystem::new(reader)?;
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
        open_writable::<ExFatFormat<_>>(self.name(), boot_backup::Family::ExFat, device, options)
    }
}

#[cfg(all(test, feature = "all"))]
mod tests;
