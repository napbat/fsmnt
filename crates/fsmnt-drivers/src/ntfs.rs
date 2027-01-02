//! NTFS adapter over the vendored `fs-ntfs` parser.
//!
//! [`NtfsFilesystem`] exposes a raw NTFS volume through
//! [`TargetFilesystem`]; [`NtfsDriver`] registers it for
//! [`DetectedBootSector::Ntfs`].

mod deleted;
mod link;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chrono::{DateTime, Utc};
use fs_ntfs::NtfsAttributeValueOwned;
use fs_ntfs::indexes::NtfsFileNameIndex;
use fs_ntfs::structured_values::NtfsFileAttributeFlags;
use fs_ntfs::{
    KnownNtfsFileRecordNumber, Ntfs, NtfsError, NtfsFileNamespace, NtfsFileReference, NtfsTime,
};
use fsmnt_device::DetectedBootSector;
use fsmnt_driver_api::FilesystemDriver;
use fsmnt_parser_core::io::{ReadAt, ReadCursor};
use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_parser_core::memory::try_push;
use fsmnt_vfs::{
    DeletedFile, FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, FsTree, FsTreeBuilder,
    Progress, TargetFilesystem, TreeMetadata, relative_path,
};
use tracing::debug;

use crate::adapter::{
    AtPath, Format, FormatError, FormatFilesystem, NodeKind, link_flags, with_read_ahead,
};
use crate::boot_backup;
use crate::identity;

impl FormatError for NtfsError {
    fn at(self, path: &str) -> FsError {
        match self {
            Self::Cancelled => FsError::Cancelled,
            Self::Io(error) => FsError::Io(error),
            Self::OutOfMemory => FsError::OutOfMemory,
            Self::NotADirectory { .. } => FsError::with_path(FsError::NotADirectory, path),
            error => FsError::format(error),
        }
    }
}

/// Convert an [`NtfsTime`] to `DateTime<Utc>`, mapping the zero timestamp
/// (NTFS's "not set" sentinel) to `None`.
fn ntfs_time_to_datetime(nt: NtfsTime) -> Option<DateTime<Utc>> {
    if nt.nt_timestamp() == 0 {
        return None;
    }
    Some(DateTime::<Utc>::from(nt))
}

/// The flags that a name and its file tell.
fn entry_flags(
    reference: NtfsFileReference,
    namespace: NtfsFileNamespace,
    is_reparse_point: bool,
) -> FsEntryFlags {
    let mut flags = link_flags(is_reparse_point);
    flags.set(FsEntryFlags::SYSTEM_FILE, reference.is_system_metafile());
    flags.set(
        FsEntryFlags::SHORT_NAME,
        namespace == NtfsFileNamespace::Dos,
    );
    flags
}

/// Returns `None` for a damaged part that a caller can do without.
fn readable<T>(result: Result<T, NtfsError>) -> Result<Option<T>, NtfsError> {
    match result {
        Ok(value) => Ok(Some(value)),
        // This is no damage, so the result would be wrong.
        Err(NtfsError::OutOfMemory) => Err(NtfsError::OutOfMemory),
        Err(_) => Ok(None),
    }
}

/// The file record that a path names.
#[derive(Clone, Copy, Debug)]
pub struct NtfsNode(u64);

/// The NTFS part of an [`NtfsFilesystem`].
pub struct NtfsFormat<T> {
    reader: T,
    ntfs: Ntfs,
}

impl<T> fmt::Debug for NtfsFormat<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NtfsFormat")
            .field("size", &self.ntfs.size())
            .finish_non_exhaustive()
    }
}

/// A raw NTFS volume exposed as a [`TargetFilesystem`].
pub type NtfsFilesystem<T> = FormatFilesystem<NtfsFormat<T>>;

impl<T: ReadAt> FormatFilesystem<NtfsFormat<T>> {
    /// Open an NTFS volume from `reader` (offset 0 = start of the volume).
    ///
    /// Reads and caches the `$UpCase` table so filename lookups use NTFS's
    /// own case-insensitive collation.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Format`] if the boot sector or `$MFT` cannot
    /// be parsed, or if the up-case table cannot be read.
    pub fn new(reader: T) -> FsResult<Self> {
        let mut cursor = ReadCursor::new(&reader);
        let mut ntfs = Ntfs::new(&mut cursor).at("/")?;
        ntfs.read_upcase_table(&mut cursor).at("/")?;

        debug!(
            cluster_size = ntfs.cluster_size(),
            sector_size = ntfs.sector_size(),
            file_record_size = ntfs.file_record_size(),
            size_bytes = ntfs.size(),
            "opened an NTFS volume"
        );

        Self::from_format(NtfsFormat { reader, ntfs })
    }

    /// The underlying parser handle, for callers that need NTFS-specific
    /// details the [`TargetFilesystem`] interface does not expose.
    #[must_use]
    pub fn ntfs(&self) -> &Ntfs {
        &self.format.ntfs
    }
}

impl<T: ReadAt> Format for NtfsFormat<T> {
    type Node = NtfsNode;
    type Stream = NtfsAttributeValueOwned;
    type Error = NtfsError;

    fn resolve(&self, path: &str) -> FsResult<NtfsNode> {
        let mut reader = ReadCursor::new(&self.reader);
        let mut record = KnownNtfsFileRecordNumber::RootDirectory.as_u64();
        for name in relative_path(path)
            .split(['/', '\\'])
            .filter(|component| !component.is_empty())
        {
            let directory = self.ntfs.file(&mut reader, record).at(path)?;
            let index = directory.directory_index(&mut reader).at(path)?;
            // The B-tree is ordered by the volume's up-case table, so lookups
            // must go through NTFS's own comparison rather than Rust's.
            let mut finder = index.finder();
            record = NtfsFileNameIndex::find_case_insensitive(
                &mut finder,
                &self.ntfs,
                &mut reader,
                name,
            )
            .ok_or_else(|| FsError::with_path(FsError::NotFound, path))?
            .at(path)?
            .file_reference()
            .file_record_number();
        }
        Ok(NtfsNode(record))
    }

    fn kind(&self, node: &NtfsNode, path: &str) -> FsResult<NodeKind> {
        let file = self.ntfs.file(&mut ReadCursor::new(&self.reader), node.0);
        Ok(NodeKind::directory_or_file(file.at(path)?.is_directory()))
    }

    fn metadata(&self, node: &NtfsNode, path: &str) -> FsResult<FsMetadata> {
        let mut reader = ReadCursor::new(&self.reader);
        // Parse the record once for both standard information and `$DATA`.
        let file = self.ntfs.file(&mut reader, node.0).at(path)?;
        let is_dir = file.is_directory();
        let info = file.info().at(path)?;
        let flags = info.file_attributes();
        // A damaged reparse point is no link.
        let is_symlink = flags.contains(NtfsFileAttributeFlags::REPARSE_POINT)
            && match file.reparse_point(&mut reader) {
                Some(point) => readable(point)
                    .at(path)?
                    .is_some_and(|point| link::is_link(point.tag())),
                None => false,
            };
        let mut metadata = FsMetadata {
            size: 0,
            allocated: None,
            is_dir,
            is_symlink,
            created: ntfs_time_to_datetime(info.creation_time()),
            modified: ntfs_time_to_datetime(info.modification_time()),
            accessed: ntfs_time_to_datetime(info.access_time()),
            readonly: flags.contains(NtfsFileAttributeFlags::READ_ONLY),
            hidden: flags.contains(NtfsFileAttributeFlags::HIDDEN),
            system: flags.contains(NtfsFileAttributeFlags::SYSTEM),
        };
        if !is_dir
            && let Some(data) = file.data(&mut reader, "")
            && let Some(data) = readable(data).at(path)?
            && let Some(attribute) = readable(data.to_attribute()).at(path)?
        {
            metadata.size = attribute.value_length();
        }
        Ok(metadata)
    }

    fn list(&self, node: &NtfsNode, path: &str) -> FsResult<Vec<FsEntry>> {
        let mut reader = ReadCursor::new(&self.reader);
        let directory = self.ntfs.file(&mut reader, node.0).at(path)?;
        let index = directory.directory_index(&mut reader).at(path)?;

        let mut entries = Vec::new();
        let mut iter = index.entries();
        while let Some(entry) = iter.try_next(&mut reader).at(path)? {
            let Some(Ok(file_name)) = entry.key_ref() else {
                continue;
            };
            let name = file_name.try_name().at(path)?;

            // NTFS indexes normally hold neither, but a carved or damaged
            // index can, and they must never escape into a listing.
            if name == "." || name == ".." {
                continue;
            }

            let file_ref = entry.file_reference();
            let attributes = file_name.file_attributes();
            let is_reparse_point = attributes.contains(NtfsFileAttributeFlags::REPARSE_POINT);
            let found = FsEntry {
                name,
                flags: entry_flags(file_ref, file_name.namespace(), is_reparse_point),
                file_id: Some(file_ref.file_record_number()),
                metadata: FsMetadata {
                    size: file_name.data_size(),
                    allocated: Some(file_name.allocated_size()),
                    is_dir: file_name.is_directory(),
                    is_symlink: is_reparse_point && link::is_link(file_name.reparse_point_tag()),
                    created: ntfs_time_to_datetime(file_name.creation_time()),
                    modified: ntfs_time_to_datetime(file_name.modification_time()),
                    accessed: ntfs_time_to_datetime(file_name.access_time()),
                    readonly: attributes.contains(NtfsFileAttributeFlags::READ_ONLY),
                    hidden: attributes.contains(NtfsFileAttributeFlags::HIDDEN),
                    system: attributes.contains(NtfsFileAttributeFlags::SYSTEM),
                },
            };
            try_push(&mut entries, found)?;
        }
        Ok(entries)
    }

    /// Detaches the unnamed `$DATA` value.
    fn open_stream(&self, node: &NtfsNode, path: &str) -> FsResult<NtfsAttributeValueOwned> {
        let mut reader = ReadCursor::new(&self.reader);
        let file = self.ntfs.file(&mut reader, node.0).at(path)?;
        let is_directory = file.is_directory();
        let data = file
            .data(&mut reader, "")
            .filter(|_| !is_directory)
            .ok_or_else(|| FsError::with_path(FsError::NotAFile, path))?
            .at(path)?;
        data.to_attribute()
            .and_then(|attribute| attribute.value(&mut reader)?.into_owned(&mut reader))
            .at(path)
    }

    fn length(_node: &NtfsNode, stream: &NtfsAttributeValueOwned) -> u64 {
        stream.len()
    }

    fn read_at(
        &self,
        _node: &NtfsNode,
        stream: &NtfsAttributeValueOwned,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, NtfsError> {
        stream.read_at(&mut ReadCursor::new(&self.reader), offset, buffer)
    }

    fn read_link(&self, node: &NtfsNode, path: &str) -> FsResult<Vec<u8>> {
        let mut reader = ReadCursor::new(&self.reader);
        let no_link = || FsError::with_path(FsError::InvalidPath, path);
        let point = self
            .ntfs
            .file(&mut reader, node.0)
            .at(path)?
            .reparse_point(&mut reader)
            .ok_or_else(no_link)?
            .at(path)?;
        link::target(&point).at(path)?.ok_or_else(no_link)
    }

    /// Reads the Master File Table in one pass instead of each directory. The
    /// progress is the number of file records.
    fn tree(&self, progress: &mut dyn Progress) -> Option<FsResult<FsTree>> {
        Some(self.read_table(progress))
    }

    fn deleted_files(&self, progress: &mut dyn Progress) -> FsResult<Vec<DeletedFile>> {
        deleted::find(&self.ntfs, &self.reader, progress)
    }

    fn open_deleted(&self, file: &DeletedFile) -> FsResult<(NtfsNode, NtfsAttributeValueOwned)> {
        deleted::open(&self.ntfs, &mut ReadCursor::new(&self.reader), file)
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.ntfs.size())
    }

    fn free_space(&self) -> Option<u64> {
        let mut bitmap = self
            .ntfs
            .cluster_bitmap(&mut ReadCursor::new(&self.reader))
            .ok()?;
        let bitmap_length = self.ntfs.size() / u64::from(self.ntfs.cluster_size()) / 8;
        let free_clusters = with_read_ahead(&self.reader, bitmap_length, |reader| {
            bitmap.free_clusters(reader)
        })
        .ok()?;
        Some(free_clusters * u64::from(self.ntfs.cluster_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::ntfs_serial(self.ntfs.serial_number()).ok()
    }
}

impl<T: ReadAt> NtfsFormat<T> {
    fn read_table(&self, progress: &mut dyn Progress) -> FsResult<FsTree> {
        let root = KnownNtfsFileRecordNumber::RootDirectory.as_u64();
        // The sequence number of a reference tells whether NTFS used the record
        // again for another file. The one of the root never changes.
        let id = |reference: NtfsFileReference| {
            let record = reference.file_record_number();
            if record == root {
                root
            } else {
                u64::from(reference.sequence_number()) << 48 | record
            }
        };
        let mut builder = FsTreeBuilder::new(root);
        let table_length = self
            .ntfs
            .mft_entries(&mut ReadCursor::new(&self.reader))
            .at("/")?
            .total_records()
            * u64::from(self.ntfs.file_record_size());
        let ntfs = &self.ntfs;
        let mut is_short = false;
        let unreadable = with_read_ahead(&self.reader, table_length, |reader| {
            ntfs.for_each_link(reader, progress, |link| {
                let record = link.reference().file_record_number();
                let Ok(name) = link.name().try_name() else {
                    is_short = true;
                    return;
                };
                // The root is not an entry. The other names can only come from
                // a damaged record.
                if record == root || name == "." || name == ".." {
                    return;
                }
                let is_reparse_point = link.info().is_some_and(|info| {
                    info.file_attributes()
                        .contains(NtfsFileAttributeFlags::REPARSE_POINT)
                });
                let mut flags =
                    entry_flags(link.reference(), link.name().namespace(), is_reparse_point);
                flags.set(FsEntryFlags::HARD_LINK, !link.is_first());
                builder.add(
                    id(link.reference()),
                    id(link.name().parent_directory_reference()),
                    &name,
                    TreeMetadata {
                        file_id: Some(record),
                        is_dir: link.is_directory(),
                        size: link.size(),
                        allocated: Some(link.allocated_size()),
                        modified: link
                            .info()
                            .and_then(|info| ntfs_time_to_datetime(info.modification_time())),
                        flags,
                    },
                );
            })
        })
        .at("/")?;
        if is_short {
            return Err(FsError::OutOfMemory);
        }
        builder.add_unreadable(unreadable);
        builder.finish()
    }
}

/// [`FilesystemDriver`] for NTFS volumes.
#[derive(Debug)]
pub struct NtfsDriver;

impl FilesystemDriver for NtfsDriver {
    fn name(&self) -> &'static str {
        "ntfs"
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::Ntfs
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
        let (reader, notice) = boot_backup::repair(reader, boot_backup::Family::Ntfs)?;
        let mut fs = NtfsFilesystem::new(reader)?;
        if let Some(notice) = notice {
            fs.add_notice(&notice)?;
        }
        fs.boxed()
    }
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use super::*;
    use fsmnt_parser_core::io::Cursor;

    #[test]
    fn opening_a_non_ntfs_image_reports_a_parse_failure() {
        let reader = Box::new(Cursor::new(alloc::vec![0u8; 4096]));
        let Err(FsError::Format(error)) = NtfsDriver.open(reader, DetectedBootSector::Ntfs) else {
            panic!("an all-zero image must not parse as NTFS");
        };
        assert!(error.is::<NtfsError>(), "{error:?}");
    }

    #[test]
    fn zero_timestamp_is_treated_as_unset() {
        assert!(ntfs_time_to_datetime(NtfsTime::from(0)).is_none());
        // 1601-01-01 + 1 s, in 100 ns intervals.
        assert!(ntfs_time_to_datetime(NtfsTime::from(10_000_000)).is_some());
    }
}
