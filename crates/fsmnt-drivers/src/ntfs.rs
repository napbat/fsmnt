//! NTFS adapter over the vendored `fs-ntfs` parser.
//!
//! [`NtfsFilesystem`] exposes a raw NTFS volume through
//! [`TargetFilesystem`]; [`NtfsDriver`] registers it for
//! [`DetectedBootSector::Ntfs`].

mod deleted;
mod link;

use std::io::{self, Read, Seek};
use std::path::Path;

use chrono::{DateTime, Utc};
use fs_ntfs::NtfsAttributeValueOwned;
use fs_ntfs::indexes::NtfsFileNameIndex;
use fs_ntfs::structured_values::NtfsFileAttributeFlags;
use fs_ntfs::{KnownNtfsFileRecordNumber, Ntfs, NtfsError, NtfsFileReference, NtfsTime};
use fsmnt_device::{DetectedBootSector, DeviceReader};
use fsmnt_driver_api::FilesystemDriver;
use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_vfs::{
    DeletedFile, FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, FsTree, FsTreeBuilder,
    OpenedDirectory, OpenedFile, OpenedTarget, Progress, TargetFilesystem, TreeMetadata,
    normalize_path,
};
use tracing::debug;

use crate::adapter::{CachedTarget, TargetCache, found, found_and, read_up_to, with_read_ahead};
use crate::boot_backup;
use crate::identity;

/// Map a parser error of the step `what`.
fn failed_to(what: &str) -> impl FnOnce(NtfsError) -> FsError {
    move |e| match e {
        NtfsError::Cancelled => FsError::Cancelled,
        e => FsError::Filesystem(format!("failed to {what}: {e}")),
    }
}

/// Map a failure to read file content.
fn map_read_error(e: &NtfsError) -> FsError {
    FsError::Io(io::Error::other(e.to_string()))
}

/// Convert an [`NtfsTime`] to `DateTime<Utc>`, mapping the zero timestamp
/// (NTFS's "not set" sentinel) to `None`.
fn ntfs_time_to_datetime(nt: NtfsTime) -> Option<DateTime<Utc>> {
    if nt.nt_timestamp() == 0 {
        return None;
    }
    Some(DateTime::<Utc>::from(nt))
}

/// The file record that a path names, with its kind once a caller needs it.
struct NtfsNode {
    record_number: u64,
    is_directory: Option<bool>,
}

/// A raw NTFS volume exposed as a [`TargetFilesystem`].
pub struct NtfsFilesystem<T: Read + Seek> {
    reader: T,
    ntfs: Ntfs,
    /// How the volume was opened, when that departed from the normal path.
    notices: Vec<String>,
    /// Most recently resolved record and any detached data/metadata derived
    /// from it for adjacent mount operations.
    resolved: TargetCache<NtfsNode, NtfsAttributeValueOwned>,
}

impl<T: Read + Seek> std::fmt::Debug for NtfsFilesystem<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NtfsFilesystem")
            .field("notices", &self.notices)
            .finish_non_exhaustive()
    }
}

impl<T: Read + Seek> NtfsFilesystem<T> {
    /// Open an NTFS volume from `reader` (offset 0 = start of the volume).
    ///
    /// Reads and caches the `$UpCase` table so filename lookups use NTFS's
    /// own case-insensitive collation.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Filesystem`] if the boot sector or `$MFT` cannot
    /// be parsed, or if the up-case table cannot be read.
    pub fn new(mut reader: T) -> FsResult<Self> {
        let mut ntfs = Ntfs::new(&mut reader).map_err(failed_to("parse NTFS"))?;

        ntfs.read_upcase_table(&mut reader)
            .map_err(failed_to("read upcase table"))?;

        debug!(
            cluster_size = ntfs.cluster_size(),
            sector_size = ntfs.sector_size(),
            file_record_size = ntfs.file_record_size(),
            size_bytes = ntfs.size(),
            "opened an NTFS volume"
        );

        Ok(Self {
            reader,
            ntfs,
            notices: Vec::new(),
            resolved: TargetCache::new("NTFS"),
        })
    }

    /// The underlying parser handle, for callers that need NTFS-specific
    /// details the [`TargetFilesystem`] interface does not expose.
    #[must_use]
    pub fn ntfs(&self) -> &Ntfs {
        &self.ntfs
    }

    /// Resolve `path` to a file record number.
    ///
    /// Returning a record number rather than an `NtfsFile` keeps the
    /// borrow of `self.reader` from escaping the helper.
    fn navigate_to_record(&mut self, path: &str) -> FsResult<u64> {
        if let Some(cached) = self.resolved.get(path) {
            return Ok(cached.node.record_number);
        }
        let normalized = normalize_path(path);

        let root = self
            .ntfs
            .root_directory(&mut self.reader)
            .map_err(failed_to("get root directory"))?;

        let mut record = root.file_record_number();
        for target_name in normalized
            .split('/')
            .filter(|component| !component.is_empty())
        {
            let dir_file = self
                .ntfs
                .file(&mut self.reader, record)
                .map_err(failed_to("get directory"))?;

            let index = dir_file
                .directory_index(&mut self.reader)
                .map_err(|e| FsError::NotADirectory(format!("not a directory: {e}")))?;

            // The B-tree is ordered by the volume's up-case table, so lookups
            // must go through NTFS's own comparison rather than Rust's.
            let mut finder = index.finder();
            let maybe_entry = NtfsFileNameIndex::find_case_insensitive(
                &mut finder,
                &self.ntfs,
                &mut self.reader,
                target_name,
            );

            match maybe_entry {
                Some(Ok(entry)) => {
                    record = entry.file_reference().file_record_number();
                }
                Some(Err(e)) => {
                    return Err(FsError::Filesystem(format!("error finding entry: {e}")));
                }
                None => return Err(FsError::NotFound(target_name.to_string())),
            }
        }
        let node = NtfsNode {
            record_number: record,
            is_directory: None,
        };
        self.resolved.insert(path, CachedTarget::new(node));
        Ok(record)
    }

    /// Whether the record at `path` is a directory.
    fn is_directory(&mut self, path: &str) -> FsResult<bool> {
        let record = self.navigate_to_record(path)?;
        let node = &mut self.resolved.active(path)?.node;
        if let Some(is_directory) = node.is_directory {
            return Ok(is_directory);
        }
        let is_directory = self
            .ntfs
            .file(&mut self.reader, record)
            .map_err(failed_to("get file"))?
            .is_directory();
        node.is_directory = Some(is_directory);
        Ok(is_directory)
    }

    /// Detaches and caches the unnamed `$DATA` value for `path`.
    fn cache_data(&mut self, path: &str) -> FsResult<()> {
        if self.resolved.has_file(path) {
            return Ok(());
        }
        let record = self.navigate_to_record(path)?;
        let cached = self.resolved.active(path)?;

        let file = self
            .ntfs
            .file(&mut self.reader, record)
            .map_err(failed_to("get file"))?;
        if file.is_directory() {
            cached.node.is_directory = Some(true);
            return Err(FsError::NotAFile(path.to_string()));
        }
        let data_attr = file
            .data(&mut self.reader, "")
            .ok_or_else(|| FsError::NotAFile(path.to_string()))?
            .map_err(failed_to("get data attribute"))?;
        let data_attr = data_attr
            .to_attribute()
            .map_err(failed_to("convert attribute"))?;
        let data = data_attr
            .value(&mut self.reader)
            .and_then(|value| value.into_owned(&mut self.reader))
            .map_err(failed_to("cache attribute value"))?;

        cached.node.is_directory = Some(false);
        cached.file = Some(data);
        Ok(())
    }

    fn read_record_directory(&mut self, path: &str, record: u64) -> FsResult<Vec<FsEntry>> {
        let dir = self
            .ntfs
            .file(&mut self.reader, record)
            .map_err(failed_to("get directory"))?;

        if !dir.is_directory() {
            return Err(FsError::NotADirectory(path.to_string()));
        }

        let index = dir
            .directory_index(&mut self.reader)
            .map_err(failed_to("get directory index"))?;

        let mut entries = Vec::new();
        let mut iter = index.entries();

        while let Some(entry) = iter
            .try_next(&mut self.reader)
            .map_err(failed_to("read entry"))?
        {
            let Some(Ok(file_name)) = entry.key() else {
                continue;
            };
            let name = file_name.name().to_string_lossy();

            // NTFS indexes normally hold neither, but a carved or damaged
            // index can, and they must never escape into a listing.
            if name == "." || name == ".." {
                continue;
            }

            let file_ref = entry.file_reference();
            let mut flags = FsEntryFlags::empty();
            if file_name.namespace() == fs_ntfs::NtfsFileNamespace::Dos {
                flags |= FsEntryFlags::SHORT_NAME;
            }
            if file_ref.is_system_metafile() {
                flags |= FsEntryFlags::SYSTEM_FILE;
            }

            let file_attrs = file_name.file_attributes();
            if file_attrs.contains(NtfsFileAttributeFlags::REPARSE_POINT) {
                flags |= FsEntryFlags::REPARSE_POINT;
            }

            entries.push(FsEntry {
                path: Path::new(path).join(&name),
                name,
                flags,
                file_id: Some(file_ref.file_record_number()),
                metadata: FsMetadata {
                    size: file_name.data_size(),
                    allocated: Some(file_name.allocated_size()),
                    is_dir: file_name.is_directory(),
                    is_symlink: file_attrs.contains(NtfsFileAttributeFlags::REPARSE_POINT)
                        && link::is_link(file_name.reparse_point_tag()),
                    created: ntfs_time_to_datetime(file_name.creation_time()),
                    modified: ntfs_time_to_datetime(file_name.modification_time()),
                    accessed: ntfs_time_to_datetime(file_name.access_time()),
                    readonly: file_attrs.contains(NtfsFileAttributeFlags::READ_ONLY),
                    hidden: file_attrs.contains(NtfsFileAttributeFlags::HIDDEN),
                    system: file_attrs.contains(NtfsFileAttributeFlags::SYSTEM),
                },
            });
        }

        Ok(entries)
    }
}

impl<T: Read + Seek + Send> TargetFilesystem for NtfsFilesystem<T> {
    fn open(&mut self, path: &str) -> FsResult<OpenedTarget> {
        let metadata = self.metadata(path)?;
        if !metadata.is_dir {
            self.cache_data(path)?;
        }
        self.resolved.open(path, metadata)
    }

    fn read_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<usize> {
        self.resolved
            .opened_file(file)?
            .read_at(&mut self.reader, offset, buffer)
            .map_err(|e| map_read_error(&e))
    }

    fn load_open_directory(&mut self, directory: &mut OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let context = self.resolved.directory_context(directory)?;
        let record = context.node.record_number;
        self.read_record_directory(directory.path(), record)
    }

    fn read(&mut self, path: &str) -> FsResult<Vec<u8>> {
        self.cache_data(path)?;
        let data = self.resolved.file(path)?;
        read_up_to(data.len(), |offset, buffer| {
            data.read_at(&mut self.reader, offset, buffer)
                .map_err(|e| map_read_error(&e))
        })
    }

    fn read_at(&mut self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.cache_data(path)?;
        self.resolved
            .file(path)?
            .read_at(&mut self.reader, offset, buffer)
            .map_err(|e| map_read_error(&e))
    }

    fn try_exists(&mut self, path: &str) -> FsResult<bool> {
        found(self.navigate_to_record(path))
    }

    fn try_is_dir(&mut self, path: &str) -> FsResult<bool> {
        found_and(self.is_directory(path), |is_dir| is_dir)
    }

    fn try_is_file(&mut self, path: &str) -> FsResult<bool> {
        found_and(self.is_directory(path), |is_dir| !is_dir)
    }

    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata> {
        if let Some(metadata) = self.resolved.metadata(path) {
            return Ok(metadata);
        }
        let record = self.navigate_to_record(path)?;
        let cached = self.resolved.active(path)?;

        // Parse the record once for both standard information and `$DATA`.
        let file = self
            .ntfs
            .file(&mut self.reader, record)
            .map_err(failed_to("get file"))?;

        let is_dir = file.is_directory();
        let info = file.info().map_err(failed_to("get file info"))?;
        let flags = info.file_attributes();
        // A damaged reparse point is no link.
        let is_symlink = flags.contains(NtfsFileAttributeFlags::REPARSE_POINT)
            && matches!(file.reparse_point(&mut self.reader), Some(Ok(point)) if link::is_link(point.tag()));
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
        if !is_dir {
            if let Some(data) = &cached.file {
                metadata.size = data.len();
            } else if let Some(Ok(data_item)) = file.data(&mut self.reader, "")
                && let Ok(data_attr) = data_item.to_attribute()
            {
                metadata.size = data_attr.value_length();
            }
        }

        cached.node.is_directory = Some(is_dir);
        cached.metadata = Some(metadata.clone());
        Ok(metadata)
    }

    fn read_dir(&mut self, path: &str) -> FsResult<Vec<FsEntry>> {
        let record = self.navigate_to_record(path)?;
        self.read_record_directory(path, record)
    }

    /// The progress is the number of file records. A file with more than one
    /// record can miss a part of its content.
    fn deleted_files(&mut self, progress: &mut dyn Progress) -> FsResult<Vec<DeletedFile>> {
        deleted::find(&self.ntfs, &mut self.reader, progress)
    }

    fn open_deleted(&mut self, file: &DeletedFile) -> FsResult<OpenedFile> {
        deleted::open(&self.ntfs, &mut self.reader, file)
    }

    fn read_link(&mut self, path: &str) -> FsResult<Vec<u8>> {
        let record = self.navigate_to_record(path)?;
        let point = self
            .ntfs
            .file(&mut self.reader, record)
            .map_err(failed_to("get file"))?
            .reparse_point(&mut self.reader)
            .ok_or_else(|| FsError::InvalidPath(path.to_string()))?
            .map_err(failed_to("read the reparse point"))?;
        link::target(&point)
            .map_err(failed_to("read the link"))?
            .ok_or_else(|| FsError::InvalidPath(path.to_string()))
    }

    /// Reads the Master File Table in one pass instead of each directory. The
    /// progress is the number of file records.
    fn tree_with_progress(&mut self, progress: &mut dyn Progress) -> FsResult<FsTree> {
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
            .mft_entries(&mut self.reader)
            .map_err(failed_to("find the Master File Table"))?
            .total_records()
            * u64::from(self.ntfs.file_record_size());
        let ntfs = &self.ntfs;
        let unreadable = with_read_ahead(&mut self.reader, table_length, |reader| {
            ntfs.for_each_link(reader, progress, |link| {
                let record = link.reference().file_record_number();
                let name = link.name().name().to_string_lossy();
                // The root is not an entry. The other names can only come from
                // a damaged record.
                if record == root || name == "." || name == ".." {
                    return;
                }
                let mut flags = FsEntryFlags::empty();
                flags.set(FsEntryFlags::HARD_LINK, !link.is_first());
                flags.set(
                    FsEntryFlags::SYSTEM_FILE,
                    link.reference().is_system_metafile(),
                );
                flags.set(
                    FsEntryFlags::SHORT_NAME,
                    link.name().namespace() == fs_ntfs::NtfsFileNamespace::Dos,
                );
                flags.set(
                    FsEntryFlags::REPARSE_POINT,
                    link.info().is_some_and(|info| {
                        info.file_attributes()
                            .contains(NtfsFileAttributeFlags::REPARSE_POINT)
                    }),
                );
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
        .map_err(failed_to("read the Master File Table"))?;
        builder.add_unreadable(unreadable);
        Ok(builder.finish())
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.ntfs.size())
    }

    fn free_space(&mut self) -> Option<u64> {
        let mut bitmap = self.ntfs.cluster_bitmap(&mut self.reader).ok()?;
        let bitmap_length = self.ntfs.size() / u64::from(self.ntfs.cluster_size()) / 8;
        let free_clusters = with_read_ahead(&mut self.reader, bitmap_length, |reader| {
            bitmap.free_clusters(reader)
        })
        .ok()?;
        Some(free_clusters * u64::from(self.ntfs.cluster_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        Some(identity::ntfs_serial(self.ntfs.serial_number()))
    }

    fn notices(&self) -> Vec<String> {
        self.notices.clone()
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
        mut reader: Box<dyn DeviceReader>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        match boot_backup::find_if_primary_damaged(&mut reader, boot_backup::Family::Ntfs)? {
            Some(backup) => {
                let mut fs = NtfsFilesystem::new(backup.apply(reader))?;
                fs.notices.push(backup.notice());
                Ok(Box::new(fs))
            }
            None => Ok(Box::new(NtfsFilesystem::new(reader)?)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn opening_a_non_ntfs_image_reports_a_parse_failure() {
        let reader = Box::new(Cursor::new(vec![0u8; 4096]));
        let Err(err) = NtfsDriver.open(reader, DetectedBootSector::Ntfs) else {
            panic!("an all-zero image must not parse as NTFS");
        };
        assert!(
            matches!(&err, FsError::Filesystem(msg) if msg.contains("NTFS")),
            "expected an NTFS parse error, got {err:?}"
        );
    }

    #[test]
    fn zero_timestamp_is_treated_as_unset() {
        assert!(ntfs_time_to_datetime(NtfsTime::from(0)).is_none());
        // 1601-01-01 + 1 s, in 100 ns intervals.
        assert!(ntfs_time_to_datetime(NtfsTime::from(10_000_000)).is_some());
    }
}
