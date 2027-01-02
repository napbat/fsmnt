//! FAT12/16/32 adapter over the vendored `fs-fat` parser.
//!
//! [`FatFilesystem`] exposes a raw FAT volume through
//! [`TargetFilesystem`]; [`FatDriver`] registers it for the
//! [`DetectedBootSector::Fat12`] / [`Fat16`](DetectedBootSector::Fat16) /
//! [`Fat32`](DetectedBootSector::Fat32) variants. [`WritableFatFilesystem`] is
//! the same volume over a source that can change.

mod write;

use std::io::{ErrorKind, Read, Seek};
use std::path::Path;

use chrono::{DateTime, Utc};
use fs_fat::{Fat, FatAttributes, FatDirEntries, FatFileValue, FatTime};
use fsmnt_device::{DetectedBootSector, DeviceReader, DeviceWriter};
use fsmnt_driver_api::{
    FilesystemDriver, FilesystemOpenOptions, FilesystemRoot, reject_unsupported_recovery,
};
use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_vfs::{
    FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, OpenedDirectory, OpenedFile,
    OpenedTarget, TargetFilesystem, normalize_path,
};
use tracing::debug;

use crate::adapter::{
    CachedTarget, TargetCache, found, found_and, read_all_through, read_at_through,
};
use crate::boot_backup;
use crate::identity;

pub use write::WritableFatFilesystem;

/// Map a [`fs_fat::FatError`] onto the closest [`FsError`] variant.
///
/// The semantic variants are preserved rather than collapsed into
/// [`FsError::Filesystem`], so callers can still distinguish "missing"
/// from "wrong kind" from "I/O failure".
fn map_fat_error(e: fs_fat::FatError, path: &str) -> FsError {
    match e {
        fs_fat::FatError::NotFound => FsError::NotFound(path.to_string()),
        fs_fat::FatError::NotADirectory => FsError::NotADirectory(path.to_string()),
        fs_fat::FatError::IsADirectory => FsError::NotAFile(path.to_string()),
        fs_fat::FatError::Io(io_err) => FsError::Io(io_err),
        fs_fat::FatError::AlreadyExists => FsError::AlreadyExists(path.to_string()),
        fs_fat::FatError::DirectoryNotEmpty => FsError::DirectoryNotEmpty(path.to_string()),
        fs_fat::FatError::InvalidName | fs_fat::FatError::MoveIntoItself => {
            FsError::InvalidPath(path.to_string())
        }
        // A program knows both as a volume without space.
        fs_fat::FatError::DiskFull | fs_fat::FatError::DirectoryFull => {
            FsError::Io(ErrorKind::StorageFull.into())
        }
        fs_fat::FatError::FileTooLarge => FsError::Io(ErrorKind::FileTooLarge.into()),
        other => FsError::Filesystem(format!("FAT error: {other}")),
    }
}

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
fn metadata_of(entry: &fs_fat::FatDirEntry) -> FsMetadata {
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

/// Read all entries of the directory at `path`.
fn list<T: Read + Seek>(
    mut entries: FatDirEntries<'_>,
    reader: &mut T,
    path: &str,
) -> FsResult<Vec<FsEntry>> {
    let normalized = normalize_path(path);
    let parent = Path::new(if normalized.is_empty() {
        "/"
    } else {
        normalized.as_ref()
    });

    let mut listing = Vec::new();
    while let Some(entry) = entries
        .try_next(reader)
        .map_err(|e| map_fat_error(e, path))?
    {
        let name = entry.name();

        // `.`/`..` are real on-disk entries in FAT, and the volume
        // label is filesystem metadata rather than a child.
        if name == "." || name == ".." || entry.is_volume_id() {
            continue;
        }

        let first_cluster = entry.first_cluster();

        listing.push(FsEntry {
            path: parent.join(&name),
            name,
            flags: FsEntryFlags::empty(),
            // Cluster 0 means "no allocation yet" (an empty file), so
            // it identifies nothing.
            file_id: (first_cluster != 0).then(|| u64::from(first_cluster)),
            metadata: metadata_of(&entry),
        });
    }

    Ok(listing)
}

/// A raw FAT12/16/32 volume exposed as a [`TargetFilesystem`].
pub struct FatFilesystem<T: Read + Seek> {
    reader: T,
    fat: Fat,
    /// How the volume was opened, when that departed from the normal path.
    notices: Vec<String>,
    /// Most recently resolved target and its lazily populated stream/metadata.
    resolved: TargetCache<FatNode, FatFileValue>,
}

impl<T: Read + Seek> std::fmt::Debug for FatFilesystem<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FatFilesystem")
            .field("notices", &self.notices)
            .finish_non_exhaustive()
    }
}

/// The part of an open `FatFile` that locates and classifies its content.
#[derive(Clone, Copy)]
struct FatNode {
    first_cluster: Option<u32>,
    is_directory: bool,
    size: u64,
}

impl<T: Read + Seek> FatFilesystem<T> {
    /// Open a FAT volume from `reader` (offset 0 = start of the volume).
    ///
    /// # Errors
    ///
    /// Returns an error if the BPB cannot be parsed as FAT12, FAT16 or
    /// FAT32.
    pub fn new(mut reader: T) -> FsResult<Self> {
        let fat = Fat::new(&mut reader).map_err(|e| map_fat_error(e, "<root>"))?;
        debug!(
            fat_type = ?fat.fat_type(),
            cluster_size = fat.cluster_size(),
            sector_size = fat.sector_size(),
            total_clusters = fat.total_clusters(),
            size_bytes = fat.size(),
            "opened a FAT volume"
        );
        Ok(Self {
            reader,
            fat,
            notices: Vec::new(),
            resolved: TargetCache::new("FAT"),
        })
    }

    /// The underlying parser handle, for callers that need FAT-specific
    /// details the [`TargetFilesystem`] interface does not expose.
    #[must_use]
    pub fn fat(&self) -> &Fat {
        &self.fat
    }

    /// Look up a path's directory entry in its parent to recover the
    /// timestamps and DOS attributes an open `FatFile` does not carry.
    ///
    /// Best-effort: the root directory has no entry of its own, and an
    /// unreadable parent yields defaults rather than an error, so
    /// `metadata` still reports size and kind.
    fn entry_metadata(&mut self, normalized_path: &str) -> FsMetadata {
        if normalized_path.is_empty() || normalized_path == "/" {
            return FsMetadata::default();
        }

        let path = normalized_path.trim_end_matches('/');
        let (parent, filename) = match path.rfind('/') {
            Some(idx) => (&path[..idx], &path[idx + 1..]),
            None => ("", path),
        };

        let parent_dir = match self.fat.open(
            &mut self.reader,
            if parent.is_empty() { "/" } else { parent },
        ) {
            Ok(d) if d.is_directory() => d,
            _ => return FsMetadata::default(),
        };

        let Ok(mut entries) = parent_dir.dir_entries() else {
            return FsMetadata::default();
        };

        while let Some(entry) = entries.try_next(&mut self.reader).unwrap_or(None) {
            if !entry.is_volume_id() && entry.name_matches(filename) {
                return metadata_of(&entry);
            }
        }

        FsMetadata::default()
    }

    fn resolve(&mut self, path: &str) -> FsResult<FatNode> {
        if let Some(cached) = self.resolved.get(path) {
            return Ok(cached.node);
        }
        let normalized = normalize_path(path);
        let file = self
            .fat
            .open(&mut self.reader, &normalized)
            .map_err(|e| map_fat_error(e, path))?;
        let node = FatNode {
            first_cluster: file.first_cluster(),
            is_directory: file.is_directory(),
            size: u64::from(file.file_size()),
        };
        self.resolved.insert(path, CachedTarget::new(node));
        Ok(node)
    }

    /// Opens `path` as the bounded active file handle.
    fn cache_file(&mut self, path: &str) -> FsResult<()> {
        if self.resolved.has_file(path) {
            return Ok(());
        }
        let node = self.resolve(path)?;
        if node.is_directory {
            return Err(FsError::NotAFile(path.to_string()));
        }
        let file = FatFileValue::new(&self.fat, node.first_cluster, node.size);
        self.resolved.active(path)?.file = Some(file);
        Ok(())
    }
}

impl<T: Read + Seek + Send> TargetFilesystem for FatFilesystem<T> {
    fn open(&mut self, path: &str) -> FsResult<OpenedTarget> {
        let metadata = self.metadata(path)?;
        if !metadata.is_dir {
            self.cache_file(path)?;
        }
        self.resolved.open(path, metadata)
    }

    fn read_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<usize> {
        let stream = self.resolved.opened_file(file)?;
        read_at_through(stream, &mut self.reader, offset, buffer)
            .map_err(|e| map_fat_error(e, file.path()))
    }

    fn load_open_directory(&mut self, directory: &mut OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        self.resolved.directory_context(directory)?;
        self.read_dir(directory.path())
    }

    fn read(&mut self, path: &str) -> FsResult<Vec<u8>> {
        self.cache_file(path)?;
        let file = self.resolved.file(path)?;
        read_all_through(file, &mut self.reader, |e| map_fat_error(e, path))
    }

    fn read_at(&mut self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.cache_file(path)?;
        let file = self.resolved.file(path)?;
        read_at_through(file, &mut self.reader, offset, buffer).map_err(|e| map_fat_error(e, path))
    }

    fn try_exists(&mut self, path: &str) -> FsResult<bool> {
        found(self.resolve(path))
    }

    fn try_is_dir(&mut self, path: &str) -> FsResult<bool> {
        found_and(self.resolve(path), |node| node.is_directory)
    }

    fn try_is_file(&mut self, path: &str) -> FsResult<bool> {
        found_and(self.resolve(path), |node| !node.is_directory)
    }

    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata> {
        if let Some(metadata) = self.resolved.metadata(path) {
            return Ok(metadata);
        }
        let node = self.resolve(path)?;

        // A FatFile carries only kind and size; the timestamps and DOS
        // attributes live in the parent directory's entry.
        let metadata = FsMetadata {
            size: if node.is_directory { 0 } else { node.size },
            is_dir: node.is_directory,
            ..self.entry_metadata(&normalize_path(path))
        };
        self.resolved.active(path)?.metadata = Some(metadata.clone());
        Ok(metadata)
    }

    fn read_dir(&mut self, path: &str) -> FsResult<Vec<FsEntry>> {
        let normalized = normalize_path(path);

        let dir = self
            .fat
            .open(&mut self.reader, &normalized)
            .map_err(|e| map_fat_error(e, path))?;

        if !dir.is_directory() {
            return Err(FsError::NotADirectory(path.to_string()));
        }

        let entries = dir.dir_entries().map_err(|e| map_fat_error(e, path))?;
        list(entries, &mut self.reader, path)
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.fat.size())
    }

    fn free_space(&mut self) -> Option<u64> {
        let clusters = self.fat.free_clusters(&mut self.reader).ok()?;
        Some(u64::from(clusters) * u64::from(self.fat.cluster_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        Some(identity::fat_serial(self.fat.serial_number()))
    }

    fn notices(&self) -> Vec<String> {
        self.notices.clone()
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
        mut reader: Box<dyn DeviceReader>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        match boot_backup::find_if_primary_damaged(&mut reader, boot_backup::Family::Fat)? {
            Some(backup) => {
                let mut fs = FatFilesystem::new(backup.apply(reader))?;
                fs.notices.push(backup.notice());
                Ok(Box::new(fs))
            }
            None => Ok(Box::new(FatFilesystem::new(reader)?)),
        }
    }

    /// A volume with a damaged boot sector only opens for reads, because a
    /// checker must repair it first.
    fn open_writable(
        &self,
        mut device: Box<dyn DeviceWriter>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        if options.root() != &FilesystemRoot::Default {
            return Err(FsError::Unsupported("another root of a FAT volume"));
        }
        reject_unsupported_recovery(self.name(), options)?;
        if let Some(backup) =
            boot_backup::find_if_primary_damaged(&mut device, boot_backup::Family::Fat)?
        {
            return Err(FsError::Filesystem(format!(
                "cannot write to a damaged FAT volume: {}",
                backup.notice()
            )));
        }
        Ok(Box::new(WritableFatFilesystem::new(device)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fsmnt_testkit::CountingReader;
    use fsmnt_testkit::fat::{THREE_CLUSTER_FILE_PATH, three_cluster_fat16_image};
    use std::io::Cursor;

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
        assert_eq!(dt.format("%Y-%m-%d").to_string(), "1980-01-01");
    }

    #[test]
    fn positioned_reads_reuse_the_open_file_and_fat_sector() {
        let (image, payload) = three_cluster_fat16_image();
        let reader = CountingReader::new(Cursor::new(image));
        let mut fs = FatFilesystem::new(reader).expect("synthetic FAT16 volume must open");
        fs.reader.reset_stats();

        let mut warmup = [0_u8; 20];
        fs.read_at(THREE_CLUSTER_FILE_PATH, 500, &mut warmup)
            .expect("opening read");
        let opening = fs.reader.stats();
        assert_eq!(&warmup, &payload[500..520]);

        fs.reader.reset_stats();
        let mut later = [0_u8; 40];
        fs.read_at(THREE_CLUSTER_FILE_PATH, 1_000, &mut later)
            .expect("cached forward read");
        let cached = fs.reader.stats();

        assert_eq!(&later, &payload[1_000..1_040]);
        assert!(opening.read_calls() > cached.read_calls());
        assert_eq!(cached.read_calls(), 2, "only two data clusters are read");
        assert_eq!(cached.seek_calls(), 2, "only two data seeks remain");
        assert_eq!(cached.bytes_read(), 40, "the FAT sector stays cached");
    }

    #[test]
    fn open_handles_keep_their_own_positioned_streams() {
        let (image, payload) = three_cluster_fat16_image();
        let mut fs = FatFilesystem::new(Cursor::new(image)).expect("synthetic FAT16 volume");
        crate::test_support::assert_open_handles_are_independent(
            &mut fs,
            THREE_CLUSTER_FILE_PATH,
            (1_000, &payload[1_000..1_024]),
            (500, &payload[500..516]),
        );
    }

    #[test]
    fn whole_read_rewinds_the_cached_positioned_stream() {
        let (image, payload) = three_cluster_fat16_image();
        let mut fs =
            FatFilesystem::new(Cursor::new(image)).expect("synthetic FAT16 volume must open");
        let mut tail = [0_u8; 32];
        fs.read_at(THREE_CLUSTER_FILE_PATH, 900, &mut tail)
            .expect("positioned read");

        assert_eq!(
            fs.read(THREE_CLUSTER_FILE_PATH).expect("whole read"),
            payload
        );
    }

    #[test]
    fn error_mapping_preserves_semantic_variants() {
        assert!(matches!(
            map_fat_error(fs_fat::FatError::NotFound, "/a"),
            FsError::NotFound(p) if p == "/a"
        ));
        assert!(matches!(
            map_fat_error(fs_fat::FatError::NotADirectory, "/a"),
            FsError::NotADirectory(_)
        ));
        assert!(matches!(
            map_fat_error(fs_fat::FatError::IsADirectory, "/a"),
            FsError::NotAFile(_)
        ));
        assert!(matches!(
            map_fat_error(fs_fat::FatError::InvalidTime, "/a"),
            FsError::Filesystem(_)
        ));
    }
}
