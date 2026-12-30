//! FAT12/16/32 adapter over the vendored `fs-fat` parser.
//!
//! [`FatFilesystem`] exposes a raw FAT volume through
//! [`TargetFilesystem`]; [`FatDriver`] registers it for the
//! [`DetectedBootSector::Fat12`] / [`Fat16`](DetectedBootSector::Fat16) /
//! [`Fat32`](DetectedBootSector::Fat32) variants.

use std::io::{Read, Seek};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use fs_fat::{Fat, FatAttributes, FatFileValue, FatTime};
use fsmnt_core::{
    FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, OpenedDirectory, OpenedFile,
    OpenedTarget, TargetFilesystem, normalize_path,
};
use fsmnt_device::{DetectedBootSector, DeviceReader, FilesystemDriver};
use fsmnt_parser_core::io::FsReadSeek;
use fsmnt_parser_core::iter::FsTryIterator;
use tracing::debug;

use crate::adapter::{PathCache, found, found_and, read_at_through, read_up_to};
use crate::boot_backup;
use crate::identity;

/// Timestamps and DOS attribute bits read from a directory entry.
#[derive(Debug, Default, Clone, Copy)]
struct EntryAttrs {
    created: Option<DateTime<Utc>>,
    modified: Option<DateTime<Utc>>,
    accessed: Option<DateTime<Utc>>,
    readonly: bool,
    hidden: bool,
    system: bool,
}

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

/// Build the attribute/timestamp block for one directory entry.
fn attrs_of(entry: &fs_fat::FatDirEntry) -> EntryAttrs {
    let attributes = entry.attributes();
    EntryAttrs {
        created: fat_time_to_datetime(entry.creation_time()),
        modified: fat_time_to_datetime(entry.modification_time()),
        accessed: fat_time_to_datetime(entry.access_date()),
        readonly: attributes.contains(FatAttributes::READ_ONLY),
        hidden: attributes.contains(FatAttributes::HIDDEN),
        system: attributes.contains(FatAttributes::SYSTEM),
    }
}

/// A raw FAT12/16/32 volume exposed as a [`TargetFilesystem`].
pub struct FatFilesystem<T: Read + Seek> {
    reader: T,
    fat: Fat,
    /// How the volume was opened, when that departed from the normal path.
    notices: Vec<String>,
    /// Most recently resolved target and its lazily populated stream/metadata.
    resolved: PathCache<CachedFatTarget>,
}

impl<T: Read + Seek> std::fmt::Debug for FatFilesystem<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FatFilesystem")
            .field("notices", &self.notices)
            .finish_non_exhaustive()
    }
}

struct CachedFatTarget {
    first_cluster: Option<u32>,
    is_directory: bool,
    size: u64,
    data: Option<FatFileValue>,
    metadata: Option<FsMetadata>,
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
            resolved: PathCache::new(),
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
    fn entry_attrs(&mut self, normalized_path: &str) -> EntryAttrs {
        if normalized_path.is_empty() || normalized_path == "/" {
            return EntryAttrs::default();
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
            _ => return EntryAttrs::default(),
        };

        let Ok(mut entries) = parent_dir.dir_entries() else {
            return EntryAttrs::default();
        };

        while let Some(entry) = entries.try_next(&mut self.reader).unwrap_or(None) {
            if entry.name_matches(filename) {
                return attrs_of(&entry);
            }
        }

        EntryAttrs::default()
    }

    fn resolve(&mut self, path: &str) -> FsResult<(bool, u64)> {
        if let Some(cached) = self.resolved.get(path) {
            return Ok((cached.is_directory, cached.size));
        }
        let normalized = normalize_path(path);
        let file = self
            .fat
            .open(&mut self.reader, &normalized)
            .map_err(|e| map_fat_error(e, path))?;
        let cached = CachedFatTarget {
            first_cluster: file.first_cluster(),
            is_directory: file.is_directory(),
            size: u64::from(file.file_size()),
            data: None,
            metadata: None,
        };
        let result = (cached.is_directory, cached.size);
        self.resolved.insert(path, cached);
        Ok(result)
    }

    /// Opens `path` as the bounded active file handle.
    fn cache_file(&mut self, path: &str) -> FsResult<()> {
        let (is_directory, size) = self.resolve(path)?;
        if is_directory {
            return Err(FsError::NotAFile(path.to_string()));
        }
        if self
            .resolved
            .get(path)
            .is_some_and(|cached| cached.data.is_some())
        {
            return Ok(());
        }
        let first_cluster = self
            .resolved
            .get(path)
            .and_then(|cached| cached.first_cluster);
        let data = FatFileValue::new(&self.fat, first_cluster, size);
        let cached = self
            .resolved
            .get_mut(path)
            .ok_or_else(|| FsError::Filesystem("FAT path cache was not populated".to_string()))?;
        cached.data = Some(data);
        Ok(())
    }
}

impl<T: Read + Seek + Send> TargetFilesystem for FatFilesystem<T> {
    fn open(&mut self, path: &str) -> FsResult<OpenedTarget> {
        let metadata = self.metadata(path)?;
        if metadata.is_dir {
            let cached = self.resolved.take(path).ok_or_else(|| {
                FsError::Filesystem("FAT path cache was not populated".to_string())
            })?;
            Ok(OpenedTarget::directory(path, metadata, cached))
        } else {
            self.cache_file(path)?;
            let cached = self.resolved.take(path).ok_or_else(|| {
                FsError::Filesystem("FAT file cache was not populated".to_string())
            })?;
            Ok(OpenedTarget::file(path, metadata, cached))
        }
    }

    fn read_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<usize> {
        let path = file.path().to_string();
        let cached = file
            .context_mut::<CachedFatTarget>()
            .ok_or_else(|| FsError::Filesystem("FAT received a foreign file handle".to_string()))?;
        let stream = cached
            .data
            .as_mut()
            .ok_or_else(|| FsError::Filesystem("FAT open file has no data stream".to_string()))?;
        read_at_through(stream, &mut self.reader, offset, buffer, |error| {
            map_fat_error(error, &path)
        })
    }

    fn load_open_directory(&mut self, directory: &mut OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let _cached = directory.context_mut::<CachedFatTarget>().ok_or_else(|| {
            FsError::Filesystem("FAT received a foreign directory handle".to_string())
        })?;
        self.read_dir(directory.path())
    }

    fn read(&mut self, path: &str) -> FsResult<Vec<u8>> {
        self.cache_file(path)?;
        let file = self
            .resolved
            .get_mut(path)
            .and_then(|cached| cached.data.as_mut())
            .ok_or_else(|| FsError::Filesystem("FAT file cache was not populated".to_string()))?;
        let length = <FatFileValue as FsReadSeek<T>>::len(file);
        file.rewind();

        read_up_to(length, |buffer| {
            file.read(&mut self.reader, buffer)
                .map_err(|e| map_fat_error(e, path))
        })
    }

    fn read_at(&mut self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.cache_file(path)?;
        let file = self
            .resolved
            .get_mut(path)
            .and_then(|cached| cached.data.as_mut())
            .ok_or_else(|| FsError::Filesystem("FAT file cache was not populated".to_string()))?;
        read_at_through(file, &mut self.reader, offset, buffer, |e| {
            map_fat_error(e, path)
        })
    }

    fn try_exists(&mut self, path: &str) -> FsResult<bool> {
        found(self.resolve(path))
    }

    fn try_is_dir(&mut self, path: &str) -> FsResult<bool> {
        found_and(self.resolve(path), |(is_directory, _)| is_directory)
    }

    fn try_is_file(&mut self, path: &str) -> FsResult<bool> {
        found_and(self.resolve(path), |(is_directory, _)| !is_directory)
    }

    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata> {
        let (is_dir, size) = self.resolve(path)?;
        if let Some(metadata) = self
            .resolved
            .get(path)
            .and_then(|cached| cached.metadata.clone())
        {
            return Ok(metadata);
        }
        let normalized = normalize_path(path);

        // A FatFile carries only kind and size; the timestamps and DOS
        // attributes live in the parent directory's entry.
        let attrs = self.entry_attrs(&normalized);

        let metadata = FsMetadata {
            size: if is_dir { 0 } else { size },
            is_dir,
            created: attrs.created,
            modified: attrs.modified,
            accessed: attrs.accessed,
            readonly: attrs.readonly,
            hidden: attrs.hidden,
            system: attrs.system,
        };
        if let Some(cached) = self.resolved.get_mut(path) {
            cached.metadata = Some(metadata.clone());
        }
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

        let mut dir_entries = dir.dir_entries().map_err(|e| map_fat_error(e, path))?;
        let parent = if normalized.is_empty() || normalized == "/" {
            PathBuf::from("/")
        } else {
            PathBuf::from(normalized.as_ref())
        };

        let mut entries = Vec::new();
        while let Some(entry) = dir_entries
            .try_next(&mut self.reader)
            .map_err(|e| map_fat_error(e, path))?
        {
            let name = entry.name();

            // `.`/`..` are real on-disk entries in FAT, and the volume
            // label is filesystem metadata rather than a child.
            if name == "." || name == ".." || entry.is_volume_id() {
                continue;
            }

            let is_dir = entry.is_directory();
            let size = if is_dir {
                0
            } else {
                u64::from(entry.file_size())
            };
            let attrs = attrs_of(&entry);
            let first_cluster = entry.first_cluster();

            entries.push(FsEntry {
                path: parent.join(&name),
                name,
                flags: FsEntryFlags::empty(),
                // Cluster 0 means "no allocation yet" (an empty file), so
                // it identifies nothing.
                file_id: (first_cluster != 0).then(|| u64::from(first_cluster)),
                metadata: FsMetadata {
                    size,
                    is_dir,
                    created: attrs.created,
                    modified: attrs.modified,
                    accessed: attrs.accessed,
                    readonly: attrs.readonly,
                    hidden: attrs.hidden,
                    system: attrs.system,
                },
            });
        }

        Ok(entries)
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.fat.size())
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
    /// [`crate::boot_backup`]); the fallback is reported through
    /// [`TargetFilesystem::notices`].
    fn open(
        &self,
        mut reader: Box<dyn DeviceReader>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        let backup = boot_backup::find_if_primary_damaged(&mut reader, boot_backup::Family::Fat)
            .map_err(FsError::Io)?;
        reader
            .seek(std::io::SeekFrom::Start(0))
            .map_err(FsError::Io)?;
        match backup {
            Some(backup) => {
                let mut fs = FatFilesystem::new(backup.apply(reader))?;
                fs.notices.push(backup.notice());
                Ok(Box::new(fs))
            }
            None => Ok(Box::new(FatFilesystem::new(reader)?)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fsmnt_testkit::CountingReader;
    use fsmnt_testkit::fat::{THREE_CLUSTER_FILE_PATH, three_cluster_fat16_image};
    use std::io::Cursor;

    #[test]
    fn driver_supports_every_fat_width_and_nothing_else() {
        crate::test_support::assert_supports_exactly(
            &FatDriver,
            &[
                DetectedBootSector::Fat12,
                DetectedBootSector::Fat16,
                DetectedBootSector::Fat32,
            ],
        );
    }

    #[test]
    fn driver_name_is_stable() {
        assert_eq!(FatDriver.name(), "fat");
    }

    #[test]
    fn opening_a_non_fat_image_fails() {
        let reader = Box::new(Cursor::new(vec![0u8; 4096]));
        assert!(
            FatDriver.open(reader, DetectedBootSector::Fat32).is_err(),
            "an all-zero image must not parse as FAT"
        );
    }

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
        let mut first = fs
            .open(THREE_CLUSTER_FILE_PATH)
            .expect("first open")
            .into_file()
            .expect("regular file");
        let mut second = fs
            .open(THREE_CLUSTER_FILE_PATH)
            .expect("second open")
            .into_file()
            .expect("regular file");

        let mut later = [0_u8; 24];
        let mut earlier = [0_u8; 16];
        fs.read_open_file(&mut second, 1_000, &mut later)
            .expect("second handle read");
        fs.read_open_file(&mut first, 500, &mut earlier)
            .expect("first handle read");
        assert_eq!(&later, &payload[1_000..1_024]);
        assert_eq!(&earlier, &payload[500..516]);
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
