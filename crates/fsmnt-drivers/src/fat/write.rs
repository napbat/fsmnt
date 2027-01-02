//! The FAT adapter over a source that can change.

use std::io::{Read, Seek, Write};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use fs_fat::{FatAttributeChange, FatAttributes, FatHandle, FatTime, FatWriter};
use fsmnt_vfs::{
    FsEntry, FsError, FsMetadata, FsResult, MetadataChange, OpenedDirectory, OpenedFile,
    OpenedTarget, TargetFilesystem, WritableFilesystem, normalize_path,
};
use tracing::warn;

use super::{FatFilesystem, list, map_fat_error};
use crate::adapter::TargetCache;

/// A FAT volume that can change its source.
///
/// Reads through a path use the [`FatFilesystem`] inside. Reads and writes
/// through an open handle use the [`FatWriter`], which finds the file of a
/// handle also after a move or a removal.
///
/// The drop ends the changes: it frees the space of removed files that were
/// still open, and marks the volume as clean.
pub struct WritableFatFilesystem<T: Read + Write + Seek> {
    volume: FatFilesystem<T>,
    writer: FatWriter,
}

impl<T: Read + Write + Seek> std::fmt::Debug for WritableFatFilesystem<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WritableFatFilesystem")
            .field("volume", &self.volume)
            .finish_non_exhaustive()
    }
}

impl<T: Read + Write + Seek> WritableFatFilesystem<T> {
    /// Open a FAT volume from `device` (offset 0 = start of the volume).
    ///
    /// # Errors
    ///
    /// Returns an error if the volume is not FAT, or if its layout is not safe
    /// to change.
    pub fn new(device: T) -> FsResult<Self> {
        let mut volume = FatFilesystem::new(device)?;
        let writer = FatWriter::new(&mut volume.reader).map_err(|e| map_fat_error(e, "<root>"))?;
        if writer.was_dirty() {
            volume.notices.push(
                "The last program did not close this FAT volume. It can have errors, so check it."
                    .to_string(),
            );
        }
        Ok(Self { volume, writer })
    }

    /// Run a change of the object at `path`, and forget what was read before.
    fn change<R>(
        &mut self,
        path: &str,
        operation: impl FnOnce(&mut FatWriter, &mut T) -> fs_fat::Result<R>,
    ) -> FsResult<R> {
        self.volume.resolved = TargetCache::new("FAT");
        operation(&mut self.writer, &mut self.volume.reader).map_err(|e| map_fat_error(e, path))
    }
}

impl<T: Read + Write + Seek> Drop for WritableFatFilesystem<T> {
    fn drop(&mut self) {
        if let Err(error) = self.writer.finish(&mut self.volume.reader) {
            warn!(%error, "could not close a FAT volume; it needs a check");
        }
    }
}

/// The present time. A computer with a wrong clock gets the start of 1980.
fn now() -> FatTime {
    FatTime::try_from(SystemTime::now()).unwrap_or_default()
}

/// Convert a new time. FAT cannot store a time before 1980 or after 2107.
fn storable(time: Option<DateTime<Utc>>) -> Option<FatTime> {
    time.and_then(|time| FatTime::try_from(time).ok())
}

fn file_handle(file: &mut OpenedFile) -> FsResult<&FatHandle> {
    file.context_mut()
        .map(|handle| &*handle)
        .ok_or_else(|| FsError::Filesystem("FAT received a foreign file handle".to_string()))
}

impl<T: Read + Write + Seek + Send> TargetFilesystem for WritableFatFilesystem<T> {
    fn writer(&mut self) -> Option<&mut dyn WritableFilesystem> {
        Some(self)
    }

    fn open(&mut self, path: &str) -> FsResult<OpenedTarget> {
        let metadata = self.volume.metadata(path)?;
        let handle = self
            .writer
            .open(&mut self.volume.reader, &normalize_path(path))
            .map_err(|e| map_fat_error(e, path))?;
        Ok(if metadata.is_dir {
            OpenedTarget::directory(path, metadata, handle)
        } else {
            OpenedTarget::file(path, metadata, handle)
        })
    }

    fn read_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<usize> {
        let handle = file_handle(file)?;
        self.writer
            .read(&mut self.volume.reader, handle, offset, buffer)
            .map_err(|e| map_fat_error(e, file.path()))
    }

    fn load_open_directory(&mut self, directory: &mut OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let handle = directory.context_mut::<FatHandle>().ok_or_else(|| {
            FsError::Filesystem("FAT received a foreign directory handle".to_string())
        })?;
        let entries = self
            .writer
            .dir_entries(handle)
            .map_err(|e| map_fat_error(e, directory.path()))?;
        list(entries, &mut self.volume.reader, directory.path())
    }

    fn read(&mut self, path: &str) -> FsResult<Vec<u8>> {
        self.volume.read(path)
    }

    fn read_at(&mut self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.volume.read_at(path, offset, buffer)
    }

    fn try_exists(&mut self, path: &str) -> FsResult<bool> {
        self.volume.try_exists(path)
    }

    fn try_is_dir(&mut self, path: &str) -> FsResult<bool> {
        self.volume.try_is_dir(path)
    }

    fn try_is_file(&mut self, path: &str) -> FsResult<bool> {
        self.volume.try_is_file(path)
    }

    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata> {
        self.volume.metadata(path)
    }

    fn read_dir(&mut self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.volume.read_dir(path)
    }

    fn total_size(&self) -> Option<u64> {
        self.volume.total_size()
    }

    fn free_space(&mut self) -> Option<u64> {
        let clusters = self.writer.free_clusters(&mut self.volume.reader).ok()?;
        Some(u64::from(clusters) * u64::from(self.writer.fat().cluster_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        self.volume.volume_uuid()
    }

    fn notices(&self) -> Vec<String> {
        self.volume.notices()
    }
}

/// The writer gets each path as it is. [`normalize_path`] would cut `a:` from
/// the name `a:b`, and the file would get another name.
impl<T: Read + Write + Seek + Send> WritableFilesystem for WritableFatFilesystem<T> {
    fn open_writable(&mut self, path: &str) -> FsResult<OpenedFile> {
        let file = self.open(path)?.into_file()?;
        if file.metadata().readonly {
            return Err(FsError::PermissionDenied(path.to_string()));
        }
        Ok(file)
    }

    fn create_file(&mut self, path: &str) -> FsResult<OpenedFile> {
        let handle = self.change(path, |writer, device| {
            writer.create_file(device, path, now())
        })?;
        Ok(OpenedFile::new(path, self.volume.metadata(path)?, handle))
    }

    fn write_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        data: &[u8],
    ) -> FsResult<usize> {
        let handle = file_handle(file)?.clone();
        self.change(file.path(), |writer, device| {
            writer.write(device, &handle, offset, data, now())
        })
    }

    fn sync_open_file(&mut self, file: &mut OpenedFile) -> FsResult<()> {
        file_handle(file)?;
        self.change(file.path(), FatWriter::flush)
    }

    fn set_file_size(&mut self, path: &str, size: u64) -> FsResult<()> {
        let mut file = self.open_writable(path)?;
        self.set_open_file_size(&mut file, size)
    }

    fn set_open_file_size(&mut self, file: &mut OpenedFile, size: u64) -> FsResult<()> {
        let handle = file_handle(file)?.clone();
        self.change(file.path(), |writer, device| {
            writer.set_size(device, &handle, size, now())
        })
    }

    fn set_metadata(&mut self, path: &str, change: &MetadataChange) -> FsResult<()> {
        let mut update = FatAttributeChange {
            created: storable(change.created),
            modified: storable(change.modified),
            accessed: storable(change.accessed),
            ..FatAttributeChange::default()
        };
        for (value, attribute) in [
            (change.readonly, FatAttributes::READ_ONLY),
            (change.hidden, FatAttributes::HIDDEN),
            (change.system, FatAttributes::SYSTEM),
        ] {
            match value {
                Some(true) => update.set |= attribute,
                Some(false) => update.clear |= attribute,
                None => {}
            }
        }
        self.change(path, |writer, device| {
            writer.set_attributes(device, path, &update)
        })
    }

    fn create_directory(&mut self, path: &str) -> FsResult<()> {
        self.change(path, |writer, device| {
            writer.create_directory(device, path, now())
        })
    }

    fn remove_file(&mut self, path: &str) -> FsResult<()> {
        self.change(path, |writer, device| writer.remove_file(device, path))
    }

    fn remove_directory(&mut self, path: &str) -> FsResult<()> {
        self.change(path, |writer, device| writer.remove_directory(device, path))
    }

    fn rename(&mut self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        self.change(from, |writer, device| {
            writer.rename(device, from, to, replace)
        })
        .map_err(|error| match error {
            FsError::AlreadyExists(_) => FsError::AlreadyExists(to.to_string()),
            FsError::DirectoryNotEmpty(_) => FsError::DirectoryNotEmpty(to.to_string()),
            FsError::InvalidPath(_) => FsError::InvalidPath(to.to_string()),
            error => error,
        })
    }
}
