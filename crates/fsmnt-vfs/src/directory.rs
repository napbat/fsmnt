//! Host-directory filesystem backend.
//!
//! [`DirFilesystem`] exposes a directory on the host as a
//! [`TargetFilesystem`], letting the standalone CLI mount any folder as a
//! volume.  Paths that name something above the root directory are rejected.

mod write;

use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Utc};

use crate::{
    FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, OpenedDirectory, OpenedFile,
    OpenedTarget, TargetFilesystem, WritableFilesystem,
};

/// Convert [`SystemTime`] to `DateTime<Utc>`.
fn system_time_to_datetime(st: SystemTime) -> DateTime<Utc> {
    DateTime::<Utc>::from(st)
}

/// Map an [`io::Error`] to the corresponding [`FsError`], attaching `path`
/// for the not-found / permission cases.
fn io_error(path: &str, e: io::Error) -> FsError {
    match e.kind() {
        io::ErrorKind::NotFound => FsError::NotFound(path.to_string()),
        io::ErrorKind::PermissionDenied => FsError::PermissionDenied(path.to_string()),
        io::ErrorKind::AlreadyExists => FsError::AlreadyExists(path.to_string()),
        io::ErrorKind::DirectoryNotEmpty => FsError::DirectoryNotEmpty(path.to_string()),
        io::ErrorKind::ReadOnlyFilesystem => FsError::ReadOnly(path.to_string()),
        _ => FsError::Io(e),
    }
}

/// The bytes that the file uses on the disk.
#[cfg(unix)]
fn allocated_bytes(meta: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;

    /// The unit of `st_blocks`, whatever the block size of the filesystem is.
    const UNIT: u64 = 512;
    meta.blocks().checked_mul(UNIT)
}

/// Windows only tells the size on the disk through a call for each file.
#[cfg(not(unix))]
fn allocated_bytes(_meta: &std::fs::Metadata) -> Option<u64> {
    None
}

/// Build [`FsMetadata`] from std filesystem metadata.
fn metadata_from_std(meta: &std::fs::Metadata) -> FsMetadata {
    FsMetadata {
        size: meta.len(),
        allocated: allocated_bytes(meta),
        is_dir: meta.is_dir(),
        // The host follows its links.
        is_symlink: false,
        created: meta.created().ok().map(system_time_to_datetime),
        modified: meta.modified().ok().map(system_time_to_datetime),
        accessed: meta.accessed().ok().map(system_time_to_datetime),
        readonly: meta.permissions().readonly(),
        hidden: false,
        system: false,
    }
}

/// A [`TargetFilesystem`] backed by a directory on the host filesystem.
///
/// All target paths are resolved relative to the root directory.  Path
/// components that would escape the root (`..`, absolute prefixes, drive
/// letters) are rejected with [`FsError::InvalidPath`].
#[derive(Debug)]
pub struct DirFilesystem {
    root: PathBuf,
    writable: bool,
}

impl DirFilesystem {
    /// Create a read-only filesystem rooted at `root`.
    ///
    /// The root is not validated here; operations fail with
    /// [`FsError::NotFound`] if it does not exist.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            writable: false,
        }
    }

    /// Create a filesystem rooted at `root` that can also change the directory.
    ///
    /// Like a read, a change follows a symbolic link in the directory, also to
    /// a target outside of it.
    pub fn new_writable(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            writable: true,
        }
    }

    /// The root directory this filesystem serves.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve a target path to a host path under the root.
    ///
    /// Rejects `..` components, drive-letter prefixes, and anything else
    /// that could escape the root.
    fn resolve(&self, path: &str) -> FsResult<PathBuf> {
        let normalized = path.replace('\\', "/");
        let mut resolved = self.root.clone();
        for component in normalized.split('/') {
            if component.is_empty() || component == "." {
                continue;
            }
            if component == ".." || component.contains(':') {
                return Err(FsError::InvalidPath(path.to_string()));
            }
            resolved.push(component);
        }
        Ok(resolved)
    }
}

/// The native file of a handle that this filesystem opened.
fn native_file(file: &mut OpenedFile) -> FsResult<&mut std::fs::File> {
    file.context_mut().ok_or_else(|| {
        FsError::Filesystem("directory filesystem received a foreign file handle".to_string())
    })
}

impl TargetFilesystem for DirFilesystem {
    fn writer(&mut self) -> Option<&mut dyn WritableFilesystem> {
        self.writable.then_some(self)
    }

    fn open(&mut self, path: &str) -> FsResult<OpenedTarget> {
        let resolved = self.resolve(path)?;
        let metadata = std::fs::metadata(&resolved).map_err(|e| io_error(path, e))?;
        let target_metadata = metadata_from_std(&metadata);
        if metadata.is_dir() {
            Ok(OpenedTarget::directory(path, target_metadata, resolved))
        } else if metadata.is_file() {
            let file = std::fs::File::open(&resolved).map_err(|e| io_error(path, e))?;
            Ok(OpenedTarget::file(path, target_metadata, file))
        } else {
            Err(FsError::NotAFile(path.to_string()))
        }
    }

    fn read_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<usize> {
        let path = file.path().to_string();
        let native = native_file(file)?;
        native
            .seek(SeekFrom::Start(offset))
            .map_err(|e| io_error(&path, e))?;
        native.read(buffer).map_err(|e| io_error(&path, e))
    }

    fn load_open_directory(&mut self, directory: &mut OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let path = directory.path().to_string();
        let resolved = directory.context_mut::<PathBuf>().ok_or_else(|| {
            FsError::Filesystem(
                "directory filesystem received a foreign directory handle".to_string(),
            )
        })?;
        read_host_directory(resolved, &path)
    }

    fn read(&mut self, path: &str) -> FsResult<Vec<u8>> {
        let resolved = self.resolve(path)?;
        std::fs::read(&resolved).map_err(|e| io_error(path, e))
    }

    fn read_at(&mut self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let resolved = self.resolve(path)?;
        let mut file = std::fs::File::open(&resolved).map_err(|e| io_error(path, e))?;
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| io_error(path, e))?;
        file.read(buffer).map_err(|e| io_error(path, e))
    }

    fn try_exists(&mut self, path: &str) -> FsResult<bool> {
        let resolved = self.resolve(path)?;
        resolved.try_exists().map_err(|e| io_error(path, e))
    }

    fn try_is_dir(&mut self, path: &str) -> FsResult<bool> {
        let resolved = self.resolve(path)?;
        match std::fs::metadata(&resolved) {
            Ok(meta) => Ok(meta.is_dir()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_error(path, e)),
        }
    }

    fn try_is_file(&mut self, path: &str) -> FsResult<bool> {
        let resolved = self.resolve(path)?;
        match std::fs::metadata(&resolved) {
            Ok(meta) => Ok(meta.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_error(path, e)),
        }
    }

    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata> {
        let resolved = self.resolve(path)?;
        let meta = std::fs::metadata(&resolved).map_err(|e| io_error(path, e))?;
        Ok(metadata_from_std(&meta))
    }

    fn read_dir(&mut self, path: &str) -> FsResult<Vec<FsEntry>> {
        let resolved = self.resolve(path)?;
        read_host_directory(&resolved, path)
    }

    fn total_size(&self) -> Option<u64> {
        fs4::total_space(&self.root).ok()
    }

    fn free_space(&mut self) -> Option<u64> {
        fs4::available_space(&self.root).ok()
    }
}

fn read_host_directory(resolved: &Path, path: &str) -> FsResult<Vec<FsEntry>> {
    let entries = std::fs::read_dir(resolved).map_err(|e| io_error(path, e))?;

    let mut result = Vec::new();
    for entry in entries {
        let entry = entry.map_err(FsError::Io)?;
        let meta = entry.metadata().map_err(FsError::Io)?;
        result.push(FsEntry {
            name: entry.file_name().to_string_lossy().into_owned(),
            path: entry.path(),
            flags: FsEntryFlags::empty(),
            // The hard links of a file share its number. Other systems tell it
            // only for an open file.
            #[cfg(unix)]
            file_id: Some(std::os::unix::fs::MetadataExt::ino(&meta)),
            #[cfg(not(unix))]
            file_id: None,
            metadata: metadata_from_std(&meta),
        });
    }
    Ok(result)
}

#[cfg(test)]
mod tests;
