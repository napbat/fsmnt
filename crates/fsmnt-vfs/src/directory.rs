//! Host-directory filesystem backend.
//!
//! [`DirFilesystem`] exposes a directory on the host as a
//! [`TargetFilesystem`], letting the standalone CLI mount any folder as a
//! volume.  Paths that name something above the root directory are rejected.

mod details;
mod list;
mod write;

use std::io;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

use chrono::{DateTime, Utc};

use fsmnt_hostfile::HostFile;
use fsmnt_parser_core::io::ReadAt as _;

use self::list::HostDirectory;
use crate::{
    AttributeEntry, DetailMask, FileRef, FsDetails, FsEntry, FsError, FsMetadata, FsResult,
    ListDetail, ListEntry, ListOutcome, ListPosition, OpenedDirectory, OpenedFile, OpenedTarget,
    StreamEntry, TargetFilesystem, VolumeInfo, WritableFilesystem,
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
    /// The device of the root. Another device can have the same file identifiers.
    device: OnceLock<u64>,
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
            device: OnceLock::new(),
        }
    }

    /// Create a filesystem rooted at `root` that can also change the directory.
    ///
    /// A read and a write of a file follow a symbolic link, also to a target outside of the
    /// directory. A removal, a rename and [`FileRef::Path`] are about the link itself, and
    /// on Unix so is a change of the times.
    pub fn new_writable(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            writable: true,
            device: OnceLock::new(),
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
fn native_file(file: &OpenedFile) -> FsResult<&HostFile> {
    file.context()
}

impl TargetFilesystem for DirFilesystem {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        self.writable.then_some(self)
    }

    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        let resolved = self.resolve(path)?;
        let metadata = std::fs::metadata(&resolved).map_err(|e| io_error(path, e))?;
        let target_metadata = metadata_from_std(&metadata);
        if metadata.is_dir() {
            let directory = HostDirectory::open(resolved).map_err(|e| io_error(path, e))?;
            Ok(OpenedTarget::directory(path, target_metadata, directory)?)
        } else if metadata.is_file() {
            let file = HostFile::open(&resolved).map_err(|e| io_error(path, e))?;
            Ok(OpenedTarget::file(path, target_metadata, file)?)
        } else {
            Err(FsError::NotAFile(path.to_string()))
        }
    }

    fn read_open_file(&self, file: &OpenedFile, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        native_file(file)?
            .read_at(offset, buffer)
            .map_err(|e| io_error(file.path(), e))
    }

    fn load_open_directory(&self, directory: &OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let opened: &HostDirectory = directory.context()?;
        list::read_all(opened.path(), directory.path())
    }

    fn list_open_directory(
        &self,
        directory: &OpenedDirectory,
        from: ListPosition,
        detail: ListDetail,
        visit: &mut dyn FnMut(&ListEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<ListOutcome> {
        let opened: &HostDirectory = directory.context()?;
        opened.list(directory.path(), from, detail, visit)
    }

    /// Unlike [`metadata`](Self::metadata), this does not follow a link.
    fn details(&self, file: FileRef<'_>, want: DetailMask) -> FsResult<FsDetails> {
        self.host_details(file, want)
    }

    fn read_link(&self, path: &str) -> FsResult<Vec<u8>> {
        let target = std::fs::read_link(self.resolve(path)?).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                io_error(path, error)
            } else {
                FsError::InvalidPath(path.to_string())
            }
        })?;
        Ok(target.into_os_string().into_encoded_bytes())
    }

    fn list_attributes(
        &self,
        file: FileRef<'_>,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        self.host_attributes(file, visit)
    }

    fn attribute_size(&self, file: FileRef<'_>, name: &[u8]) -> FsResult<Option<u64>> {
        let value = self.host_attribute(file, name)?;
        Ok(value.map(|value| value.len() as u64))
    }

    fn read_attribute(
        &self,
        file: FileRef<'_>,
        name: &[u8],
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<Option<usize>> {
        let value = self.host_attribute(file, name)?;
        Ok(value
            .map(|value| value.read_at(offset, buffer))
            .transpose()?)
    }

    fn list_streams(
        &self,
        file: FileRef<'_>,
        visit: &mut dyn FnMut(&StreamEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        self.host_streams(file, visit)
    }

    fn open_stream(&self, file: FileRef<'_>, name: &str) -> FsResult<OpenedFile> {
        self.host_stream(file, name, std::fs::OpenOptions::new().read(true))
    }

    fn security_descriptor(&self, file: FileRef<'_>) -> FsResult<Option<Vec<u8>>> {
        self.host_security(file)
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        self.host_volume()
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        let resolved = self.resolve(path)?;
        std::fs::read(&resolved).map_err(|e| io_error(path, e))
    }

    fn read_at(&self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let resolved = self.resolve(path)?;
        HostFile::open(&resolved)
            .and_then(|file| file.read_at(offset, buffer))
            .map_err(|e| io_error(path, e))
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        let resolved = self.resolve(path)?;
        resolved.try_exists().map_err(|e| io_error(path, e))
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        let resolved = self.resolve(path)?;
        match std::fs::metadata(&resolved) {
            Ok(meta) => Ok(meta.is_dir()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_error(path, e)),
        }
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        let resolved = self.resolve(path)?;
        match std::fs::metadata(&resolved) {
            Ok(meta) => Ok(meta.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io_error(path, e)),
        }
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        let resolved = self.resolve(path)?;
        let meta = std::fs::metadata(&resolved).map_err(|e| io_error(path, e))?;
        Ok(metadata_from_std(&meta))
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        let resolved = self.resolve(path)?;
        list::read_all(&resolved, path)
    }

    fn total_size(&self) -> Option<u64> {
        fs4::total_space(&self.root).ok()
    }

    fn free_space(&self) -> Option<u64> {
        fs4::available_space(&self.root).ok()
    }
}

#[cfg(test)]
mod tests;
