//! Changes to the host directory.

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use fsmnt_hostfile::HostFile;
use fsmnt_parser_core::io::WriteAt as _;

use super::{DirFilesystem, io_error, metadata_from_std, native_file};
use crate::{
    AttributeWrite, DetailChange, FileRef, FsError, FsResult, MetadataChange, NewEntry, OpenedFile,
    WritableFilesystem,
};

impl DirFilesystem {
    /// Resolve a path whose name can change, so not the root itself.
    pub(super) fn resolve_name(&self, path: &str) -> FsResult<PathBuf> {
        let resolved = self.resolve(path)?;
        if resolved == self.root {
            return Err(FsError::InvalidPath(path.to_string()));
        }
        Ok(resolved)
    }

    fn open_with(&self, path: &str, options: &mut OpenOptions) -> FsResult<OpenedFile> {
        opened(path, HostFile::open_with(options, self.resolve_name(path)?))
    }
}

impl WritableFilesystem for DirFilesystem {
    fn open_writable(&self, path: &str) -> FsResult<OpenedFile> {
        self.open_with(path, OpenOptions::new().read(true).write(true))
    }

    fn create_file(&self, path: &str) -> FsResult<OpenedFile> {
        self.open_with(
            path,
            OpenOptions::new().read(true).write(true).create_new(true),
        )
    }

    fn write_open_file(&self, file: &OpenedFile, offset: u64, data: &[u8]) -> FsResult<usize> {
        native_file(file)?
            .write_at(offset, data)
            .map_err(|e| io_error(file.path(), e))
    }

    fn sync_open_file(&self, file: &OpenedFile) -> FsResult<()> {
        native_file(file)?
            .file()
            .sync_all()
            .map_err(|e| io_error(file.path(), e))
    }

    fn set_file_size(&self, path: &str, size: u64) -> FsResult<()> {
        OpenOptions::new()
            .write(true)
            .open(self.resolve_name(path)?)
            .and_then(|file| file.set_len(size))
            .map_err(|e| io_error(path, e))
    }

    fn set_open_file_size(&self, file: &OpenedFile, size: u64) -> FsResult<()> {
        native_file(file)?
            .file()
            .set_len(size)
            .map_err(|e| io_error(file.path(), e))
    }

    /// Makes the changes of the whole volume of the host durable, also those of other
    /// programs.
    ///
    /// Linux and macOS do this for the volume of the root. If the directory also has other
    /// volumes below it, their changes stay with the host. Windows lets only an administrator
    /// flush a volume. For each other user this does nothing, and the host stores new names
    /// and attributes some seconds later. [`sync_open_file`](Self::sync_open_file) needs no
    /// such right, so the content of a file is durable after it on each system.
    fn sync(&self) -> FsResult<()> {
        self.host_sync()
    }

    fn set_metadata(&self, path: &str, change: &MetadataChange) -> FsResult<()> {
        if change.accessed.is_some() || change.modified.is_some() {
            self.change_times(path, change)?;
        }
        if let Some(readonly) = change.readonly {
            let resolved = self.resolve(path)?;
            // A link has no rights of its own.
            let current = if cfg!(unix) {
                fs::symlink_metadata(&resolved)
            } else {
                fs::metadata(&resolved)
            };
            let current = current.map_err(|e| io_error(path, e))?;
            let mut permissions = current.permissions();
            if !current.is_symlink() && permissions.readonly() != readonly {
                set_readonly(&mut permissions, readonly);
                fs::set_permissions(&resolved, permissions).map_err(|e| io_error(path, e))?;
            }
        }
        Ok(())
    }

    fn create_directory(&self, path: &str) -> FsResult<()> {
        fs::create_dir(self.resolve_name(path)?).map_err(|e| io_error(path, e))
    }

    fn remove_file(&self, path: &str) -> FsResult<()> {
        let resolved = self.resolve_name(path)?;
        let metadata = fs::symlink_metadata(&resolved).map_err(|e| io_error(path, e))?;
        if metadata.is_dir() {
            return Err(FsError::NotAFile(path.to_string()));
        }
        fs::remove_file(resolved).map_err(|e| io_error(path, e))
    }

    fn remove_directory(&self, path: &str) -> FsResult<()> {
        let resolved = self.resolve_name(path)?;
        let metadata = fs::symlink_metadata(&resolved).map_err(|e| io_error(path, e))?;
        if !metadata.is_dir() {
            return Err(FsError::NotADirectory(path.to_string()));
        }
        fs::remove_dir(resolved).map_err(|e| io_error(path, e))
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        let source = self.resolve_name(from)?;
        let target = self.resolve_name(to)?;
        // The host has no portable rename that refuses to replace, so another
        // program can create `to` between the check and the rename.
        if !replace && fs::symlink_metadata(&target).is_ok() && !is_same_name(&source, &target) {
            return Err(FsError::AlreadyExists(to.to_string()));
        }
        fs::rename(source, target).map_err(|e| io_error(from, e))
    }

    fn set_details(&self, file: FileRef<'_>, change: &DetailChange) -> FsResult<()> {
        self.change_details(file, change)
    }

    fn set_attribute(
        &self,
        file: FileRef<'_>,
        name: &[u8],
        value: &[u8],
        write: AttributeWrite,
    ) -> FsResult<bool> {
        self.change_attribute(file, name, value, write)
    }

    fn remove_attribute(&self, file: FileRef<'_>, name: &[u8]) -> FsResult<bool> {
        self.drop_attribute(file, name)
    }

    fn open_stream_writable(
        &self,
        file: FileRef<'_>,
        name: &str,
        create: bool,
    ) -> FsResult<OpenedFile> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(create);
        self.host_stream(file, name, &mut options)
    }

    fn remove_stream(&self, file: FileRef<'_>, name: &str) -> FsResult<()> {
        self.drop_stream(file, name)
    }

    fn set_security_descriptor(&self, file: FileRef<'_>, descriptor: &[u8]) -> FsResult<()> {
        self.change_security(file, descriptor)
    }

    /// A program can see the entry for a moment before it has all its attributes. On Unix,
    /// it has no rights for others until then.
    fn create_entry(&self, path: &str, new: &NewEntry<'_>) -> FsResult<Option<OpenedFile>> {
        self.make_entry(path, new)
    }

    fn create_link(&self, existing: FileRef<'_>, path: &str) -> FsResult<()> {
        self.make_link(existing, path)
    }
}

/// Whether two existing paths are one directory entry, as `foo` and `Foo` are
/// on a host that ignores case.
fn is_same_name(first: &Path, second: &Path) -> bool {
    // A link and its target have one canonical path, but two entries.
    !first.is_symlink()
        && !second.is_symlink()
        && first
            .canonicalize()
            .is_ok_and(|first| second.canonicalize().is_ok_and(|second| first == second))
}

/// Take the write permission from everyone, or give it to the owner.
#[cfg(unix)]
fn set_readonly(permissions: &mut fs::Permissions, readonly: bool) {
    use std::os::unix::fs::PermissionsExt;

    let mode = permissions.mode();
    permissions.set_mode(if readonly {
        mode & !0o222
    } else {
        mode | 0o200
    });
}

#[cfg(not(unix))]
fn set_readonly(permissions: &mut fs::Permissions, readonly: bool) {
    permissions.set_readonly(readonly);
}

/// Make a handle from a file of the host.
pub(super) fn opened(path: &str, file: std::io::Result<HostFile>) -> FsResult<OpenedFile> {
    let file = file.map_err(|e| io_error(path, e))?;
    let metadata = file.file().metadata().map_err(|e| io_error(path, e))?;
    Ok(OpenedFile::new(path, metadata_from_std(&metadata), file)?)
}
