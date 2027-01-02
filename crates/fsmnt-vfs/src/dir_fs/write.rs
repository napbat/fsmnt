//! Changes to the host directory.

use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use super::{DirFilesystem, io_error, metadata_from_std, native_file};
use crate::filesystem::{FsError, FsResult, MetadataChange, OpenedFile, WritableFilesystem};

impl DirFilesystem {
    /// Resolve a path whose name can change, so not the root itself.
    fn resolve_name(&self, path: &str) -> FsResult<PathBuf> {
        let resolved = self.resolve(path)?;
        if resolved == self.root {
            return Err(FsError::InvalidPath(path.to_string()));
        }
        Ok(resolved)
    }

    fn open_with(&self, path: &str, options: &OpenOptions) -> FsResult<OpenedFile> {
        let file = options
            .open(self.resolve_name(path)?)
            .map_err(|e| io_error(path, e))?;
        let metadata = file.metadata().map_err(|e| io_error(path, e))?;
        Ok(OpenedFile::new(path, metadata_from_std(&metadata), file))
    }
}

impl WritableFilesystem for DirFilesystem {
    fn open_writable(&mut self, path: &str) -> FsResult<OpenedFile> {
        self.open_with(path, OpenOptions::new().read(true).write(true))
    }

    fn create_file(&mut self, path: &str) -> FsResult<OpenedFile> {
        self.open_with(
            path,
            OpenOptions::new().read(true).write(true).create_new(true),
        )
    }

    fn write_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        data: &[u8],
    ) -> FsResult<usize> {
        let native = native_file(file)?;
        native
            .seek(SeekFrom::Start(offset))
            .and_then(|_| native.write(data))
            .map_err(|e| io_error(file.path(), e))
    }

    fn sync_open_file(&mut self, file: &mut OpenedFile) -> FsResult<()> {
        native_file(file)?
            .sync_all()
            .map_err(|e| io_error(file.path(), e))
    }

    fn set_file_size(&mut self, path: &str, size: u64) -> FsResult<()> {
        OpenOptions::new()
            .write(true)
            .open(self.resolve_name(path)?)
            .and_then(|file| file.set_len(size))
            .map_err(|e| io_error(path, e))
    }

    fn set_open_file_size(&mut self, file: &mut OpenedFile, size: u64) -> FsResult<()> {
        native_file(file)?
            .set_len(size)
            .map_err(|e| io_error(file.path(), e))
    }

    fn set_metadata(&mut self, path: &str, change: &MetadataChange) -> FsResult<()> {
        let resolved = self.resolve(path)?;
        let current = fs::metadata(&resolved).map_err(|e| io_error(path, e))?;
        let mut times = FileTimes::new();
        if let Some(accessed) = change.accessed {
            times = times.set_accessed(SystemTime::from(accessed));
        }
        if let Some(modified) = change.modified {
            times = times.set_modified(SystemTime::from(modified));
        }
        if change.accessed.is_some() || change.modified.is_some() {
            open_for_times(&resolved)
                .and_then(|file| file.set_times(times))
                .map_err(|e| io_error(path, e))?;
        }
        if let Some(readonly) = change.readonly {
            let mut permissions = current.permissions();
            if permissions.readonly() != readonly {
                set_readonly(&mut permissions, readonly);
                fs::set_permissions(&resolved, permissions).map_err(|e| io_error(path, e))?;
            }
        }
        Ok(())
    }

    fn create_directory(&mut self, path: &str) -> FsResult<()> {
        fs::create_dir(self.resolve_name(path)?).map_err(|e| io_error(path, e))
    }

    fn remove_file(&mut self, path: &str) -> FsResult<()> {
        let resolved = self.resolve_name(path)?;
        let metadata = fs::symlink_metadata(&resolved).map_err(|e| io_error(path, e))?;
        if metadata.is_dir() {
            return Err(FsError::NotAFile(path.to_string()));
        }
        fs::remove_file(resolved).map_err(|e| io_error(path, e))
    }

    fn remove_directory(&mut self, path: &str) -> FsResult<()> {
        let resolved = self.resolve_name(path)?;
        let metadata = fs::symlink_metadata(&resolved).map_err(|e| io_error(path, e))?;
        if !metadata.is_dir() {
            return Err(FsError::NotADirectory(path.to_string()));
        }
        fs::remove_dir(resolved).map_err(|e| io_error(path, e))
    }

    fn rename(&mut self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        let source = self.resolve_name(from)?;
        let target = self.resolve_name(to)?;
        // The host has no portable rename that refuses to replace, so another
        // program can create `to` between the check and the rename.
        if !replace && fs::symlink_metadata(&target).is_ok() && !is_same_name(&source, &target) {
            return Err(FsError::AlreadyExists(to.to_string()));
        }
        fs::rename(source, target).map_err(|e| io_error(from, e))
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

/// Open a file or directory with the right to set its times.
#[cfg(windows)]
fn open_for_times(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    // Windows opens a directory only with this flag.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

/// Open a file or directory. The owner can set its times through any handle.
#[cfg(not(windows))]
fn open_for_times(path: &Path) -> std::io::Result<File> {
    File::open(path)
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
