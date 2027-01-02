//! What a host tells about a file beside its content.

use std::fs;
use std::io;
use std::ops::ControlFlow;
use std::path::PathBuf;

use fsmnt_hostfile::HostFile;

use super::{DirFilesystem, HostDirectory, io_error, native_file};
use crate::{
    AttributeEntry, AttributeWrite, Detail, DetailChange, DetailMask, FileRef, FsDetails, FsError,
    FsResult, MetadataChange, NewEntry, NewKind, OpenedFile, StreamEntry, VolumeInfo,
    WritableFilesystem as _,
};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
use self::unix as host;
#[cfg(windows)]
use self::windows as host;

/// The bits of `chmod`.
const MODE_BITS: u16 = 0o7777;

/// A file of the host. A path that is a link stands for the link.
pub(super) enum HostRef<'a> {
    Path(PathBuf),
    File(&'a HostFile),
}

/// Maps an error of the host. A host says with these numbers that its filesystem has no
/// place for the data.
fn map(path: &str, operation: &'static str) -> impl FnOnce(io::Error) -> FsError {
    move |error| match error.kind() {
        io::ErrorKind::Unsupported => FsError::Unsupported(operation),
        io::ErrorKind::InvalidInput => FsError::InvalidArgument,
        io::ErrorKind::StorageFull | io::ErrorKind::ArgumentListTooLong => FsError::NoSpace,
        _ => io_error(path, error),
    }
}

impl DirFilesystem {
    fn host_ref<'a>(&self, file: FileRef<'a>) -> FsResult<HostRef<'a>> {
        Ok(match file {
            FileRef::Path(path) => HostRef::Path(self.resolve(path)?),
            FileRef::File(file) => HostRef::File(native_file(file)?),
            FileRef::Directory(directory) => {
                let directory: &HostDirectory = directory.context()?;
                HostRef::Path(directory.path().to_path_buf())
            }
        })
    }

    pub(super) fn host_details(&self, file: FileRef<'_>, want: DetailMask) -> FsResult<FsDetails> {
        let failed = |error| io_error(file.path(), error);
        let (mut details, device) = host::details(&self.host_ref(file)?, want).map_err(failed)?;
        if matches!(details.file_id, Detail::Known(_)) && device != self.root_device()? {
            details.file_id = Detail::Unknown;
        }
        Ok(details)
    }

    fn root_device(&self) -> FsResult<u64> {
        if let Some(device) = self.device.get() {
            return Ok(*device);
        }
        let device = host::device(&self.root).map_err(|error| io_error("", error))?;
        Ok(*self.device.get_or_init(|| device))
    }

    /// Makes the changes of the whole host volume durable.
    pub(super) fn host_sync(&self) -> FsResult<()> {
        host::sync(&self.root).map_err(FsError::Io)
    }

    pub(super) fn change_times(&self, path: &str, change: &MetadataChange) -> FsResult<()> {
        host::set_times(&self.resolve(path)?, change).map_err(|error| io_error(path, error))
    }

    pub(super) fn host_attributes(
        &self,
        file: FileRef<'_>,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        host::list_attributes(&self.host_ref(file)?, visit)
            .map_err(map(file.path(), "read extended attributes"))
    }

    pub(super) fn host_attribute(
        &self,
        file: FileRef<'_>,
        name: &[u8],
    ) -> FsResult<Option<Vec<u8>>> {
        host::read_attribute(&self.host_ref(file)?, name)
            .map_err(map(file.path(), "read extended attributes"))
    }

    pub(super) fn host_streams(
        &self,
        file: FileRef<'_>,
        visit: &mut dyn FnMut(&StreamEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        host::list_streams(&self.host_ref(file)?, visit)
            .map_err(map(file.path(), "read named streams"))
    }

    /// Opens a stream with the options for the file.
    pub(super) fn host_stream(
        &self,
        file: FileRef<'_>,
        name: &str,
        options: &mut fs::OpenOptions,
    ) -> FsResult<OpenedFile> {
        check_stream_name(name)?;
        let path = host::stream_path(&self.host_ref(file)?, name)
            .map_err(|error| io_error(file.path(), error))?
            .ok_or(FsError::Unsupported("open named streams"))?;
        super::write::opened(file.path(), HostFile::open_with(options, path))
    }

    pub(super) fn host_security(&self, file: FileRef<'_>) -> FsResult<Option<Vec<u8>>> {
        host::security_descriptor(&self.host_ref(file)?)
            .map_err(map(file.path(), "read security descriptors"))
    }

    pub(super) fn host_volume(&self) -> FsResult<VolumeInfo> {
        host::volume_info(&self.root).map_err(|error| io_error("", error))
    }

    pub(super) fn change_details(&self, file: FileRef<'_>, change: &DetailChange) -> FsResult<()> {
        if change.mode.is_some_and(|mode| mode & !MODE_BITS != 0) {
            return Err(FsError::InvalidArgument);
        }
        host::set_details(&self.host_ref(file)?, change)
            .map_err(map(file.path(), "change the owner or the rights"))
    }

    pub(super) fn change_attribute(
        &self,
        file: FileRef<'_>,
        name: &[u8],
        value: &[u8],
        write: AttributeWrite,
    ) -> FsResult<bool> {
        host::set_attribute(&self.host_ref(file)?, name, value, write)
            .map_err(map(file.path(), "change extended attributes"))
    }

    pub(super) fn drop_attribute(&self, file: FileRef<'_>, name: &[u8]) -> FsResult<bool> {
        host::remove_attribute(&self.host_ref(file)?, name)
            .map_err(map(file.path(), "change extended attributes"))
    }

    pub(super) fn drop_stream(&self, file: FileRef<'_>, name: &str) -> FsResult<()> {
        check_stream_name(name)?;
        let path = host::stream_path(&self.host_ref(file)?, name)
            .map_err(|error| io_error(file.path(), error))?
            .ok_or(FsError::Unsupported("change named streams"))?;
        fs::remove_file(path).map_err(|error| io_error(file.path(), error))
    }

    pub(super) fn change_security(&self, file: FileRef<'_>, descriptor: &[u8]) -> FsResult<()> {
        host::set_security_descriptor(&self.host_ref(file)?, descriptor)
            .map_err(map(file.path(), "change security descriptors"))
    }

    pub(super) fn make_entry(
        &self,
        path: &str,
        new: &NewEntry<'_>,
    ) -> FsResult<Option<OpenedFile>> {
        let resolved = self.resolve_name(path)?;
        if new.details.mode.is_some_and(|mode| mode & !MODE_BITS != 0) {
            return Err(FsError::InvalidArgument);
        }
        let file = if new.kind == NewKind::File {
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true).create_new(true);
            // Until the file has its own rights, only its maker can use it.
            host::restrict(&mut options, &new.details);
            Some(HostFile::open_with(&mut options, &resolved))
        } else {
            host::create(&resolved, &new.kind, &new.details)
                .map_err(map(path, "create an entry of this type"))?;
            None
        };
        let file = file.transpose().map_err(|error| io_error(path, error))?;
        let result = self.add_attributes(path, new);
        if let Err(error) = result {
            // The first error says more than one of this.
            drop(file);
            let _ = if new.kind == NewKind::Directory {
                fs::remove_dir(&resolved)
            } else {
                fs::remove_file(&resolved)
            };
            return Err(error);
        }
        file.map(|file| super::write::opened(path, Ok(file)))
            .transpose()
    }

    fn add_attributes(&self, path: &str, new: &NewEntry<'_>) -> FsResult<()> {
        if new.details != DetailChange::default() {
            self.change_details(path.into(), &new.details)?;
        }
        if let Some(descriptor) = new.security {
            self.change_security(path.into(), descriptor)?;
        }
        let is_link = matches!(new.kind, NewKind::Symlink { .. });
        if new.metadata != MetadataChange::default() {
            if is_link && !cfg!(unix) {
                // This would change the target.
                return Err(FsError::Unsupported("create a link with attributes"));
            }
            self.set_metadata(path, &new.metadata)?;
        }
        Ok(())
    }

    pub(super) fn make_link(&self, existing: FileRef<'_>, path: &str) -> FsResult<()> {
        let target = self.resolve_name(path)?;
        let host_ref = self.host_ref(existing)?;
        if let HostRef::Path(source) = &host_ref {
            let metadata =
                fs::symlink_metadata(source).map_err(|error| io_error(existing.path(), error))?;
            if metadata.is_dir() {
                return Err(FsError::NotAFile(existing.path().to_string()));
            }
        }
        host::link(&host_ref, &target).map_err(map(path, "create a hard link"))
    }
}

/// A name with a separator would lead to another file or to another type of data.
fn check_stream_name(name: &str) -> FsResult<()> {
    if name.is_empty() || name.contains([':', '/', '\\', '\0']) {
        return Err(FsError::InvalidPath(name.to_string()));
    }
    Ok(())
}
