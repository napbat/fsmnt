//! Changes in a namespace, sent to the filesystem that holds the path.

use std::io;

use super::{MountNamespace, NamespaceFile, Route, canonical_path};
use crate::{FsError, FsResult, MetadataChange, OpenedFile, WritableFilesystem};

impl MountNamespace {
    /// The write side of the filesystem at `mount_point`.
    fn writer_at(
        &mut self,
        mount_point: Option<&str>,
        path: &str,
    ) -> FsResult<&mut dyn WritableFilesystem> {
        self.filesystem_mut(mount_point)
            .writer()
            .ok_or_else(|| FsError::ReadOnly(path.to_string()))
    }

    /// Route a path whose name can change.
    ///
    /// A mount point and its parents keep their names while the child mount is
    /// attached.
    fn route_name(&self, path: &str) -> FsResult<Route> {
        let path = canonical_path(path)?;
        if self.has_mounted_descendant(&path) || self.mounts.contains_key(&path) {
            return Err(io::Error::from(io::ErrorKind::ResourceBusy).into());
        }
        Ok(self.route(&path))
    }

    /// Run `operation` on the filesystem that holds `path`.
    fn change<T>(
        &mut self,
        path: &str,
        operation: impl FnOnce(&mut dyn WritableFilesystem, &str) -> FsResult<T>,
    ) -> FsResult<T> {
        let route = self.route_name(path)?;
        let writer = self.writer_at(route.mount_point.as_deref(), path)?;
        operation(writer, &route.relative)
    }

    /// Open a file with `operation`, and wrap its handle for this namespace.
    fn open_with(
        &mut self,
        path: &str,
        operation: impl FnOnce(&mut dyn WritableFilesystem, &str) -> FsResult<OpenedFile>,
    ) -> FsResult<OpenedFile> {
        let file = self.change(path, operation)?;
        let mount_point = self.route(&canonical_path(path)?).mount_point;
        let metadata = file.metadata().clone();
        Ok(OpenedFile::new(
            path,
            metadata,
            NamespaceFile { mount_point, file },
        ))
    }
}

impl WritableFilesystem for MountNamespace {
    fn open_writable(&mut self, path: &str) -> FsResult<OpenedFile> {
        self.open_with(path, |fs, path| fs.open_writable(path))
    }

    fn create_file(&mut self, path: &str) -> FsResult<OpenedFile> {
        self.open_with(path, |fs, path| fs.create_file(path))
    }

    fn write_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        data: &[u8],
    ) -> FsResult<usize> {
        let context = NamespaceFile::of(file)?;
        self.writer_at(context.mount_point.as_deref(), context.file.path())?
            .write_open_file(&mut context.file, offset, data)
    }

    fn sync_open_file(&mut self, file: &mut OpenedFile) -> FsResult<()> {
        let context = NamespaceFile::of(file)?;
        self.writer_at(context.mount_point.as_deref(), context.file.path())?
            .sync_open_file(&mut context.file)
    }

    fn set_file_size(&mut self, path: &str, size: u64) -> FsResult<()> {
        self.change(path, |fs, path| fs.set_file_size(path, size))
    }

    fn set_open_file_size(&mut self, file: &mut OpenedFile, size: u64) -> FsResult<()> {
        let context = NamespaceFile::of(file)?;
        self.writer_at(context.mount_point.as_deref(), context.file.path())?
            .set_open_file_size(&mut context.file, size)
    }

    fn set_metadata(&mut self, path: &str, change: &MetadataChange) -> FsResult<()> {
        let route = self.route(&canonical_path(path)?);
        self.writer_at(route.mount_point.as_deref(), path)?
            .set_metadata(&route.relative, change)
    }

    fn create_directory(&mut self, path: &str) -> FsResult<()> {
        self.change(path, |fs, path| fs.create_directory(path))
    }

    fn remove_file(&mut self, path: &str) -> FsResult<()> {
        self.change(path, |fs, path| fs.remove_file(path))
    }

    fn remove_directory(&mut self, path: &str) -> FsResult<()> {
        self.change(path, |fs, path| fs.remove_directory(path))
    }

    fn rename(&mut self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        let source = self.route_name(from)?;
        let target = self.route_name(to)?;
        if source.mount_point != target.mount_point {
            return Err(io::Error::from(io::ErrorKind::CrossesDevices).into());
        }
        self.writer_at(source.mount_point.as_deref(), from)?.rename(
            &source.relative,
            &target.relative,
            replace,
        )
    }
}
