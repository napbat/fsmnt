//! Changes in a namespace, sent to the filesystem that holds the path.

use alloc::string::ToString;

use super::{MountNamespace, NamespaceFile, Route, canonical_path};
use crate::{
    AttributeWrite, DetailChange, FileRef, FsError, FsResult, MetadataChange, NewEntry, OpenedFile,
    WritableFilesystem,
};

impl MountNamespace {
    /// The write side of the filesystem at `mount_point`.
    fn writer_at(
        &self,
        mount_point: Option<&str>,
        path: &str,
    ) -> FsResult<&dyn WritableFilesystem> {
        self.filesystem(mount_point)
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
            return Err(FsError::Busy);
        }
        Ok(self.route(&path))
    }

    /// Run `operation` on the filesystem that holds `path`.
    fn change<T>(
        &self,
        path: &str,
        operation: impl FnOnce(&dyn WritableFilesystem, &str) -> FsResult<T>,
    ) -> FsResult<T> {
        let route = self.route_name(path)?;
        let writer = self.writer_at(route.mount_point.as_deref(), path)?;
        operation(writer, &route.relative)
    }

    /// Open a file with `operation`, and wrap its handle for this namespace.
    fn open_with(
        &self,
        path: &str,
        operation: impl FnOnce(&dyn WritableFilesystem, &str) -> FsResult<OpenedFile>,
    ) -> FsResult<OpenedFile> {
        let file = self.change(path, operation)?;
        self.wrap(path, file)
    }

    /// Run `operation` on a file that can also be a mount point or something open.
    fn change_placed<T>(
        &self,
        file: FileRef<'_>,
        operation: impl FnOnce(&dyn WritableFilesystem, FileRef<'_>) -> FsResult<T>,
    ) -> FsResult<T> {
        let file = self.place(file)?;
        if file.is_synthetic() {
            return Err(FsError::with_path(FsError::ReadOnly, file.path()));
        }
        operation(
            self.writer_at(file.mount_point(), file.path())?,
            file.inner(),
        )
    }

    /// Make a handle of this namespace from a handle of the filesystem with `path`.
    fn wrap(&self, path: &str, file: OpenedFile) -> FsResult<OpenedFile> {
        let mount_point = self.route(&canonical_path(path)?).mount_point;
        let metadata = file.metadata().clone();
        Ok(OpenedFile::new(
            path,
            metadata,
            NamespaceFile { mount_point, file },
        )?)
    }
}

impl WritableFilesystem for MountNamespace {
    fn open_writable(&self, path: &str) -> FsResult<OpenedFile> {
        self.open_with(path, |fs, path| fs.open_writable(path))
    }

    fn create_file(&self, path: &str) -> FsResult<OpenedFile> {
        self.open_with(path, |fs, path| fs.create_file(path))
    }

    fn write_open_file(&self, file: &OpenedFile, offset: u64, data: &[u8]) -> FsResult<usize> {
        let context = NamespaceFile::of(file)?;
        self.writer_at(context.mount_point.as_deref(), context.file.path())?
            .write_open_file(&context.file, offset, data)
    }

    fn sync_open_file(&self, file: &OpenedFile) -> FsResult<()> {
        let context = NamespaceFile::of(file)?;
        self.writer_at(context.mount_point.as_deref(), context.file.path())?
            .sync_open_file(&context.file)
    }

    /// Each filesystem gets its turn, also after an error. Returns the first error.
    fn sync(&self) -> FsResult<()> {
        let mut stored = Ok(());
        for fs in core::iter::once(&self.root).chain(self.mounts.values()) {
            if let Some(writer) = fs.writer() {
                let result = writer.sync();
                stored = stored.and(result);
            }
        }
        stored
    }

    fn set_file_size(&self, path: &str, size: u64) -> FsResult<()> {
        self.change(path, |fs, path| fs.set_file_size(path, size))
    }

    fn set_open_file_size(&self, file: &OpenedFile, size: u64) -> FsResult<()> {
        let context = NamespaceFile::of(file)?;
        self.writer_at(context.mount_point.as_deref(), context.file.path())?
            .set_open_file_size(&context.file, size)
    }

    fn set_metadata(&self, path: &str, change: &MetadataChange) -> FsResult<()> {
        let route = self.route(&canonical_path(path)?);
        self.writer_at(route.mount_point.as_deref(), path)?
            .set_metadata(&route.relative, change)
    }

    fn create_directory(&self, path: &str) -> FsResult<()> {
        self.change(path, |fs, path| fs.create_directory(path))
    }

    fn remove_file(&self, path: &str) -> FsResult<()> {
        self.change(path, |fs, path| fs.remove_file(path))
    }

    fn remove_directory(&self, path: &str) -> FsResult<()> {
        self.change(path, |fs, path| fs.remove_directory(path))
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        let source = self.route_name(from)?;
        let target = self.route_name(to)?;
        if source.mount_point != target.mount_point {
            return Err(FsError::CrossesDevices);
        }
        self.writer_at(source.mount_point.as_deref(), from)?.rename(
            &source.relative,
            &target.relative,
            replace,
        )
    }

    fn set_details(&self, file: FileRef<'_>, change: &DetailChange) -> FsResult<()> {
        self.change_placed(file, |fs, file| fs.set_details(file, change))
    }

    fn set_attribute(
        &self,
        file: FileRef<'_>,
        name: &[u8],
        value: &[u8],
        write: AttributeWrite,
    ) -> FsResult<bool> {
        self.change_placed(file, |fs, file| fs.set_attribute(file, name, value, write))
    }

    fn remove_attribute(&self, file: FileRef<'_>, name: &[u8]) -> FsResult<bool> {
        self.change_placed(file, |fs, file| fs.remove_attribute(file, name))
    }

    fn open_stream_writable(
        &self,
        file: FileRef<'_>,
        name: &str,
        create: bool,
    ) -> FsResult<OpenedFile> {
        let stream =
            self.change_placed(file, |fs, file| fs.open_stream_writable(file, name, create))?;
        self.place(file)?.wrap(stream)
    }

    fn remove_stream(&self, file: FileRef<'_>, name: &str) -> FsResult<()> {
        self.change_placed(file, |fs, file| fs.remove_stream(file, name))
    }

    fn set_security_descriptor(&self, file: FileRef<'_>, descriptor: &[u8]) -> FsResult<()> {
        self.change_placed(file, |fs, file| {
            fs.set_security_descriptor(file, descriptor)
        })
    }

    /// Changes the label of the root filesystem.
    fn set_label(&self, label: &str) -> FsResult<()> {
        self.writer_at(None, "")?.set_label(label)
    }

    fn create_entry(&self, path: &str, new: &NewEntry<'_>) -> FsResult<Option<OpenedFile>> {
        let file = self.change(path, |fs, path| fs.create_entry(path, new))?;
        file.map(|file| self.wrap(path, file)).transpose()
    }

    fn create_link(&self, existing: FileRef<'_>, path: &str) -> FsResult<()> {
        let target = self.route_name(path)?;
        let existing = self.place(existing)?;
        if existing.is_synthetic() {
            return Err(FsError::with_path(FsError::NotAFile, existing.path()));
        }
        if existing.mount_point() != target.mount_point.as_deref() {
            return Err(FsError::CrossesDevices);
        }
        self.writer_at(target.mount_point.as_deref(), path)?
            .create_link(existing.inner(), &target.relative)
    }
}
