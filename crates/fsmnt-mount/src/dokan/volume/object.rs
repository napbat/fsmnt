//! Requests to the filesystem for a path that can have a named stream.

use std::ops::ControlFlow;

use dokan::{FileInfo, NtStatus, OperationResult, SecurityInformation};
use fsmnt_vfs::{
    DetailMask, FileKind, FileRef, FsError, FsErrorKind, FsMetadata, FsResult, ListDetail,
    ListEntry, ListPosition, OpenedDirectory, OpenedFile, OpenedTarget, VolumeFeatures,
    WritableFilesystem,
};

use super::{DokanFs, FileHandle, Node};
use crate::dokan::convert::meta_to_file_info;
use crate::dokan::status::failed;
use crate::dokan::{security, stream};

impl DokanFs {
    /// Returns the path in its one form.
    pub(in crate::dokan) fn normalized(&self, path: Box<str>) -> OperationResult<Box<str>> {
        if self.has(VolumeFeatures::NAMED_STREAMS) {
            stream::normalized(path)
        } else {
            Ok(path)
        }
    }

    /// Returns the file of a path, and the stream.
    pub(super) fn split<'p>(&self, path: &'p str) -> (&'p str, Option<&'p str>) {
        if self.has(VolumeFeatures::NAMED_STREAMS) {
            stream::split(path)
        } else {
            (path, None)
        }
    }

    /// Returns the metadata of a file, or those of its stream: the size is another one.
    pub(super) fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        let (file, stream) = self.split(path);
        let metadata = self.fs.metadata(file)?;
        let Some(name) = stream else {
            return Ok(metadata);
        };
        let mut size = None;
        self.fs.list_streams(FileRef::Path(file), &mut |entry| {
            if stream::is_same(entry.name, name) {
                size = Some(entry.size);
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        })?;
        Ok(FsMetadata {
            size: size.ok_or_else(|| FsError::NotFound(path.to_string()))?,
            allocated: None,
            is_dir: false,
            ..metadata
        })
    }

    pub(super) fn open_target(&self, path: &str) -> FsResult<OpenedTarget> {
        match self.split(path) {
            (file, None) => self.fs.open(file),
            (file, Some(name)) => {
                let stream = self.fs.open_stream(FileRef::Path(file), name)?;
                Ok(OpenedTarget::File(stream))
            }
        }
    }

    pub(super) fn open_writable(
        &self,
        writer: &dyn WritableFilesystem,
        path: &str,
    ) -> FsResult<OpenedFile> {
        match self.split(path) {
            (file, None) => writer.open_writable(file),
            (file, Some(name)) => writer.open_stream_writable(FileRef::Path(file), name, false),
        }
    }

    /// Gives the visible entries of a directory with their metadata to `visit`, until it
    /// returns `false`.
    pub(super) fn visit_entries(
        &self,
        directory: &OpenedDirectory,
        mut visit: impl FnMut(&str, &FsMetadata) -> bool,
    ) -> FsResult<()> {
        let mut result = Ok(());
        let outcome = self.fs.list_open_directory(
            directory,
            ListPosition::START,
            ListDetail::Metadata,
            &mut |entry| {
                if !entry.is_visible() {
                    return ControlFlow::Continue(());
                }
                let path = match directory.path() {
                    "" => entry.name.to_string(),
                    parent => format!("{parent}/{}", entry.name),
                };
                match self.entry_metadata(&path, entry) {
                    Ok(metadata) => {
                        let is_taken = visit(entry.name, &metadata);
                        if !self.writable {
                            self.metadata.insert_found(&path, metadata);
                        }
                        if is_taken {
                            return ControlFlow::Continue(());
                        }
                    }
                    Err(error) => result = Err(error),
                }
                ControlFlow::Break(())
            },
        );
        outcome.and(result)
    }

    /// Returns the metadata that an open of an entry finds.
    fn entry_metadata(&self, path: &str, entry: &ListEntry<'_>) -> FsResult<FsMetadata> {
        match entry.metadata {
            // Dokany has no links. So a program sees what the host finds at the end of one.
            Some(metadata) if entry.kind == Some(FileKind::Symlink) && !metadata.is_symlink => {
                Ok(self.fs.metadata(path).unwrap_or_else(|_| metadata.clone()))
            }
            Some(metadata) => Ok(metadata.clone()),
            None => self.fs.metadata(path),
        }
    }

    /// Returns whether a program sees nothing in a directory.
    pub(super) fn is_empty(&self, path: &str) -> FsResult<bool> {
        let directory = self.fs.open(path).and_then(OpenedTarget::into_directory)?;
        let mut is_empty = true;
        let _ = self.fs.list_open_directory(
            &directory,
            ListPosition::START,
            ListDetail::Names,
            &mut |entry| {
                if entry.is_visible() {
                    is_empty = false;
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(())
            },
        )?;
        Ok(is_empty)
    }

    /// Returns what a program asks about an open file, with the number of its names and its
    /// identifier. These stay the same for an open file, except if a program outside of the
    /// volume makes another name.
    pub(super) fn describe(&self, node: &Node, metadata: &FsMetadata) -> FileInfo {
        let mut info = meta_to_file_info(metadata, self.writable);
        if !self.has(VolumeFeatures::HARD_LINKS) {
            return info;
        }
        let known = node.lock().numbers;
        let numbers = known.or_else(|| {
            let path = node.path()?;
            let file = FileRef::Path(self.split(&path).0);
            let wanted = DetailMask::LINKS | DetailMask::FILE_ID;
            let details = self.fs.details(file, wanted).ok()?;
            let links = details.links.known().unwrap_or(1);
            let links = u32::try_from(links).unwrap_or(u32::MAX);
            let numbers = (links, details.file_id.known().unwrap_or(0));
            node.lock().numbers = Some(numbers);
            Some(numbers)
        });
        if let Some((links, id)) = numbers {
            (info.number_of_links, info.file_index) = (links, id);
        }
        info
    }

    /// Gives the streams of a file to `visit` in the form of Windows, until it returns
    /// `false`. The first one of a file is its content.
    pub(in crate::dokan) fn list_streams(
        &self,
        handle: &FileHandle,
        mut visit: impl FnMut(&str, u64) -> bool,
    ) -> OperationResult<()> {
        if !self.has(VolumeFeatures::NAMED_STREAMS) {
            return Err(NtStatus::NOT_IMPLEMENTED);
        }
        let _shared = handle.node.share();
        let path = handle.node.path();
        let path = path.ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let file = self.split(&path).0;
        let metadata = self.fs.metadata(file).map_err(failed("open", file))?;
        if !metadata.is_dir && !visit(&stream::listed(""), metadata.size) {
            return Ok(());
        }
        self.fs
            .list_streams(FileRef::Path(file), &mut |entry| {
                if visit(&stream::listed(entry.name), entry.size) {
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            })
            .map_err(failed("list the streams", file))
    }

    /// Returns some parts of the security descriptor of a file.
    ///
    /// Without one, Dokany makes a descriptor that lets each user do everything.
    pub(in crate::dokan) fn security(
        &self,
        handle: &FileHandle,
        parts: SecurityInformation,
    ) -> OperationResult<Vec<u8>> {
        if !self.has(VolumeFeatures::SECURITY_DESCRIPTORS) {
            return Err(NtStatus::NOT_IMPLEMENTED);
        }
        let _shared = handle.node.share();
        let path = handle.node.path();
        let path = path.ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let file = self.split(&path).0;
        match self.fs.security_descriptor(FileRef::Path(file)) {
            Ok(Some(descriptor)) => {
                security::select(&descriptor, parts).ok_or(NtStatus::FILE_CORRUPT_ERROR)
            }
            Ok(None) => Err(NtStatus::NOT_IMPLEMENTED),
            Err(error) if error.kind() == FsErrorKind::Unsupported => {
                Err(NtStatus::NOT_IMPLEMENTED)
            }
            Err(error) => Err(failed("read the security descriptor", file)(error)),
        }
    }
}
