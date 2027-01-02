//! Open files and directories.

use alloc::boxed::Box;
use core::any::Any;

use crate::{FsEntry, FsError, FsMetadata, FsResult};

/// State owned by one open regular-file handle.
///
/// The filesystem implementation chooses the concrete context stored in the
/// handle. Format adapters use it for detached parser streams and
/// decompression workspaces, so unrelated opens cannot evict each other's
/// state.
pub struct OpenedFile {
    path: Box<str>,
    metadata: FsMetadata,
    context: Box<dyn Any + Send>,
}

impl core::fmt::Debug for OpenedFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenedFile")
            .field("path", &self.path)
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

impl OpenedFile {
    /// Creates an open file with backend-specific `context`.
    #[must_use]
    pub fn new(path: impl Into<Box<str>>, metadata: FsMetadata, context: impl Any + Send) -> Self {
        Self {
            path: path.into(),
            metadata,
            context: Box::new(context),
        }
    }

    /// Path used to open this file.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Metadata resolved when the file was opened.
    #[must_use]
    pub const fn metadata(&self) -> &FsMetadata {
        &self.metadata
    }

    /// Returns the state that the filesystem put in the handle.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::ForeignHandle`] if another filesystem made the handle.
    pub fn context_mut<T: Any + Send>(&mut self) -> FsResult<&mut T> {
        self.context.downcast_mut().ok_or(FsError::ForeignHandle)
    }
}

/// State owned by one open directory handle.
///
/// A successful listing is retained on the handle. Repeated enumeration of
/// the same OS handle therefore reuses both path-resolution state and the
/// resulting entries.
pub struct OpenedDirectory {
    path: Box<str>,
    metadata: FsMetadata,
    context: Box<dyn Any + Send>,
    pub(crate) entries: Option<Box<[FsEntry]>>,
}

impl core::fmt::Debug for OpenedDirectory {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OpenedDirectory")
            .field("path", &self.path)
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

impl OpenedDirectory {
    /// Creates an open directory with backend-specific `context`.
    #[must_use]
    pub fn new(path: impl Into<Box<str>>, metadata: FsMetadata, context: impl Any + Send) -> Self {
        Self {
            path: path.into(),
            metadata,
            context: Box::new(context),
            entries: None,
        }
    }

    /// Path used to open this directory.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Metadata resolved when the directory was opened.
    #[must_use]
    pub const fn metadata(&self) -> &FsMetadata {
        &self.metadata
    }

    /// Returns the state that the filesystem put in the handle.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::ForeignHandle`] if another filesystem made the handle.
    pub fn context_mut<T: Any + Send>(&mut self) -> FsResult<&mut T> {
        self.context.downcast_mut().ok_or(FsError::ForeignHandle)
    }
}

/// A file or directory resolved for one open OS handle.
#[derive(Debug)]
pub enum OpenedTarget {
    /// An open regular file.
    File(OpenedFile),
    /// An open directory.
    Directory(OpenedDirectory),
}

impl OpenedTarget {
    /// Creates a regular-file target with backend-specific context.
    #[must_use]
    pub fn file(path: impl Into<Box<str>>, metadata: FsMetadata, context: impl Any + Send) -> Self {
        Self::File(OpenedFile::new(path, metadata, context))
    }

    /// Creates a directory target with backend-specific context.
    #[must_use]
    pub fn directory(
        path: impl Into<Box<str>>,
        metadata: FsMetadata,
        context: impl Any + Send,
    ) -> Self {
        Self::Directory(OpenedDirectory::new(path, metadata, context))
    }

    /// Path used to open this target.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::File(file) => file.path(),
            Self::Directory(directory) => directory.path(),
        }
    }

    /// Metadata resolved when this target was opened.
    #[must_use]
    pub const fn metadata(&self) -> &FsMetadata {
        match self {
            Self::File(file) => file.metadata(),
            Self::Directory(directory) => directory.metadata(),
        }
    }

    /// Returns whether this target is a directory.
    #[must_use]
    pub const fn is_directory(&self) -> bool {
        matches!(self, Self::Directory(_))
    }

    /// Converts this target into an open file.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::NotAFile`] when the target is a directory.
    pub fn into_file(self) -> FsResult<OpenedFile> {
        match self {
            Self::File(file) => Ok(file),
            Self::Directory(directory) => Err(FsError::NotAFile(directory.path.into())),
        }
    }

    /// Converts this target into an open directory.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::NotADirectory`] when the target is a regular file.
    pub fn into_directory(self) -> FsResult<OpenedDirectory> {
        match self {
            Self::File(file) => Err(FsError::NotADirectory(file.path.into())),
            Self::Directory(directory) => Ok(directory),
        }
    }
}
