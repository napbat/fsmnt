//! The part of a filesystem that is the same for each format.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::io::read_growing;
use fsmnt_parser_core::memory;
use fsmnt_vfs::{
    DeletedFile, FsEntry, FsError, FsMetadata, FsResult, FsTree, OpenedDirectory, OpenedFile,
    OpenedTarget, Progress, TargetFilesystem, read_directories,
};

use super::{AtPath, FormatError};

/// What an object is, for [`TargetFilesystem::try_is_dir`] and
/// [`TargetFilesystem::try_is_file`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodeKind {
    /// A directory.
    Directory,
    /// A file. Some formats also count their links and special files here.
    File,
    /// An object that is neither.
    Other,
}

#[cfg(any(
    feature = "btrfs",
    feature = "exfat",
    feature = "fat",
    feature = "ntfs",
    feature = "qnx6",
))]
impl NodeKind {
    /// Returns the kind in a format that only knows directories and files.
    pub(crate) const fn directory_or_file(is_directory: bool) -> Self {
        if is_directory {
            Self::Directory
        } else {
            Self::File
        }
    }
}

/// An open volume of one format.
///
/// [`FormatFilesystem`] adds the paths and the open handles, so a format only has
/// the operations that differ.
///
/// Many threads use one volume at the same time. Each request makes its own
/// [`ReadCursor`](fsmnt_parser_core::io::ReadCursor) on the source, and none
/// holds a lock while it reads.
pub trait Format: Send + Sync {
    /// What a path resolves to.
    type Node: Send + Sync + 'static;
    /// The open content of a file. It does not borrow the volume.
    type Stream: Send + Sync + 'static;
    /// The error type of the parser.
    type Error: FormatError;

    /// Finds the object at `path`.
    fn resolve(&self, path: &str) -> FsResult<Self::Node>;

    /// Returns what the object is.
    fn kind(&self, node: &Self::Node, path: &str) -> FsResult<NodeKind>;

    /// Reads the metadata of the object.
    fn metadata(&self, node: &Self::Node, path: &str) -> FsResult<FsMetadata>;

    /// Reads the entries of a directory, or returns [`FsError::NotADirectory`].
    fn list(&self, node: &Self::Node, path: &str) -> FsResult<Vec<FsEntry>>;

    /// Opens the content of a file, or returns [`FsError::NotAFile`].
    fn open_stream(&self, node: &Self::Node, path: &str) -> FsResult<Self::Stream>;

    /// Returns the length of the content that the metadata states.
    fn length(node: &Self::Node, stream: &Self::Stream) -> u64;

    /// Reads content at `offset`. A read past the end returns zero.
    fn read_at(
        &self,
        node: &Self::Node,
        stream: &Self::Stream,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, Self::Error>;

    /// See [`TargetFilesystem::read_link`].
    fn read_link(&self, _node: &Self::Node, _path: &str) -> FsResult<Vec<u8>> {
        Err(FsError::Unsupported("read a symbolic link"))
    }

    /// Reads the whole tree from the tables of the format. `None` if it has no
    /// such tables, so that [`FormatFilesystem`] lists each directory.
    fn tree(&self, _progress: &mut dyn Progress) -> Option<FsResult<FsTree>> {
        None
    }

    /// See [`TargetFilesystem::deleted_files`].
    fn deleted_files(&self, _progress: &mut dyn Progress) -> FsResult<Vec<DeletedFile>> {
        Err(FsError::Unsupported("find deleted files"))
    }

    /// Opens the content of a deleted file, and returns its length.
    fn open_deleted(&self, _file: &DeletedFile) -> FsResult<(Self::Node, Self::Stream)> {
        Err(FsError::Unsupported("read deleted files"))
    }

    /// See [`TargetFilesystem::total_size`].
    fn total_size(&self) -> Option<u64>;

    /// See [`TargetFilesystem::free_space`].
    fn free_space(&self) -> Option<u64> {
        None
    }

    /// See [`TargetFilesystem::volume_uuid`].
    fn volume_uuid(&self) -> Option<String>;
}

/// What an open handle holds.
struct Target<N, S> {
    node: N,
    /// `None` for a directory.
    stream: Option<S>,
}

type TargetOf<F> = Target<<F as Format>::Node, <F as Format>::Stream>;

/// A volume of one format, as a [`TargetFilesystem`].
///
/// A program uses it through the name for its format, such as
/// `NtfsFilesystem`.
pub struct FormatFilesystem<F: Format> {
    /// On the heap, because the state of some formats is too large to move over the
    /// stack of a kernel.
    pub(crate) format: Box<F>,
    /// How the volume was opened, when that departed from the normal path.
    pub(crate) notices: Vec<String>,
}

impl<F: Format + fmt::Debug> fmt::Debug for FormatFilesystem<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FormatFilesystem")
            .field("format", &self.format)
            .field("notices", &self.notices)
            .finish()
    }
}

impl<F: Format> FormatFilesystem<F> {
    pub(crate) fn from_format(format: F) -> FsResult<Self> {
        Ok(Self {
            format: memory::try_box(format)?,
            notices: Vec::new(),
        })
    }

    /// Adds a message for [`TargetFilesystem::notices`].
    #[cfg(any(
        feature = "exfat",
        feature = "ext",
        feature = "f2fs",
        feature = "fat",
        feature = "ntfs",
        feature = "qnx6",
    ))]
    pub(crate) fn add_notice(&mut self, text: &str) -> FsResult<()> {
        let text = memory::try_to_string(text)?;
        Ok(memory::try_push(&mut self.notices, text)?)
    }

    /// Returns the filesystem for a driver.
    pub(crate) fn boxed(self) -> FsResult<Box<dyn TargetFilesystem>>
    where
        F: 'static,
    {
        Ok(memory::try_box(self)?)
    }

    fn stream(&self, path: &str) -> FsResult<(F::Node, F::Stream)> {
        let node = self.format.resolve(path)?;
        let stream = self.format.open_stream(&node, path)?;
        Ok((node, stream))
    }

    fn is_kind(&self, path: &str, wanted: NodeKind) -> FsResult<bool> {
        let kind = self
            .format
            .resolve(path)
            .and_then(|node| self.format.kind(&node, path));
        found(kind.map(|kind| kind == wanted))
    }
}

/// The metadata of a root directory that has no entry of its own.
#[cfg(any(feature = "exfat", feature = "fat"))]
pub(crate) fn root_metadata() -> FsMetadata {
    FsMetadata {
        is_dir: true,
        ..FsMetadata::default()
    }
}

/// Converts the result of a lookup: a missing path is `false`, not an error.
fn found(result: FsResult<bool>) -> FsResult<bool> {
    match result {
        Err(FsError::NotFound(_)) => Ok(false),
        result => result,
    }
}

impl<F: Format> TargetFilesystem for FormatFilesystem<F> {
    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        let node = self.format.resolve(path)?;
        let metadata = self.format.metadata(&node, path)?;
        if metadata.is_dir {
            let target: TargetOf<F> = Target { node, stream: None };
            return Ok(OpenedTarget::directory(path, metadata, target)?);
        }
        let stream = Some(self.format.open_stream(&node, path)?);
        let target: TargetOf<F> = Target { node, stream };
        Ok(OpenedTarget::file(path, metadata, target)?)
    }

    fn read_open_file(&self, file: &OpenedFile, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let target = file.context::<TargetOf<F>>()?;
        let stream = target.stream.as_ref().ok_or(FsError::ForeignHandle)?;
        self.format
            .read_at(&target.node, stream, offset, buffer)
            .at(file.path())
    }

    fn load_open_directory(&self, directory: &OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let target = directory.context::<TargetOf<F>>()?;
        self.format.list(&target.node, directory.path())
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        let (node, stream) = self.stream(path)?;
        let length =
            usize::try_from(F::length(&node, &stream)).map_err(|_| FsError::OutOfMemory)?;
        let mut content = Vec::new();
        read_growing(
            &mut content,
            length,
            || FsError::OutOfMemory,
            |offset, buffer| {
                let count = self.format.read_at(&node, &stream, offset, buffer);
                count.at(path)
            },
        )?;
        Ok(content)
    }

    fn read_at(&self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let (node, stream) = self.stream(path)?;
        self.format.read_at(&node, &stream, offset, buffer).at(path)
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        found(self.format.resolve(path).map(|_| true))
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        self.is_kind(path, NodeKind::Directory)
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        self.is_kind(path, NodeKind::File)
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        self.format.metadata(&self.format.resolve(path)?, path)
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.format.list(&self.format.resolve(path)?, path)
    }

    fn read_link(&self, path: &str) -> FsResult<Vec<u8>> {
        self.format.read_link(&self.format.resolve(path)?, path)
    }

    /// NTFS, ext, Btrfs and F2FS read their tables of files instead of each
    /// directory. The progress of NTFS is the number of file records, that of
    /// ext is an estimate in bytes, and that of Btrfs and F2FS is the number of
    /// blocks, without a total.
    fn tree_with_progress(&self, progress: &mut dyn Progress) -> FsResult<FsTree> {
        match self.format.tree(progress) {
            Some(tree) => tree,
            None => read_directories(self, progress),
        }
    }

    /// Only NTFS finds deleted files. The progress is the number of file
    /// records. A file with more than one record can miss a part of its
    /// content.
    fn deleted_files(&self, progress: &mut dyn Progress) -> FsResult<Vec<DeletedFile>> {
        self.format.deleted_files(progress)
    }

    fn open_deleted(&self, file: &DeletedFile) -> FsResult<OpenedFile> {
        let (node, stream) = self.format.open_deleted(file)?;
        let metadata = FsMetadata {
            size: F::length(&node, &stream),
            ..file.metadata()
        };
        let stream = Some(stream);
        let target: TargetOf<F> = Target { node, stream };
        Ok(OpenedFile::new(&file.path, metadata, target)?)
    }

    fn total_size(&self) -> Option<u64> {
        self.format.total_size()
    }

    fn free_space(&self) -> Option<u64> {
        self.format.free_space()
    }

    fn volume_uuid(&self) -> Option<String> {
        self.format.volume_uuid()
    }

    fn notices(&self) -> Vec<String> {
        self.notices.clone()
    }
}

#[cfg(all(test, feature = "all"))]
mod tests;
