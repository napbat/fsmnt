//! Filesystem abstraction consumed by the mount backends.
//!
//! [`TargetFilesystem`] is the interface a filesystem source must implement
//! to be mountable with [`crate::mount`]. Implementations can be backed by
//! anything that looks like a file tree: a host directory
//! ([`crate::DirFilesystem`]), a raw partition image parsed in userspace, a
//! remote system, and so on.

mod write;

pub use write::{MetadataChange, WritableFilesystem};

use std::any::Any;
use std::borrow::Cow;
use std::io;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use nostdio::{NoProgress, Progress};

use crate::tree::{FsTree, read_directories};

/// Errors returned by [`TargetFilesystem`] operations.
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    /// The caller cancelled the operation through its progress function.
    #[error("the operation was cancelled")]
    Cancelled,
    /// Underlying I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// The path does not exist.
    #[error("Path not found: {0}")]
    NotFound(String),

    /// The path exists but is not a directory.
    #[error("Not a directory: {0}")]
    NotADirectory(String),

    /// The path exists but is not a file.
    #[error("Not a file: {0}")]
    NotAFile(String),

    /// Access to the path was denied.
    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    /// The path is malformed or escapes the filesystem root.
    #[error("Invalid path: {0}")]
    InvalidPath(String),

    /// The path to create exists already.
    #[error("Already exists: {0}")]
    AlreadyExists(String),

    /// The directory to remove has entries.
    #[error("Directory not empty: {0}")]
    DirectoryNotEmpty(String),

    /// The source of the path cannot change.
    #[error("Read-only: {0}")]
    ReadOnly(String),

    /// The filesystem does not implement an operation.
    #[error("Not supported: {0}")]
    Unsupported(&'static str),

    /// Backend-specific filesystem failure.
    #[error("Filesystem error: {0}")]
    Filesystem(String),
}

/// Result alias for [`TargetFilesystem`] operations.
pub type FsResult<T> = Result<T, FsError>;

/// Metadata about a file or directory.
///
/// Timestamps are stored as `chrono::DateTime<Utc>` rather than
/// `std::time::SystemTime` because forensic filesystems (NTFS, FAT) can have
/// dates outside the Unix epoch range (e.g. NTFS dates back to 1601-01-01).
/// `DateTime<Utc>` also serializes cleanly for reports and exports.
///
/// If `is_dir` is `false` the entry is implicitly a file.
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors independent OS file attributes; not a state machine"
)]
#[derive(Debug, Clone, Default)]
pub struct FsMetadata {
    /// File size in bytes (0 for directories).
    pub size: u64,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// Creation timestamp, if the filesystem records one.
    pub created: Option<DateTime<Utc>>,
    /// Last-modification timestamp, if the filesystem records one.
    pub modified: Option<DateTime<Utc>>,
    /// Last-access timestamp, if the filesystem records one.
    pub accessed: Option<DateTime<Utc>>,
    /// Whether the entry is marked read-only.
    pub readonly: bool,
    /// Windows-only hidden attribute.
    pub hidden: bool,
    /// Windows-only system attribute.
    pub system: bool,
}

bitflags::bitflags! {
    /// Flags describing special properties of a directory entry.
    ///
    /// These are filesystem-agnostic — different backends set whichever
    /// flags apply.  Consumers can filter on them: e.g. a mount hides
    /// `SHORT_NAME` entries, while a forensic export keeps everything.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    pub struct FsEntryFlags: u16 {
        /// DOS 8.3 short name (NTFS `Dos` namespace, FAT SFN).
        const SHORT_NAME       = 0x0001;
        /// NTFS alternate data stream (e.g. `file.txt:hidden:$DATA`).
        const ALTERNATE_STREAM = 0x0002;
        /// Another name of a file. In a [`FsTree`], the first name of the file
        /// does not have this flag, so its content counts one time. In a
        /// directory listing, a backend can set it on each name.
        const HARD_LINK        = 0x0004;
        /// Reparse point (symlink, junction, mount point).
        const REPARSE_POINT    = 0x0008;
        /// Deleted entry (FAT `0xE5`, NTFS with no `IN_USE` flag).
        const DELETED          = 0x0010;
        /// Volume label entry (FAT).
        const VOLUME_LABEL     = 0x0020;
        /// OS/filesystem metadata file (e.g. NTFS `$MFT`, `$Volume`).
        const SYSTEM_FILE      = 0x0040;
    }
}

/// A directory entry returned by [`TargetFilesystem::read_dir`].
///
/// The entry carries both the name/path information specific to the
/// directory listing *and* cached file metadata.  The metadata comes from
/// whatever the filesystem stores in its directory index (e.g. NTFS
/// `$FILE_NAME`, FAT directory entry).  It may be slightly stale compared to
/// the canonical metadata obtained via [`TargetFilesystem::metadata`], but
/// for a read-only mount that is acceptable and avoids an extra I/O per
/// entry.
#[derive(Debug, Clone)]
pub struct FsEntry {
    /// Entry name within its parent directory.
    pub name: String,
    /// Full path of the entry as reported by the backend.
    pub path: PathBuf,
    /// Special properties of this entry.  Empty for normal files/dirs.
    pub flags: FsEntryFlags,
    /// Filesystem-level file identifier (NTFS file record number, ext4
    /// inode, FAT starting cluster, etc.).
    ///
    /// Used to correlate multiple entries that refer to the same file
    /// (e.g. a Win32 long name and a DOS 8.3 short name).
    /// `None` if the filesystem doesn't expose this.
    pub file_id: Option<u64>,
    /// Cached metadata from the directory index.
    pub metadata: FsMetadata,
}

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

impl std::fmt::Debug for OpenedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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

    /// Returns the backend context when it has type `T`.
    ///
    /// Filesystem implementations use this to recover the concrete parser
    /// handle they placed in [`OpenedFile::new`]. A missing value indicates
    /// that a handle was passed to a different filesystem implementation.
    pub fn context_mut<T: Any + Send>(&mut self) -> Option<&mut T> {
        self.context.downcast_mut()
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
    entries: Option<Box<[FsEntry]>>,
}

impl std::fmt::Debug for OpenedDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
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

    /// Returns the backend context when it has type `T`.
    ///
    /// Filesystem implementations use this to recover the concrete parser
    /// state they placed in [`OpenedDirectory::new`].
    pub fn context_mut<T: Any + Send>(&mut self) -> Option<&mut T> {
        self.context.downcast_mut()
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

/// Unified filesystem interface.
///
/// The interface reads. A filesystem that can also change its source returns
/// the write side from [`writer`](Self::writer).
///
/// This trait abstracts over different filesystem sources: live directories
/// (via `std::fs`), raw filesystem images parsed in userspace, remote
/// systems, and so on.
///
/// Paths are forward-slash separated and relative to the filesystem root
/// (no leading slash required; one is tolerated).
///
/// Methods take `&mut self` because some backends require mutable access to
/// an underlying reader.
pub trait TargetFilesystem: Send {
    /// Return the write side of this filesystem.
    ///
    /// The default is `None`: the filesystem is read-only. A backend asks for
    /// it only for a mount with [`MountAccess::ReadWrite`](crate::MountAccess).
    fn writer(&mut self) -> Option<&mut dyn WritableFilesystem> {
        None
    }

    /// Resolve a path and create state owned by one open handle.
    ///
    /// The default retains only the path and metadata. Parser-backed
    /// filesystems should override this to detach their native file or
    /// directory state into the returned target.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be opened.
    fn open(&mut self, path: &str) -> FsResult<OpenedTarget> {
        let metadata = self.metadata(path)?;
        if metadata.is_dir {
            Ok(OpenedTarget::directory(path, metadata, ()))
        } else {
            Ok(OpenedTarget::file(path, metadata, ()))
        }
    }

    /// Read bytes through state retained by an open file handle.
    ///
    /// The default delegates to [`read_at`](Self::read_at) using the retained
    /// path. Parser-backed filesystems should override this to use the
    /// handle's native stream directly.
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is invalid or the requested bytes cannot
    /// be read.
    fn read_open_file(
        &mut self,
        file: &mut OpenedFile,
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<usize> {
        self.read_at(file.path(), offset, buffer)
    }

    /// Load entries through state retained by an open directory handle.
    ///
    /// The default delegates to [`read_dir`](Self::read_dir) using the
    /// retained path. Successful results are cached by
    /// [`opened_directory_entries`](Self::opened_directory_entries).
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is invalid or the directory cannot be
    /// listed.
    fn load_open_directory(&mut self, directory: &mut OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        self.read_dir(directory.path())
    }

    /// Return the listing cached on an open directory, loading it once.
    ///
    /// # Errors
    ///
    /// Returns an error if the first listing attempt fails.
    fn opened_directory_entries<'a>(
        &mut self,
        directory: &'a mut OpenedDirectory,
    ) -> FsResult<&'a [FsEntry]> {
        if directory.entries.is_none() {
            let entries = self.load_open_directory(directory)?;
            directory.entries = Some(entries.into_boxed_slice());
        }
        Ok(directory
            .entries
            .as_deref()
            .expect("a successful directory load populates the handle"))
    }

    /// Read the entire contents of a file.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist, is not a file, or
    /// cannot be read.
    fn read(&mut self, path: &str) -> FsResult<Vec<u8>>;

    /// Read file bytes starting at `offset` into `buffer`.
    ///
    /// The returned count is at most `buffer.len()`. A read at or beyond the
    /// end of the file returns zero. The default implementation preserves
    /// compatibility with whole-file backends by calling [`read`](Self::read);
    /// parsers and remote filesystems should override this method when they can
    /// issue a bounded read.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist, is not a file, or the
    /// requested bytes cannot be read.
    fn read_at(&mut self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let data = self.read(path)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(data.len());
        let count = buffer.len().min(data.len() - start);
        buffer[..count].copy_from_slice(&data[start..start + count]);
        Ok(count)
    }

    /// Check if a path exists (fallible version).
    ///
    /// # Errors
    ///
    /// Returns an error if existence could not be determined (e.g. an I/O
    /// failure while querying the backend).
    fn try_exists(&mut self, path: &str) -> FsResult<bool>;

    /// Check if a path is a directory (fallible version).
    ///
    /// # Errors
    ///
    /// Returns an error if the check itself failed; a missing path is
    /// `Ok(false)`, not an error.
    fn try_is_dir(&mut self, path: &str) -> FsResult<bool>;

    /// Check if a path is a file (fallible version).
    ///
    /// # Errors
    ///
    /// Returns an error if the check itself failed; a missing path is
    /// `Ok(false)`, not an error.
    fn try_is_file(&mut self, path: &str) -> FsResult<bool>;

    /// Check if a path exists.
    ///
    /// Returns `false` on error. Use [`try_exists`](Self::try_exists) when
    /// you need to distinguish "not found" from I/O errors.
    fn exists(&mut self, path: &str) -> bool {
        self.try_exists(path).unwrap_or(false)
    }

    /// Check if a path is a directory.
    ///
    /// Returns `false` on error. Use [`try_is_dir`](Self::try_is_dir) when
    /// you need to distinguish "not a directory" from I/O errors.
    fn is_dir(&mut self, path: &str) -> bool {
        self.try_is_dir(path).unwrap_or(false)
    }

    /// Check if a path is a file.
    ///
    /// Returns `false` on error. Use [`try_is_file`](Self::try_is_file)
    /// when you need to distinguish "not a file" from I/O errors.
    fn is_file(&mut self, path: &str) -> bool {
        self.try_is_file(path).unwrap_or(false)
    }

    /// Get metadata for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or metadata could not
    /// be read.
    fn metadata(&mut self, path: &str) -> FsResult<FsMetadata>;

    /// List directory contents.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist, is not a directory,
    /// or cannot be listed.
    fn read_dir(&mut self, path: &str) -> FsResult<Vec<FsEntry>>;

    /// Read all files and directories of the volume.
    ///
    /// # Errors
    ///
    /// See [`tree_with_progress`](Self::tree_with_progress).
    fn tree(&mut self) -> FsResult<FsTree> {
        self.tree_with_progress(&mut NoProgress)
    }

    /// Read all files and directories of the volume, and report the progress.
    ///
    /// `progress` gets the amount that is done and the total, or 0 if the total
    /// is not known. The unit depends on the filesystem. It returns `false` to
    /// cancel.
    ///
    /// The default lists each directory. It leaves out the names that
    /// [`filter_entries`](crate::filter_entries) hides, and it does not know
    /// the [allocated size](crate::TreeMetadata::allocated). A backend whose
    /// format has a table of all files should override this, because one scan
    /// of the table is much faster. NTFS does, and its tree also has the
    /// system files and the orphans.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Cancelled`] if `progress` cancels, and another error
    /// if the root cannot be read. Damage in another place counts in
    /// [`FsTree::unreadable`].
    fn tree_with_progress(&mut self, progress: &mut dyn Progress) -> FsResult<FsTree> {
        read_directories(self, progress)
    }

    /// Read a file as a UTF-8 string.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or its contents are
    /// not valid UTF-8.
    fn read_to_string(&mut self, path: &str) -> FsResult<String> {
        let bytes = self.read(path)?;
        String::from_utf8(bytes).map_err(|e| FsError::Filesystem(format!("Invalid UTF-8: {e}")))
    }

    /// Returns the total size of the filesystem volume in bytes, if known.
    ///
    /// Used by mount backends to report disk space to the OS.
    /// Returns `None` by default (unknown / not applicable).
    fn total_size(&self) -> Option<u64> {
        None
    }

    /// Returns the number of free (unallocated) bytes on the volume, if
    /// known.
    ///
    /// Used by mount backends to report free space to the OS.
    /// Returns `None` by default (unknown / not applicable).
    fn free_space(&mut self) -> Option<u64> {
        None
    }

    /// Canonical filesystem UUID used by mount tables, if the format has one.
    ///
    /// The returned spelling follows the operating system's conventional
    /// `UUID=` form for the filesystem (for example, RFC 4122 form for ext and
    /// Btrfs, or `XXXX-XXXX` for FAT).
    fn volume_uuid(&self) -> Option<String> {
        None
    }

    /// Advisory messages about *how* the volume was opened: a fallback that
    /// was taken (a backup boot sector or superblock stood in for a damaged
    /// primary), a degraded mode that is in effect (salvage listing, journal
    /// replay declined), or a limitation of the source (truncated media).
    ///
    /// Read-only tooling must surface these — a mount that quietly used a
    /// backup structure is a mount whose view may differ from the primary's,
    /// and an evidence handler needs to know that. The default is no
    /// notices; drivers that take such paths override it.
    fn notices(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Normalizes a filesystem path by converting backslashes to forward slashes
/// and stripping a leading drive letter (for example, `C:\foo` becomes
/// `foo`).
///
/// The original path is borrowed when it needs no separator conversion.
/// Removing a drive or root prefix also returns a borrowed subslice; only a
/// remaining backslash requires an owned result.
#[must_use]
pub fn normalize_path(path: &str) -> Cow<'_, str> {
    let without_drive = if path.len() >= 2
        && path.as_bytes()[0].is_ascii_alphabetic()
        && path.as_bytes()[1] == b':'
    {
        &path[2..]
    } else {
        path
    };
    let relative = without_drive.trim_start_matches(['/', '\\']);

    if relative.contains('\\') {
        Cow::Owned(relative.replace('\\', "/"))
    } else {
        Cow::Borrowed(relative)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_path_strips_drive_letter() {
        assert_eq!(normalize_path("C:\\Windows\\System32"), "Windows/System32");
    }

    #[test]
    fn normalize_path_strips_drive_with_forward_slash() {
        assert_eq!(normalize_path("C:/Users/test"), "Users/test");
    }

    #[test]
    fn normalize_path_strips_leading_slash() {
        assert_eq!(normalize_path("/etc/passwd"), "etc/passwd");
    }

    #[test]
    fn normalize_path_converts_backslashes() {
        assert_eq!(normalize_path("foo\\bar\\baz"), "foo/bar/baz");
    }

    #[test]
    fn normalize_path_empty_string() {
        assert_eq!(normalize_path(""), "");
    }

    #[test]
    fn normalize_path_drive_letter_only() {
        assert_eq!(normalize_path("C:\\"), "");
    }

    #[test]
    fn normalize_path_lowercase_drive() {
        assert_eq!(normalize_path("d:\\data\\file.txt"), "data/file.txt");
    }

    #[test]
    fn normalize_path_no_prefix() {
        assert_eq!(normalize_path("relative/path"), "relative/path");
    }

    #[test]
    fn normalize_path_borrows_when_no_separator_conversion_is_needed() {
        assert!(matches!(
            normalize_path("C:/Users/test"),
            Cow::Borrowed("Users/test")
        ));
        assert!(matches!(
            normalize_path("relative/path"),
            Cow::Borrowed("relative/path")
        ));
    }

    #[test]
    fn normalize_path_owns_only_when_converting_separators() {
        assert!(matches!(
            normalize_path("foo\\bar"),
            Cow::Owned(ref normalized) if normalized == "foo/bar"
        ));
    }

    #[test]
    fn fs_metadata_default_is_file() {
        let meta = FsMetadata::default();
        assert!(!meta.is_dir);
        assert_eq!(meta.size, 0);
        assert!(!meta.readonly);
        assert!(!meta.hidden);
        assert!(!meta.system);
    }
}
