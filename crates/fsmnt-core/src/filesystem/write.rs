//! The optional write side of a filesystem.

use chrono::{DateTime, Utc};

use super::{FsError, FsResult, OpenedFile, TargetFilesystem};

/// The attributes to change on a file or directory. `None` keeps a value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MetadataChange {
    /// New creation time.
    pub created: Option<DateTime<Utc>>,
    /// New time of the last content change.
    pub modified: Option<DateTime<Utc>>,
    /// New time of the last access.
    pub accessed: Option<DateTime<Utc>>,
    /// New read-only state.
    pub readonly: Option<bool>,
    /// New hidden state.
    pub hidden: Option<bool>,
    /// New system state.
    pub system: Option<bool>,
}

/// A filesystem that can change its source.
///
/// A mount backend gets this interface from [`TargetFilesystem::writer`]. Each
/// operation returns [`FsError::Unsupported`] by default, so a format can add
/// the operations one at a time.
///
/// # Open files
///
/// A handle stays usable after a rename of its path or of a parent directory,
/// and after the path is removed or replaced. So find the file through
/// [`OpenedFile::context_mut`], not through [`OpenedFile::path`]. A mount
/// backend shares one handle between all programs that open a file, so two
/// handles of one file need no synchronization.
///
/// Paths follow the rules of [`TargetFilesystem`]. An implementation must not
/// leave the source inconsistent when an operation fails.
///
/// # Errors
///
/// Each operation returns [`FsError::ReadOnly`] if the source of `path` cannot
/// change, and the matching variant of [`FsError`] for each other failure.
pub trait WritableFilesystem: TargetFilesystem {
    /// Open an existing regular file for reads and writes.
    ///
    /// [`TargetFilesystem::read_open_file`] accepts the returned handle too.
    ///
    /// # Errors
    ///
    /// See the trait documentation.
    fn open_writable(&mut self, _path: &str) -> FsResult<OpenedFile> {
        Err(FsError::Unsupported("open a file for writes"))
    }

    /// Create an empty regular file and open it for reads and writes.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::AlreadyExists`] if `path` exists. See also the trait
    /// documentation.
    fn create_file(&mut self, _path: &str) -> FsResult<OpenedFile> {
        Err(FsError::Unsupported("create a file"))
    }

    /// Write `data` at `offset`, and return the number of bytes written.
    ///
    /// A write beyond the end makes the file longer. The bytes in between read
    /// as zeros.
    ///
    /// # Errors
    ///
    /// Returns an error if `file` is not a handle of
    /// [`open_writable`](Self::open_writable) or
    /// [`create_file`](Self::create_file). See also the trait documentation.
    fn write_open_file(
        &mut self,
        _file: &mut OpenedFile,
        _offset: u64,
        _data: &[u8],
    ) -> FsResult<usize> {
        Err(FsError::Unsupported("write to a file"))
    }

    /// Make the written data of an open file durable.
    ///
    /// # Errors
    ///
    /// See [`write_open_file`](Self::write_open_file).
    fn sync_open_file(&mut self, _file: &mut OpenedFile) -> FsResult<()> {
        Err(FsError::Unsupported("flush a file"))
    }

    /// Cut a regular file to `size` bytes, or extend it with zeros.
    ///
    /// # Errors
    ///
    /// See the trait documentation.
    fn set_file_size(&mut self, _path: &str, _size: u64) -> FsResult<()> {
        Err(FsError::Unsupported("change the size of a file"))
    }

    /// Cut an open file to `size` bytes, or extend it with zeros.
    ///
    /// # Errors
    ///
    /// See [`write_open_file`](Self::write_open_file).
    fn set_open_file_size(&mut self, _file: &mut OpenedFile, _size: u64) -> FsResult<()> {
        Err(FsError::Unsupported("change the size of an open file"))
    }

    /// Change attributes of a file or directory.
    ///
    /// A format ignores an attribute that it cannot store.
    ///
    /// # Errors
    ///
    /// See the trait documentation.
    fn set_metadata(&mut self, _path: &str, _change: &MetadataChange) -> FsResult<()> {
        Err(FsError::Unsupported("change attributes"))
    }

    /// Create an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::AlreadyExists`] if `path` exists. See also the trait
    /// documentation.
    fn create_directory(&mut self, _path: &str) -> FsResult<()> {
        Err(FsError::Unsupported("create a directory"))
    }

    /// Remove a file name.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::NotAFile`] for a directory. See also the trait
    /// documentation.
    fn remove_file(&mut self, _path: &str) -> FsResult<()> {
        Err(FsError::Unsupported("remove a file"))
    }

    /// Remove an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::DirectoryNotEmpty`] if the directory has entries. See
    /// also the trait documentation.
    fn remove_directory(&mut self, _path: &str) -> FsResult<()> {
        Err(FsError::Unsupported("remove a directory"))
    }

    /// Move a file or directory to a new path.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::AlreadyExists`] if `to` exists and `replace` is not
    /// set. See also the trait documentation.
    fn rename(&mut self, _from: &str, _to: &str, _replace: bool) -> FsResult<()> {
        Err(FsError::Unsupported("rename a file"))
    }
}
