//! The optional write side of a filesystem.

use chrono::{DateTime, Utc};

use crate::{
    AttributeWrite, DetailChange, FileRef, FsError, FsResult, NewEntry, NewKind, OpenedFile,
    TargetFilesystem,
};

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
/// # Many requests at the same time
///
/// Each operation takes `&self`, so many threads change a volume at the same
/// time, while others read it. The implementation orders what must not overlap,
/// for example with a [`Lock`](fsmnt_parser_core::sync::Lock). A write of data
/// should not wait for a write to another file.
///
/// Two writes to the same bytes at the same time give one of the two results, or
/// a mix. Two writes to different bytes of a file both stay, also if both make
/// the file longer. A request that starts after the end of another one sees its
/// result.
///
/// # Open files
///
/// A handle stays usable after a rename of its path or of a parent directory,
/// and after the path is removed or replaced. So find the file through
/// [`OpenedFile::context`], not through [`OpenedFile::path`]. Two
/// handles of one file show the same content and the same size.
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
    fn open_writable(&self, _path: &str) -> FsResult<OpenedFile> {
        Err(FsError::Unsupported("open a file for writes"))
    }

    /// Create an empty regular file and open it for reads and writes.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::AlreadyExists`] if `path` exists. See also the trait
    /// documentation.
    fn create_file(&self, _path: &str) -> FsResult<OpenedFile> {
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
    fn write_open_file(&self, _file: &OpenedFile, _offset: u64, _data: &[u8]) -> FsResult<usize> {
        Err(FsError::Unsupported("write to a file"))
    }

    /// Make the written data of an open file durable, and what the filesystem needs to find
    /// them again: the size and a new name.
    ///
    /// This is `fsync` of a program, so it does not have to store other files. A mount does
    /// not call [`sync`](Self::sync) after it. A filesystem that can only store all its
    /// changes at once does that here too.
    ///
    /// # Errors
    ///
    /// See [`write_open_file`](Self::write_open_file).
    fn sync_open_file(&self, _file: &OpenedFile) -> FsResult<()> {
        Err(FsError::Unsupported("flush a file"))
    }

    /// Make all complete changes of the volume durable.
    ///
    /// A filesystem that holds changes in memory must implement this. A mount calls it
    /// some seconds after a change, when the system asks for the whole volume or for a
    /// directory, and at the end. Other
    /// requests can run during the call. Their changes can wait for the next one.
    ///
    /// The default does nothing, for a filesystem that holds nothing back.
    ///
    /// # Errors
    ///
    /// Returns an error if a change is not durable. A later call tries again.
    fn sync(&self) -> FsResult<()> {
        Ok(())
    }

    /// Cut a regular file to `size` bytes, or extend it with zeros.
    ///
    /// # Errors
    ///
    /// See the trait documentation.
    fn set_file_size(&self, _path: &str, _size: u64) -> FsResult<()> {
        Err(FsError::Unsupported("change the size of a file"))
    }

    /// Cut an open file to `size` bytes, or extend it with zeros.
    ///
    /// # Errors
    ///
    /// See [`write_open_file`](Self::write_open_file).
    fn set_open_file_size(&self, _file: &OpenedFile, _size: u64) -> FsResult<()> {
        Err(FsError::Unsupported("change the size of an open file"))
    }

    /// Change attributes of a file or directory.
    ///
    /// A format ignores an attribute that it cannot store.
    ///
    /// # Errors
    ///
    /// See the trait documentation.
    fn set_metadata(&self, _path: &str, _change: &MetadataChange) -> FsResult<()> {
        Err(FsError::Unsupported("change attributes"))
    }

    /// Create an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::AlreadyExists`] if `path` exists. See also the trait
    /// documentation.
    fn create_directory(&self, _path: &str) -> FsResult<()> {
        Err(FsError::Unsupported("create a directory"))
    }

    /// Remove a file name.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::NotAFile`] for a directory. See also the trait
    /// documentation.
    fn remove_file(&self, _path: &str) -> FsResult<()> {
        Err(FsError::Unsupported("remove a file"))
    }

    /// Remove an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::DirectoryNotEmpty`] if the directory has entries. See
    /// also the trait documentation.
    fn remove_directory(&self, _path: &str) -> FsResult<()> {
        Err(FsError::Unsupported("remove a directory"))
    }

    /// Move a file or directory to a new path.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::AlreadyExists`] if `to` exists and `replace` is not
    /// set. See also the trait documentation.
    fn rename(&self, _from: &str, _to: &str, _replace: bool) -> FsResult<()> {
        Err(FsError::Unsupported("rename a file"))
    }

    /// Change the owner, the group or the rights of a file.
    ///
    /// This does everything or nothing. Unlike [`set_metadata`](Self::set_metadata), it
    /// ignores nothing.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsupported`] if the filesystem cannot store one of the values. See
    /// also the trait documentation.
    fn set_details(&self, _file: FileRef<'_>, _change: &DetailChange) -> FsResult<()> {
        Err(FsError::Unsupported("change the owner or the rights"))
    }

    /// Store a whole extended attribute. Return `false` if `write` does not permit it: the
    /// attribute exists and the write must make a new one, or the other way round.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsupported`] if the filesystem has no place for the attribute,
    /// [`FsError::InvalidArgument`] for a name that no attribute can have, and
    /// [`FsError::NoSpace`] if the value does not fit. See also the trait documentation.
    fn set_attribute(
        &self,
        _file: FileRef<'_>,
        _name: &[u8],
        _value: &[u8],
        _write: AttributeWrite,
    ) -> FsResult<bool> {
        Err(FsError::Unsupported("change extended attributes"))
    }

    /// Remove an extended attribute. Return `false` if the file did not have it.
    ///
    /// # Errors
    ///
    /// See [`set_attribute`](Self::set_attribute).
    fn remove_attribute(&self, _file: FileRef<'_>, _name: &[u8]) -> FsResult<bool> {
        Err(FsError::Unsupported("change extended attributes"))
    }

    /// Open a named stream for reads and writes, as
    /// [`open_writable`](Self::open_writable) opens a file. With `create`, this makes an
    /// empty stream, which must not exist.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::NotFound`] if there is no such stream to open, and
    /// [`FsError::AlreadyExists`] if there is one to create. See also the trait
    /// documentation.
    fn open_stream_writable(
        &self,
        _file: FileRef<'_>,
        _name: &str,
        _create: bool,
    ) -> FsResult<OpenedFile> {
        Err(FsError::Unsupported("change named streams"))
    }

    /// Remove a named stream.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::NotFound`] if there is no such stream. See also the trait
    /// documentation.
    fn remove_stream(&self, _file: FileRef<'_>, _name: &str) -> FsResult<()> {
        Err(FsError::Unsupported("change named streams"))
    }

    /// Store a security descriptor in the self-relative form. A part that the descriptor does
    /// not have stays as it is.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::InvalidArgument`] if the bytes are no descriptor. See also the trait
    /// documentation.
    fn set_security_descriptor(&self, _file: FileRef<'_>, _descriptor: &[u8]) -> FsResult<()> {
        Err(FsError::Unsupported("change security descriptors"))
    }

    /// Change the label of the volume. An empty text removes it.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::InvalidArgument`] if the format cannot store the label. See also the
    /// trait documentation.
    fn set_label(&self, _label: &str) -> FsResult<()> {
        Err(FsError::Unsupported("change the label"))
    }

    /// Create an entry of any type with its attributes. No other request sees the entry
    /// without them. Return the open file for [`NewKind::File`], and `None` for the other
    /// types.
    ///
    /// The default makes files and directories without attributes, through
    /// [`create_file`](Self::create_file) and [`create_directory`](Self::create_directory).
    ///
    /// # Errors
    ///
    /// Returns [`FsError::AlreadyExists`] if `path` exists, and [`FsError::Unsupported`] if
    /// the filesystem cannot store the type or one of the attributes. Nothing is made then.
    /// See also the trait documentation.
    fn create_entry(&self, path: &str, new: &NewEntry<'_>) -> FsResult<Option<OpenedFile>> {
        if !new.has_defaults() {
            return Err(FsError::Unsupported("create a file with attributes"));
        }
        match new.kind {
            NewKind::File => self.create_file(path).map(Some),
            NewKind::Directory => self.create_directory(path).map(|()| None),
            NewKind::Symlink { .. } => Err(FsError::Unsupported("create a symbolic link")),
            NewKind::Pipe | NewKind::Socket | NewKind::CharDevice(_) | NewKind::BlockDevice(_) => {
                Err(FsError::Unsupported("create a special file"))
            }
        }
    }

    /// Give a file another name, as a hard link.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::AlreadyExists`] if `path` exists, and [`FsError::NotAFile`] for a
    /// directory. See also the trait documentation.
    fn create_link(&self, _existing: FileRef<'_>, _path: &str) -> FsResult<()> {
        Err(FsError::Unsupported("create a hard link"))
    }
}
