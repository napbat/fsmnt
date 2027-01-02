//! Filesystem abstraction consumed by the mount backends.
//!
//! [`TargetFilesystem`] is the interface a filesystem source must implement
//! to be mountable with [`crate::mount`]. Implementations can be backed by
//! anything that looks like a file tree: a host directory
//! ([`crate::DirFilesystem`]), a raw partition image parsed in userspace, a
//! remote system, and so on.

mod write;

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::ControlFlow;

pub use write::{MetadataChange, WritableFilesystem};

use nostdio::{NoProgress, Progress};

use fsmnt_parser_core::memory::try_box;

use crate::filter::mark_aliases;
use crate::listing::list_entries;
use crate::tree::{FsTree, read_directories};
use crate::{
    AttributeEntry, DeletedFile, Detail, DetailMask, FileKind, FileRef, FsDetails, FsEntry,
    FsError, FsMetadata, FsResult, ListDetail, ListEntry, ListOutcome, ListPosition,
    OpenedDirectory, OpenedFile, OpenedTarget, StreamEntry, VolumeInfo,
};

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
/// # Requests at the same time
///
/// Each read takes `&self`, so many threads can read one volume and one open file
/// at the same time. An implementation must not hold a lock while it waits for
/// its source. Keep a buffer or a cache in a
/// [`Spare`](fsmnt_parser_core::memory::Spare) instead.
///
/// A change goes through the [`writer`](Self::writer), which many threads can use
/// at the same time too.
///
/// # Memory
///
/// An implementation in this repository gives [`FsError::OutOfMemory`] if an
/// allocation fails while it reads an open file.
pub trait TargetFilesystem: Send + Sync {
    /// Return the write side of this filesystem.
    ///
    /// The default is `None`: the filesystem is read-only. A backend asks for
    /// it only for a mount with [`MountAccess::ReadWrite`](crate::MountAccess).
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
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
    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        let metadata = self.metadata(path)?;
        if metadata.is_dir {
            Ok(OpenedTarget::directory(path, metadata, ())?)
        } else {
            Ok(OpenedTarget::file(path, metadata, ())?)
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
    fn read_open_file(&self, file: &OpenedFile, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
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
    fn load_open_directory(&self, directory: &OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        self.read_dir(directory.path())
    }

    /// Return the listing cached on an open directory, loading it once.
    ///
    /// # Errors
    ///
    /// Returns an error if the first listing attempt fails.
    fn opened_directory_entries<'a>(
        &self,
        directory: &'a OpenedDirectory,
    ) -> FsResult<&'a [FsEntry]> {
        if let Some(entries) = directory.entries.get() {
            return Ok(entries);
        }
        let mut entries = self.load_open_directory(directory)?;
        mark_aliases(&mut entries)?;
        let entries = try_box(entries)?;
        // Another request can have stored the same list in between.
        let _ = directory.entries.set(entries);
        Ok(directory
            .entries
            .get()
            .expect("a successful directory load populates the handle"))
    }

    /// Give the entries of an open directory to `visit`, from a position on.
    ///
    /// The visitor gets one entry after the other until it breaks. An entry for which it
    /// breaks counts as not taken: to continue, call this again with the
    /// [`next`](ListEntry::next) of the last entry that was taken. So a buffer that is full
    /// is no problem. [`ListPosition`] states what happens if the directory changes in
    /// between.
    ///
    /// The default loads the whole directory one time for each handle, and then gives that
    /// state. [`START`](ListPosition::START) does not read it again.
    ///
    /// # Implementation
    ///
    /// Read the directory in parts of a fixed size, so that the memory does not depend on
    /// the number of entries. Hold no lock during a call of `visit`: it can copy to the
    /// memory of a program, and that can lead to a read of this volume. A position must
    /// name a place that changes of the directory do not move: a hash or an index that the
    /// format keeps for the entry, and not the offset in a block. If the format has only
    /// the name as a key, keep the names of the last part in the handle.
    /// Set [`FsEntryFlags::SHORT_ALIAS`](crate::FsEntryFlags::SHORT_ALIAS) for short names.
    /// The numbers go up to [`ListPosition::MAX`].
    ///
    /// # Errors
    ///
    /// Returns an error if the handle is invalid or the directory cannot be read. The
    /// visitor can have entries already, and the caller can use them.
    fn list_open_directory(
        &self,
        directory: &OpenedDirectory,
        from: ListPosition,
        _detail: ListDetail,
        visit: &mut dyn FnMut(&ListEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<ListOutcome> {
        let entries = self.opened_directory_entries(directory)?;
        Ok(list_entries(entries, from, visit))
    }

    /// Read the facts about a file that [`metadata`](Self::metadata) does not have.
    ///
    /// The result has at least the facts of `want` that this filesystem knows. It can have
    /// more, if they cost nothing.
    ///
    /// The default knows only whether the file is a directory or a link.
    ///
    /// # Errors
    ///
    /// Returns an error if the file does not exist or cannot be read. A fact that this
    /// cannot tell is no error, but [`Detail::Unknown`].
    fn details(&self, file: FileRef<'_>, _want: DetailMask) -> FsResult<FsDetails> {
        let kind = match file {
            FileRef::Path(path) => FileKind::from_metadata(&self.metadata(path)?),
            FileRef::File(file) => FileKind::from_metadata(file.metadata()),
            FileRef::Directory(_) => Some(FileKind::Directory),
        };
        Ok(FsDetails {
            kind: kind.map_or(Detail::Unknown, Detail::Known),
            ..FsDetails::default()
        })
    }

    /// Give the names of the extended attributes to `visit`, until it breaks.
    ///
    /// The access lists of POSIX are the attributes `system.posix_acl_access` and
    /// `system.posix_acl_default`, in the format that the Linux kernel gives to programs.
    /// Named streams are no attributes.
    ///
    /// A filesystem whose format has no attributes returns without a call of `visit`.
    /// Hold no lock during a call of `visit`.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsupported`] if the format can have attributes, but this cannot
    /// read them.
    fn list_attributes(
        &self,
        _file: FileRef<'_>,
        _visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        Err(FsError::Unsupported("read extended attributes"))
    }

    /// Return the length of an extended attribute, or `None` if the file does not have it.
    ///
    /// The default asks [`list_attributes`](Self::list_attributes).
    ///
    /// # Errors
    ///
    /// See [`list_attributes`](Self::list_attributes).
    fn attribute_size(&self, file: FileRef<'_>, name: &[u8]) -> FsResult<Option<u64>> {
        let mut size = None;
        self.list_attributes(file, &mut |entry| {
            if entry.name == name {
                size = Some(entry.size);
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        })?;
        Ok(size)
    }

    /// Read bytes of an extended attribute from `offset`, and return their number. Return
    /// `None` if the file does not have the attribute.
    ///
    /// # Errors
    ///
    /// See [`list_attributes`](Self::list_attributes).
    fn read_attribute(
        &self,
        _file: FileRef<'_>,
        _name: &[u8],
        _offset: u64,
        _buffer: &mut [u8],
    ) -> FsResult<Option<usize>> {
        Err(FsError::Unsupported("read extended attributes"))
    }

    /// Give the named streams of a file or a directory to `visit`, until it breaks.
    ///
    /// A filesystem whose format has no named streams returns without a call of `visit`.
    /// Hold no lock during a call of `visit`.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsupported`] if the format can have streams, but this cannot read
    /// them.
    fn list_streams(
        &self,
        _file: FileRef<'_>,
        _visit: &mut dyn FnMut(&StreamEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        Err(FsError::Unsupported("read named streams"))
    }

    /// Open a named stream for [`read_open_file`](Self::read_open_file). The path of the
    /// handle is the one of the file, and the size in its metadata is that of the stream.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::NotFound`] if the file has no such stream, also if the format has no
    /// streams. Returns [`FsError::InvalidPath`] for an empty name.
    fn open_stream(&self, _file: FileRef<'_>, _name: &str) -> FsResult<OpenedFile> {
        Err(FsError::Unsupported("read named streams"))
    }

    /// Read the security descriptor of Windows, in the self-relative form. It has the
    /// owner, the group and the access lists. The caller removes the parts that the program
    /// may not see.
    ///
    /// Returns `None` if the file has none, also if the format has no place for it.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsupported`] if the format can have descriptors, but this cannot
    /// read them.
    fn security_descriptor(&self, _file: FileRef<'_>) -> FsResult<Option<Vec<u8>>> {
        Err(FsError::Unsupported("read security descriptors"))
    }

    /// Read the label and the limits of the volume.
    ///
    /// The default knows nothing.
    ///
    /// # Errors
    ///
    /// Returns an error if the volume cannot be read.
    fn volume_info(&self) -> FsResult<VolumeInfo> {
        Ok(VolumeInfo::default())
    }

    /// Read the entire contents of a file.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist, is not a file, or
    /// cannot be read.
    fn read(&self, path: &str) -> FsResult<Vec<u8>>;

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
    fn read_at(&self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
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
    fn try_exists(&self, path: &str) -> FsResult<bool>;

    /// Check if a path is a directory (fallible version).
    ///
    /// # Errors
    ///
    /// Returns an error if the check itself failed; a missing path is
    /// `Ok(false)`, not an error.
    fn try_is_dir(&self, path: &str) -> FsResult<bool>;

    /// Check if a path is a file (fallible version).
    ///
    /// # Errors
    ///
    /// Returns an error if the check itself failed; a missing path is
    /// `Ok(false)`, not an error.
    fn try_is_file(&self, path: &str) -> FsResult<bool>;

    /// Check if a path exists.
    ///
    /// Returns `false` on error. Use [`try_exists`](Self::try_exists) when
    /// you need to distinguish "not found" from I/O errors.
    fn exists(&self, path: &str) -> bool {
        self.try_exists(path).unwrap_or(false)
    }

    /// Check if a path is a directory.
    ///
    /// Returns `false` on error. Use [`try_is_dir`](Self::try_is_dir) when
    /// you need to distinguish "not a directory" from I/O errors.
    fn is_dir(&self, path: &str) -> bool {
        self.try_is_dir(path).unwrap_or(false)
    }

    /// Check if a path is a file.
    ///
    /// Returns `false` on error. Use [`try_is_file`](Self::try_is_file)
    /// when you need to distinguish "not a file" from I/O errors.
    fn is_file(&self, path: &str) -> bool {
        self.try_is_file(path).unwrap_or(false)
    }

    /// Get metadata for a path.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or metadata could not
    /// be read.
    fn metadata(&self, path: &str) -> FsResult<FsMetadata>;

    /// List directory contents.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist, is not a directory,
    /// or cannot be listed.
    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>>;

    /// Read where a symbolic link leads, as the filesystem stores it.
    ///
    /// The target is text that nobody has checked. It can be absolute, can lead
    /// out of the volume, and does not have to exist.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::InvalidPath`] if the entry is no symbolic link, and
    /// [`FsError::Unsupported`] if the filesystem has none.
    fn read_link(&self, _path: &str) -> FsResult<Vec<u8>> {
        Err(FsError::Unsupported("read a symbolic link"))
    }

    /// Read all files and directories of the volume.
    ///
    /// # Errors
    ///
    /// See [`tree_with_progress`](Self::tree_with_progress).
    fn tree(&self) -> FsResult<FsTree> {
        self.tree_with_progress(&mut NoProgress)
    }

    /// Read all files and directories of the volume, and report the progress.
    ///
    /// `progress` gets the amount that is done and the total, or 0 if the total
    /// is not known. The unit depends on the filesystem. It returns `false` to
    /// cancel.
    ///
    /// The default lists each directory. It leaves out the names that
    /// [`filter_entries`](crate::filter_entries) hides. A backend whose format
    /// has a table of all files should override this, because one scan of the
    /// table is much faster. NTFS, ext, Btrfs and F2FS do, and their trees also have
    /// the orphans. Those of NTFS and ext have the system files too.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Cancelled`] if `progress` cancels, and another error
    /// if the root cannot be read. Damage in another place counts in
    /// [`FsTree::unreadable`].
    fn tree_with_progress(&self, progress: &mut dyn Progress) -> FsResult<FsTree> {
        read_directories(self, progress)
    }

    /// Return in how many places a directory with one
    /// [`file_id`](crate::FsEntry::file_id) can be.
    ///
    /// Directories of a damaged volume can hold each other, and then they have paths without
    /// an end, and more of them than any computer can list. A walk over all directories uses
    /// this number to stop. With `None`, which is the default, directories with one number
    /// can be different ones, as on a host with several volumes.
    fn directory_places(&self) -> Option<usize> {
        None
    }

    /// Find the files that are deleted, but that the filesystem still describes.
    ///
    /// `progress` works as for [`tree_with_progress`](Self::tree_with_progress).
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Unsupported`] if this cannot find deleted files,
    /// [`FsError::Cancelled`] if `progress` cancels, and another error if the
    /// tables of the filesystem cannot be read.
    fn deleted_files(&self, _progress: &mut dyn Progress) -> FsResult<Vec<DeletedFile>> {
        Err(FsError::Unsupported("find deleted files"))
    }

    /// Open the content of a deleted file, for
    /// [`read_open_file`](Self::read_open_file).
    ///
    /// The bytes are what its space has now. See [`DeletedFile::content`].
    ///
    /// # Errors
    ///
    /// Returns [`FsError::NotFound`] if the file is not there any more,
    /// [`FsError::NotAFile`] for a directory, and another error if the place of
    /// the content cannot be read.
    fn open_deleted(&self, _file: &DeletedFile) -> FsResult<OpenedFile> {
        Err(FsError::Unsupported("read deleted files"))
    }

    /// Read a file as a UTF-8 string.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read or its contents are
    /// not valid UTF-8.
    fn read_to_string(&self, path: &str) -> FsResult<String> {
        let bytes = self.read(path)?;
        String::from_utf8(bytes).map_err(FsError::format)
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
    fn free_space(&self) -> Option<u64> {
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
