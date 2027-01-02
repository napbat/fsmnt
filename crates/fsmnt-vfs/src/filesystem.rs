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
pub use write::{MetadataChange, WritableFilesystem};

use nostdio::{NoProgress, Progress};

use fsmnt_parser_core::memory::try_box;

use crate::tree::{FsTree, read_directories};
use crate::{
    DeletedFile, FsEntry, FsError, FsMetadata, FsResult, OpenedDirectory, OpenedFile, OpenedTarget,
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
/// A change takes `&mut self`. A program that reads and writes puts the
/// filesystem into a reader-writer lock of its system: shared for a read, and
/// exclusive for a change.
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
        let entries = try_box(self.load_open_directory(directory)?)?;
        // Another request can have stored the same list in between.
        let _ = directory.entries.set(entries);
        Ok(directory
            .entries
            .get()
            .expect("a successful directory load populates the handle"))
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
    /// table is much faster. NTFS, ext and Btrfs do, and their trees also have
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
