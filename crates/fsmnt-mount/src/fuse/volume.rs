//! The operations of a mounted volume, without the FUSE protocol.

use std::collections::HashMap;
use std::io;
use std::time::SystemTime;

use fsmnt_vfs::{
    FsError, FsMetadata, FsResult, MetadataChange, MountConfig, OpenedFile, TargetFilesystem,
    WritableFilesystem, filter_entries, from_system_time, to_system_time,
};
use fuser::{FileAttr, FileType, INodeNo};
use tracing::warn;

use super::inodes::{Inodes, ROOT_INO};

/// The mode bits that let someone write.
const WRITE_BITS: u32 = 0o222;

/// One entry of a directory listing.
pub(super) struct ListedEntry {
    pub(super) name: String,
    pub(super) ino: u64,
    pub(super) kind: FileType,
}

/// The attributes that a program changes. `None` keeps a value.
#[derive(Clone, Copy, Default)]
pub(super) struct AttributeChange {
    pub(super) size: Option<u64>,
    pub(super) mode: Option<u32>,
    pub(super) created: Option<SystemTime>,
    pub(super) modified: Option<SystemTime>,
    pub(super) accessed: Option<SystemTime>,
}

/// A file that programs have open on a writable volume.
///
/// All programs share one handle for each file. So each of them sees the
/// writes of the others, and a file stays usable after its name is gone.
struct OpenFile {
    file: OpenedFile,
    /// What the file looked like last. This counts after its name is gone.
    metadata: FsMetadata,
    writable: bool,
    users: u64,
}

/// All state that the FUSE callbacks change.
pub(super) struct Volume {
    fs: Box<dyn TargetFilesystem>,
    inodes: Inodes,
    /// The open files of a writable volume, by inode number.
    open_files: HashMap<u64, OpenFile>,
    /// The listing of each open directory. A program can remove entries while
    /// it reads a directory, and the offsets must stay valid.
    listings: HashMap<u64, Option<Vec<ListedEntry>>>,
    next_listing: u64,
    writable: bool,
    total_bytes: u64,
}

impl Volume {
    pub(super) fn new(fs: Box<dyn TargetFilesystem>, config: &MountConfig) -> Self {
        let total_bytes = match config.total_bytes {
            0 => fs.total_size().unwrap_or(0),
            total_bytes => total_bytes,
        };
        Self {
            fs,
            inodes: Inodes::new(),
            open_files: HashMap::new(),
            listings: HashMap::new(),
            next_listing: 1,
            writable: config.is_writable(),
            total_bytes,
        }
    }

    // ── Names ──────────────────────────────────────────────────

    /// Find `name` in `parent`, and give the kernel a reference to it.
    pub(super) fn lookup(&mut self, parent: u64, name: &str) -> FsResult<FileAttr> {
        let path = self.child_path(parent, name)?;
        let metadata = self.fs.metadata(&path).map_err(|error| match error {
            // A name that cannot exist does not exist.
            FsError::InvalidPath(path) => FsError::NotFound(path),
            error => error,
        });
        if matches!(metadata, Err(FsError::NotFound(_))) {
            self.inodes.remove(parent, name);
        }
        self.entry(parent, name, &metadata?)
    }

    pub(super) fn forget(&mut self, ino: u64, count: u64) {
        self.inodes.forget(ino, count);
    }

    /// Give `name` an inode number and the kernel a reference to it.
    fn entry(&mut self, parent: u64, name: &str, metadata: &FsMetadata) -> FsResult<FileAttr> {
        let ino = self
            .inodes
            .insert(parent, name)
            .ok_or_else(|| unknown_inode(parent))?;
        self.inodes.remember(ino);
        Ok(self.file_attr(ino, metadata))
    }

    fn path(&self, ino: u64) -> FsResult<String> {
        self.inodes.path(ino).ok_or_else(|| unknown_inode(ino))
    }

    fn child_path(&self, parent: u64, name: &str) -> FsResult<String> {
        let mut path = self.path(parent)?;
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(name);
        Ok(path)
    }

    // ── Attributes ─────────────────────────────────────────────

    pub(super) fn attributes(&mut self, ino: u64) -> FsResult<FileAttr> {
        if ino == ROOT_INO && !self.writable {
            let root = FsMetadata {
                is_dir: true,
                ..FsMetadata::default()
            };
            return Ok(self.file_attr(ino, &root));
        }
        let metadata = self.metadata(ino)?;
        Ok(self.file_attr(ino, &metadata))
    }

    /// Return the metadata of a file, also of an open file without a name.
    fn metadata(&mut self, ino: u64) -> FsResult<FsMetadata> {
        let current = match self.path(ino) {
            Ok(path) => self.fs.metadata(&path),
            Err(error) => Err(error),
        };
        match (current, self.open_files.get_mut(&ino)) {
            (Ok(metadata), Some(open)) => {
                open.metadata.clone_from(&metadata);
                Ok(metadata)
            }
            (Err(FsError::NotFound(_)), Some(open)) => Ok(open.metadata.clone()),
            (current, _) => current,
        }
    }

    fn file_attr(&self, ino: u64, metadata: &FsMetadata) -> FileAttr {
        // Only a file shows its read-only state. On many formats the state of
        // a directory does not protect the entries in it.
        let perm = match (metadata.is_dir, self.writable && !metadata.readonly) {
            _ if metadata.is_symlink => 0o777,
            (true, _) if self.writable => 0o755,
            (true, _) => 0o555,
            (false, true) => 0o644,
            (false, false) => 0o444,
        };
        FileAttr {
            ino: INodeNo(ino),
            size: metadata.size,
            blocks: metadata.allocated.unwrap_or(metadata.size).div_ceil(512),
            atime: to_system_time(metadata.accessed),
            mtime: to_system_time(metadata.modified),
            ctime: to_system_time(metadata.modified),
            crtime: to_system_time(metadata.created),
            kind: file_type(metadata),
            perm,
            nlink: match (ino == ROOT_INO, self.inodes.path(ino)) {
                (false, None) => 0,
                _ if metadata.is_dir => 2,
                _ => 1,
            },
            uid: current_uid(),
            gid: current_gid(),
            rdev: 0,
            blksize: 512,
            flags: 0,
        }
    }

    pub(super) fn read_link(&mut self, ino: u64) -> FsResult<Vec<u8>> {
        let path = self.path(ino)?;
        self.fs.read_link(&path)
    }

    pub(super) fn set_attributes(
        &mut self,
        ino: u64,
        change: &AttributeChange,
    ) -> FsResult<FileAttr> {
        self.check_writable(ino)?;
        if let Some(size) = change.size {
            self.set_size(ino, size)?;
        }

        let mut update = MetadataChange {
            created: change.created.map(checked_time).transpose()?,
            modified: change.modified.map(checked_time).transpose()?,
            accessed: change.accessed.map(checked_time).transpose()?,
            ..MetadataChange::default()
        };
        if let Some(mode) = change.mode {
            // The write bits are the only ones that a format can store.
            let current = self.metadata(ino)?;
            let readonly = mode & WRITE_BITS == 0;
            update.readonly = (!current.is_dir && current.readonly != readonly).then_some(readonly);
        }
        if update != MetadataChange::default() {
            let path = self.path(ino)?;
            writer(&mut *self.fs)?.set_metadata(&path, &update)?;
        }
        self.attributes(ino)
    }

    fn set_size(&mut self, ino: u64, size: u64) -> FsResult<()> {
        let fs = writer(&mut *self.fs)?;
        match self.open_files.get_mut(&ino) {
            Some(open) if open.writable => {
                fs.set_open_file_size(&mut open.file, size)?;
                open.metadata.size = size;
                Ok(())
            }
            _ => {
                let path = self.inodes.path(ino).ok_or_else(|| unknown_inode(ino))?;
                fs.set_file_size(&path, size)
            }
        }
    }

    // ── Open files ─────────────────────────────────────────────

    /// Open a file. Each success needs one [`release`](Self::release).
    pub(super) fn open(&mut self, ino: u64, write: bool) -> FsResult<()> {
        if !self.writable {
            // Reads of a read-only volume go through the path.
            return if write {
                self.check_writable(ino)
            } else {
                Ok(())
            };
        }
        if let Some(open) = self.open_files.get_mut(&ino)
            && (open.writable || !write)
        {
            open.users += 1;
            return Ok(());
        }

        let path = self.path(ino)?;
        let file = if write {
            writer(&mut *self.fs)?.open_writable(&path)?
        } else {
            self.fs.open(&path)?.into_file()?
        };
        self.insert_open(ino, file, write);
        Ok(())
    }

    /// Add a user to a file, with `file` as its new shared handle.
    fn insert_open(&mut self, ino: u64, file: OpenedFile, writable: bool) {
        let users = self.open_files.get(&ino).map_or(0, |open| open.users);
        self.open_files.insert(
            ino,
            OpenFile {
                metadata: file.metadata().clone(),
                file,
                writable,
                users: users + 1,
            },
        );
    }

    pub(super) fn release(&mut self, ino: u64) {
        if let Some(open) = self.open_files.get_mut(&ino) {
            open.users -= 1;
            if open.users == 0 {
                self.open_files.remove(&ino);
            }
        }
    }

    /// Fill `buffer` from `offset`, and return the number of bytes read.
    ///
    /// The count is short only at the end of the file, because the kernel takes
    /// a short read for the end.
    pub(super) fn read(&mut self, ino: u64, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let path = self.inodes.path(ino);
        let mut open = self.open_files.get_mut(&ino);
        let mut filled = 0;
        while filled < buffer.len() {
            let offset = advance(offset, filled)?;
            let rest = &mut buffer[filled..];
            let limit = rest.len();
            let count = match (&mut open, &path) {
                (Some(open), _) => self.fs.read_open_file(&mut open.file, offset, rest)?,
                (None, Some(path)) => self.fs.read_at(path, offset, rest)?,
                (None, None) => return Err(unknown_inode(ino)),
            };
            if count == 0 {
                break;
            }
            filled += checked_count(count, limit)?;
        }
        Ok(filled)
    }

    /// Write `data` at `offset`, and return the number of bytes written.
    ///
    /// The count is short only if an error follows the bytes that it counts.
    pub(super) fn write(&mut self, ino: u64, offset: u64, data: &[u8]) -> FsResult<usize> {
        self.check_writable(ino)?;
        let fs = writer(&mut *self.fs)?;
        let open = self
            .open_files
            .get_mut(&ino)
            .filter(|open| open.writable)
            .ok_or_else(|| unknown_inode(ino))?;

        let mut written = 0;
        while written < data.len() {
            let rest = &data[written..];
            let result = advance(offset, written)
                .and_then(|offset| fs.write_open_file(&mut open.file, offset, rest))
                .and_then(|count| checked_count(count, rest.len()))
                .and_then(|count| match count {
                    0 => Err(FsError::Io(io::ErrorKind::WriteZero.into())),
                    count => Ok(count),
                });
            match result {
                Ok(count) => written += count,
                Err(error) if written == 0 => return Err(error),
                Err(error) => {
                    warn!(ino, offset, %error, "a write to the volume stopped early");
                    break;
                }
            }
        }
        open.metadata.size = open.metadata.size.max(advance(offset, written)?);
        Ok(written)
    }

    /// Make the written data of a file durable.
    pub(super) fn sync(&mut self, ino: u64) -> FsResult<()> {
        match self.open_files.get_mut(&ino) {
            Some(open) if open.writable => writer(&mut *self.fs)?.sync_open_file(&mut open.file),
            // Nothing was written through this mount.
            _ => Ok(()),
        }
    }

    // ── Changes to the tree ────────────────────────────────────

    /// Create a file, or open an existing one unless `exclusive` is set.
    ///
    /// Success also opens the file for writes.
    pub(super) fn create(
        &mut self,
        parent: u64,
        name: &str,
        mode: u32,
        exclusive: bool,
    ) -> FsResult<FileAttr> {
        let path = self.child_path(parent, name)?;
        self.check_writable(parent)?;
        let fs = writer(&mut *self.fs)?;
        let (file, created) = match fs.create_file(&path) {
            Ok(file) => (file, true),
            // Another program added the file to the source after the lookup.
            Err(FsError::AlreadyExists(_)) if !exclusive => (fs.open_writable(&path)?, false),
            Err(error) => return Err(error),
        };
        if created && mode & WRITE_BITS == 0 {
            let change = MetadataChange {
                readonly: Some(true),
                ..MetadataChange::default()
            };
            if let Err(error) = fs.set_metadata(&path, &change) {
                warn!(%path, %error, "could not make a new file read-only");
            }
        }
        let metadata = self.fs.metadata(&path)?;
        let attr = self.entry(parent, name, &metadata)?;
        self.insert_open(attr.ino.0, file, true);
        Ok(attr)
    }

    pub(super) fn create_directory(&mut self, parent: u64, name: &str) -> FsResult<FileAttr> {
        let path = self.child_path(parent, name)?;
        self.check_writable(parent)?;
        writer(&mut *self.fs)?.create_directory(&path)?;
        let metadata = self.fs.metadata(&path)?;
        self.entry(parent, name, &metadata)
    }

    pub(super) fn remove_file(&mut self, parent: u64, name: &str) -> FsResult<()> {
        let path = self.child_path(parent, name)?;
        self.check_writable(parent)?;
        self.refresh_open(parent, name);
        writer(&mut *self.fs)?.remove_file(&path)?;
        self.inodes.remove(parent, name);
        Ok(())
    }

    pub(super) fn remove_directory(&mut self, parent: u64, name: &str) -> FsResult<()> {
        let path = self.child_path(parent, name)?;
        self.check_writable(parent)?;
        writer(&mut *self.fs)?.remove_directory(&path)?;
        self.inodes.remove(parent, name);
        Ok(())
    }

    pub(super) fn rename(
        &mut self,
        from: (u64, &str),
        to: (u64, &str),
        replace: bool,
    ) -> FsResult<()> {
        let source = self.child_path(from.0, from.1)?;
        let target = self.child_path(to.0, to.1)?;
        self.check_writable(from.0)?;
        self.refresh_open(to.0, to.1);
        writer(&mut *self.fs)?.rename(&source, &target, replace)?;
        self.inodes.rename(from, to);
        Ok(())
    }

    /// Store the metadata of an open file that is about to lose its name.
    fn refresh_open(&mut self, parent: u64, name: &str) {
        if let Some(ino) = self.inodes.child(parent, name)
            && self.open_files.contains_key(&ino)
        {
            // An error leaves the last known metadata.
            let _ = self.metadata(ino);
        }
    }

    // ── Directories ────────────────────────────────────────────

    /// Open a directory and return the handle of its listing.
    pub(super) fn open_directory(&mut self) -> u64 {
        let handle = self.next_listing;
        self.next_listing += 1;
        self.listings.insert(handle, None);
        handle
    }

    pub(super) fn release_directory(&mut self, handle: u64) {
        self.listings.remove(&handle);
    }

    /// Return the entries from `offset` on.
    ///
    /// Offset zero reads the directory again, as `rewinddir` expects.
    pub(super) fn list(
        &mut self,
        ino: u64,
        handle: u64,
        offset: usize,
    ) -> FsResult<&[ListedEntry]> {
        if offset == 0 || !matches!(self.listings.get(&handle), Some(Some(_))) {
            let listing = self.load_listing(ino)?;
            self.listings.insert(handle, Some(listing));
        }
        Ok(self
            .listings
            .get(&handle)
            .and_then(Option::as_deref)
            .and_then(|entries| entries.get(offset..))
            .unwrap_or_default())
    }

    fn load_listing(&mut self, ino: u64) -> FsResult<Vec<ListedEntry>> {
        let path = self.path(ino)?;
        let entries = self.fs.read_dir(&path).inspect_err(|error| {
            warn!(%path, %error, "failed to list the contents of a directory");
        })?;

        let mut listing = Vec::with_capacity(entries.len() + 2);
        for name in [".", ".."] {
            listing.push(ListedEntry {
                name: name.to_string(),
                ino,
                kind: FileType::Directory,
            });
        }
        for entry in filter_entries(&entries) {
            let ino = self
                .inodes
                .insert(ino, &entry.name)
                .ok_or_else(|| unknown_inode(ino))?;
            listing.push(ListedEntry {
                name: entry.name.clone(),
                ino,
                kind: file_type(&entry.metadata),
            });
        }
        Ok(listing)
    }

    // ── Volume ─────────────────────────────────────────────────

    /// Return the total and the free size in bytes of a writable volume.
    pub(super) fn space(&mut self) -> Option<(u64, u64)> {
        self.writable
            .then(|| (self.total_bytes, self.fs.free_space().unwrap_or(0)))
    }

    fn check_writable(&self, ino: u64) -> FsResult<()> {
        if self.writable {
            return Ok(());
        }
        Err(FsError::ReadOnly(self.inodes.path(ino).unwrap_or_default()))
    }
}

/// Return the write side. `MountConfig::check_access` ensured that it exists.
fn writer(fs: &mut dyn TargetFilesystem) -> FsResult<&mut dyn WritableFilesystem> {
    fs.writer()
        .ok_or(FsError::Unsupported("change this filesystem"))
}

fn unknown_inode(ino: u64) -> FsError {
    FsError::NotFound(format!("inode {ino}"))
}

fn invalid_input() -> FsError {
    FsError::Io(io::ErrorKind::InvalidInput.into())
}

/// Return the offset after `count` bytes.
fn advance(offset: u64, count: usize) -> FsResult<u64> {
    u64::try_from(count)
        .ok()
        .and_then(|count| offset.checked_add(count))
        .ok_or_else(invalid_input)
}

/// Reject a count that a filesystem cannot have transferred.
fn checked_count(count: usize, limit: usize) -> FsResult<usize> {
    if count <= limit {
        return Ok(count);
    }
    Err(FsError::Filesystem(format!(
        "the filesystem reported {count} bytes for a request of {limit}"
    )))
}

fn checked_time(time: SystemTime) -> FsResult<chrono::DateTime<chrono::Utc>> {
    from_system_time(time).ok_or_else(invalid_input)
}

fn file_type(metadata: &FsMetadata) -> FileType {
    if metadata.is_symlink {
        FileType::Symlink
    } else if metadata.is_dir {
        FileType::Directory
    } else {
        FileType::RegularFile
    }
}

#[expect(unsafe_code, reason = "std has no API for the user ID of the process")]
pub(super) fn current_uid() -> u32 {
    // SAFETY: `getuid` takes no arguments, always succeeds, and does not
    // touch the memory of the process.
    unsafe { libc::getuid() }
}

#[expect(unsafe_code, reason = "std has no API for the group ID of the process")]
pub(super) fn current_gid() -> u32 {
    // SAFETY: `getgid` takes no arguments, always succeeds, and does not
    // touch the memory of the process.
    unsafe { libc::getgid() }
}

#[cfg(test)]
mod tests;
