//! The operations of a mounted volume, without the FUSE protocol.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

use fsmnt_vfs::{
    FsError, FsMetadata, FsResult, MetadataChange, MountConfig, OpenedFile, TargetFilesystem,
    filter_entries, from_system_time, to_system_time,
};
use fuser::{FileAttr, FileType, INodeNo};
use tracing::warn;

use super::inodes::{Inodes, ROOT_INO};
use crate::volume::{
    Changing, SharedFilesystem, advance, read_all, total_bytes, write_all, writer,
};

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

/// A file that programs have open.
///
/// All programs share one handle for each file. So each of them sees the
/// writes of the others, and a file stays usable after its name is gone.
struct OpenFile {
    file: Arc<OpenedFile>,
    /// What the file looked like last. This counts after its name is gone.
    metadata: FsMetadata,
    writable: bool,
    users: u64,
}

/// What the FUSE callbacks share.
///
/// An operation takes the filesystem first and the state after it. It holds the
/// state only for a moment, and not while the filesystem works.
pub(super) struct Volume {
    fs: SharedFilesystem,
    state: Mutex<State>,
    writable: bool,
    total_bytes: u64,
}

/// The names, the open files and the listings that the kernel knows.
struct State {
    inodes: Inodes,
    /// The open files, by inode number.
    open_files: HashMap<u64, OpenFile>,
    /// The listing of each open directory. A program can remove entries while
    /// it reads a directory, and the offsets must stay valid.
    listings: HashMap<u64, Option<Arc<[ListedEntry]>>>,
    next_listing: u64,
}

impl State {
    /// Give `name` an inode number and the kernel a reference to it.
    fn entry(&mut self, parent: u64, name: &str) -> FsResult<u64> {
        let ino = self
            .inodes
            .insert(parent, name)
            .ok_or_else(|| unknown_inode(parent))?;
        self.inodes.remember(ino);
        Ok(ino)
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

    /// Add a user to a file that is open already, if its handle is good enough.
    fn join(&mut self, ino: u64, write: bool) -> bool {
        let Some(open) = self.open_files.get_mut(&ino) else {
            return false;
        };
        let is_usable = open.writable || !write;
        if is_usable {
            open.users += 1;
        }
        is_usable
    }

    /// Add a user to a file, with `file` as its new shared handle.
    fn insert_open(&mut self, ino: u64, file: OpenedFile, writable: bool) {
        let users = self.open_files.get(&ino).map_or(0, |open| open.users);
        self.open_files.insert(
            ino,
            OpenFile {
                metadata: file.metadata().clone(),
                file: Arc::new(file),
                writable,
                users: users + 1,
            },
        );
    }

    /// Return the handle of a file that a program opened for writes.
    fn writable_file(&self, ino: u64) -> Option<Arc<OpenedFile>> {
        let open = self.open_files.get(&ino)?;
        open.writable.then(|| Arc::clone(&open.file))
    }
}

impl Volume {
    pub(super) fn new(fs: Box<dyn TargetFilesystem>, config: &MountConfig) -> Self {
        let total_bytes = total_bytes(&*fs, config);
        Self {
            fs: SharedFilesystem::new(fs, config),
            state: Mutex::new(State {
                inodes: Inodes::new(),
                open_files: HashMap::new(),
                listings: HashMap::new(),
                next_listing: 1,
            }),
            writable: config.is_writable(),
            total_bytes,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Return the filesystem for a change to `ino` or to an entry in it, when no
    /// other request uses it.
    fn change(&self, ino: u64) -> FsResult<Changing<'_>> {
        if self.writable {
            self.fs.change()
        } else {
            let path = self.state().inodes.path(ino);
            Err(FsError::ReadOnly(path.unwrap_or_default()))
        }
    }

    // ── Names ──────────────────────────────────────────────────

    /// Find `name` in `parent`, and give the kernel a reference to it.
    pub(super) fn lookup(&self, parent: u64, name: &str) -> FsResult<FileAttr> {
        let fs = self.fs.read();
        let path = self.state().child_path(parent, name)?;
        let metadata = fs.metadata(&path).map_err(|error| match error {
            // A name that cannot exist does not exist.
            FsError::InvalidPath(path) => FsError::NotFound(path),
            error => error,
        });
        let mut state = self.state();
        if matches!(metadata, Err(FsError::NotFound(_))) {
            state.inodes.remove(parent, name);
        }
        let metadata = metadata?;
        let ino = state.entry(parent, name)?;
        Ok(self.file_attr(&state, ino, &metadata))
    }

    pub(super) fn forget(&self, ino: u64, count: u64) {
        self.state().inodes.forget(ino, count);
    }

    // ── Attributes ─────────────────────────────────────────────

    pub(super) fn attributes(&self, ino: u64) -> FsResult<FileAttr> {
        if ino == ROOT_INO && !self.writable {
            let root = FsMetadata {
                is_dir: true,
                ..FsMetadata::default()
            };
            return Ok(self.file_attr(&self.state(), ino, &root));
        }
        let metadata = self.metadata(&*self.fs.read(), ino)?;
        Ok(self.file_attr(&self.state(), ino, &metadata))
    }

    /// Return the metadata of a file, also of an open file without a name.
    fn metadata(&self, fs: &dyn TargetFilesystem, ino: u64) -> FsResult<FsMetadata> {
        let path = self.state().path(ino);
        let current = path.and_then(|path| fs.metadata(&path));
        let mut state = self.state();
        match (current, state.open_files.get_mut(&ino)) {
            (Ok(metadata), Some(open)) => {
                open.metadata.clone_from(&metadata);
                Ok(metadata)
            }
            (Err(FsError::NotFound(_)), Some(open)) => Ok(open.metadata.clone()),
            (current, _) => current,
        }
    }

    fn file_attr(&self, state: &State, ino: u64, metadata: &FsMetadata) -> FileAttr {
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
            nlink: match (ino == ROOT_INO, state.inodes.path(ino)) {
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

    pub(super) fn read_link(&self, ino: u64) -> FsResult<Vec<u8>> {
        let fs = self.fs.read();
        let path = self.state().path(ino)?;
        fs.read_link(&path)
    }

    pub(super) fn set_attributes(&self, ino: u64, change: &AttributeChange) -> FsResult<FileAttr> {
        let mut fs = self.change(ino)?;
        if let Some(size) = change.size {
            self.set_size(&mut fs, ino, size)?;
        }

        let mut update = MetadataChange {
            created: change.created.map(checked_time).transpose()?,
            modified: change.modified.map(checked_time).transpose()?,
            accessed: change.accessed.map(checked_time).transpose()?,
            ..MetadataChange::default()
        };
        if let Some(mode) = change.mode {
            // The write bits are the only ones that a format can store.
            let current = self.metadata(&**fs, ino)?;
            let readonly = mode & WRITE_BITS == 0;
            update.readonly = (!current.is_dir && current.readonly != readonly).then_some(readonly);
        }
        if update != MetadataChange::default() {
            let path = self.state().path(ino)?;
            writer(&mut **fs)?.set_metadata(&path, &update)?;
        }
        let metadata = self.metadata(&**fs, ino)?;
        Ok(self.file_attr(&self.state(), ino, &metadata))
    }

    fn set_size(&self, fs: &mut Changing<'_>, ino: u64, size: u64) -> FsResult<()> {
        let fs = writer(&mut ***fs)?;
        let file = self.state().writable_file(ino);
        if let Some(file) = file {
            fs.set_open_file_size(&file, size)?;
            if let Some(open) = self.state().open_files.get_mut(&ino) {
                open.metadata.size = size;
            }
            return Ok(());
        }
        let path = self.state().path(ino)?;
        fs.set_file_size(&path, size)
    }

    // ── Open files ─────────────────────────────────────────────

    /// Open a file. Each success needs one [`release`](Self::release).
    pub(super) fn open(&self, ino: u64, write: bool) -> FsResult<()> {
        if write {
            let mut fs = self.change(ino)?;
            if self.state().join(ino, true) {
                return Ok(());
            }
            let path = self.state().path(ino)?;
            let file = writer(&mut **fs)?.open_writable(&path)?;
            self.state().insert_open(ino, file, true);
            return Ok(());
        }

        let fs = self.fs.read();
        if self.state().join(ino, false) {
            return Ok(());
        }
        let path = self.state().path(ino)?;
        let file = fs.open(&path)?.into_file()?;
        let mut state = self.state();
        // Another request can have opened it in between.
        if !state.join(ino, false) {
            state.insert_open(ino, file, false);
        }
        Ok(())
    }

    pub(super) fn release(&self, ino: u64) {
        let mut state = self.state();
        let Some(open) = state.open_files.get_mut(&ino) else {
            return;
        };
        open.users -= 1;
        if open.users == 0 {
            let file = state.open_files.remove(&ino);
            // The filesystem can have work to do when it closes the file.
            drop(state);
            drop(file);
        }
    }

    /// Fill `buffer` from `offset`, and return the number of bytes read.
    ///
    /// The count is short only at the end of the file, because the kernel takes
    /// a short read for the end.
    pub(super) fn read(&self, ino: u64, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let fs = self.fs.read();
        let file = {
            let state = self.state();
            let open = state.open_files.get(&ino);
            Arc::clone(&open.ok_or_else(|| unknown_inode(ino))?.file)
        };
        read_all(offset, buffer, |offset, rest| {
            fs.read_open_file(&file, offset, rest)
        })
    }

    /// Write `data` at `offset`, and return the number of bytes written.
    ///
    /// The count is short only if an error follows the bytes that it counts.
    pub(super) fn write(&self, ino: u64, offset: u64, data: &[u8]) -> FsResult<usize> {
        let mut fs = self.change(ino)?;
        let file = self.state().writable_file(ino);
        let file = file.ok_or_else(|| unknown_inode(ino))?;
        let written = write_all(writer(&mut **fs)?, &file, offset, data)?;
        let end = advance(offset, written)?;
        if let Some(open) = self.state().open_files.get_mut(&ino) {
            open.metadata.size = open.metadata.size.max(end);
        }
        Ok(written)
    }

    /// Make the written data of a file durable.
    pub(super) fn sync(&self, ino: u64) -> FsResult<()> {
        // Without such a file, nothing was written through this mount.
        let Some(file) = self.state().writable_file(ino) else {
            return Ok(());
        };
        writer(&mut **self.change(ino)?)?.sync_open_file(&file)
    }

    // ── Changes to the tree ────────────────────────────────────

    /// Create a file, or open an existing one unless `exclusive` is set.
    ///
    /// Success also opens the file for writes.
    pub(super) fn create(
        &self,
        parent: u64,
        name: &str,
        mode: u32,
        exclusive: bool,
    ) -> FsResult<FileAttr> {
        let mut guard = self.change(parent)?;
        let path = self.state().child_path(parent, name)?;
        let fs = writer(&mut **guard)?;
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
        let metadata = guard.metadata(&path)?;
        let mut state = self.state();
        let ino = state.entry(parent, name)?;
        state.insert_open(ino, file, true);
        Ok(self.file_attr(&state, ino, &metadata))
    }

    pub(super) fn create_directory(&self, parent: u64, name: &str) -> FsResult<FileAttr> {
        let mut fs = self.change(parent)?;
        let path = self.state().child_path(parent, name)?;
        writer(&mut **fs)?.create_directory(&path)?;
        let metadata = fs.metadata(&path)?;
        let mut state = self.state();
        let ino = state.entry(parent, name)?;
        Ok(self.file_attr(&state, ino, &metadata))
    }

    pub(super) fn remove_file(&self, parent: u64, name: &str) -> FsResult<()> {
        let mut fs = self.change(parent)?;
        let path = self.state().child_path(parent, name)?;
        self.refresh_open(&**fs, parent, name);
        writer(&mut **fs)?.remove_file(&path)?;
        self.state().inodes.remove(parent, name);
        Ok(())
    }

    pub(super) fn remove_directory(&self, parent: u64, name: &str) -> FsResult<()> {
        let mut fs = self.change(parent)?;
        let path = self.state().child_path(parent, name)?;
        writer(&mut **fs)?.remove_directory(&path)?;
        self.state().inodes.remove(parent, name);
        Ok(())
    }

    pub(super) fn rename(&self, from: (u64, &str), to: (u64, &str), replace: bool) -> FsResult<()> {
        let mut fs = self.change(from.0)?;
        let (source, target) = {
            let state = self.state();
            (
                state.child_path(from.0, from.1)?,
                state.child_path(to.0, to.1)?,
            )
        };
        self.refresh_open(&**fs, to.0, to.1);
        writer(&mut **fs)?.rename(&source, &target, replace)?;
        self.state().inodes.rename(from, to);
        Ok(())
    }

    /// Store the metadata of an open file that is about to lose its name.
    fn refresh_open(&self, fs: &dyn TargetFilesystem, parent: u64, name: &str) {
        let ino = {
            let state = self.state();
            let ino = state.inodes.child(parent, name);
            ino.filter(|ino| state.open_files.contains_key(ino))
        };
        if let Some(ino) = ino {
            // An error leaves the last known metadata.
            let _ = self.metadata(fs, ino);
        }
    }

    // ── Directories ────────────────────────────────────────────

    /// Open a directory and return the handle of its listing.
    pub(super) fn open_directory(&self) -> u64 {
        let mut state = self.state();
        let handle = state.next_listing;
        state.next_listing += 1;
        state.listings.insert(handle, None);
        handle
    }

    pub(super) fn release_directory(&self, handle: u64) {
        self.state().listings.remove(&handle);
    }

    /// Return the listing of an open directory. The entries from `offset` on are
    /// still to send.
    ///
    /// Offset zero reads the directory again, as `rewinddir` expects.
    pub(super) fn list(
        &self,
        ino: u64,
        handle: u64,
        offset: usize,
    ) -> FsResult<Arc<[ListedEntry]>> {
        if offset != 0
            && let Some(Some(listing)) = self.state().listings.get(&handle)
        {
            return Ok(Arc::clone(listing));
        }
        let listing = self.load_listing(ino)?;
        self.state()
            .listings
            .insert(handle, Some(Arc::clone(&listing)));
        Ok(listing)
    }

    fn load_listing(&self, ino: u64) -> FsResult<Arc<[ListedEntry]>> {
        let fs = self.fs.read();
        let path = self.state().path(ino)?;
        let entries = fs.read_dir(&path)?;

        let mut listing = Vec::with_capacity(entries.len() + 2);
        for name in [".", ".."] {
            listing.push(ListedEntry {
                name: name.to_string(),
                ino,
                kind: FileType::Directory,
            });
        }
        let mut state = self.state();
        for entry in filter_entries(&entries) {
            let ino = state
                .inodes
                .insert(ino, &entry.name)
                .ok_or_else(|| unknown_inode(ino))?;
            listing.push(ListedEntry {
                name: entry.name.clone(),
                ino,
                kind: file_type(&entry.metadata),
            });
        }
        Ok(listing.into())
    }

    // ── Volume ─────────────────────────────────────────────────

    /// Return the total and the free size in bytes of a writable volume.
    pub(super) fn space(&self) -> Option<(u64, u64)> {
        self.writable.then(|| {
            let free = self.fs.read().free_space();
            (self.total_bytes, free.unwrap_or(0))
        })
    }
}

fn unknown_inode(ino: u64) -> FsError {
    FsError::NotFound(format!("inode {ino}"))
}

fn checked_time(time: SystemTime) -> FsResult<chrono::DateTime<chrono::Utc>> {
    from_system_time(time).ok_or(FsError::InvalidArgument)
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
