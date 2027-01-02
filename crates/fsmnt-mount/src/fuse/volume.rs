//! The operations of a mounted volume, without the FUSE protocol.
//!
//! # Requests at the same time
//!
//! Several threads answer requests, and the filesystem orders its own operations. The
//! locks here only keep together what one request does in several steps. A request takes
//! them in this order, and leaves out those that it does not need:
//!
//! 1. The names in [`Paths`]: a request that finds a file through its path shares the
//!    path. A creation, a removal and a rename have their paths alone. A request takes
//!    these names one time.
//! 2. The end of an open file: a write shares it. A change of the size has it alone, and
//!    so has the look at a file that is about to lose its name.
//! 3. The [`State`].
//!
//! A request keeps the locks of the steps 1 and 2 while the filesystem works. They stop
//! only requests for the same names or the same file. It holds the state only to copy or
//! to change a value, and closes a file after it. A flush of the volume holds none of
//! these locks, so the other requests go on.
//!
//! A read, a write and a flush use the open file and not its path, so they never wait for
//! a rename. The kernel itself knows the end of a file for an append, and runs the
//! appends of a file one after the other.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::SystemTime;

use fsmnt_vfs::{
    FsError, FsMetadata, FsResult, MetadataChange, MountConfig, OpenedFile, TargetFilesystem,
    WritableFilesystem, filter_entries, from_system_time, to_system_time,
};
use fuser::{FileAttr, FileType, INodeNo};
use tracing::warn;

use super::inodes::{Inodes, ROOT_INO};
use crate::changes::{Change, Changes};
use crate::paths::{PathLock, Paths};
use crate::volume::{advance, read_all, total_bytes, write_all, writer};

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
    /// What the file looked like last. This counts after its name is gone. Only a
    /// request that has `end` changes it.
    metadata: FsMetadata,
    /// Shared by the writes. A change of the size has it alone.
    end: Arc<RwLock<()>>,
    writable: bool,
    /// Whether the programs bypass the cache of the kernel.
    direct: bool,
    users: u64,
    /// Whether a rename gave the name to another file. The file then stays open until the
    /// kernel forgets it, also without a user. See [`Volume::keep_replaced`].
    is_replaced: bool,
}

impl OpenFile {
    /// Makes an open file with one user.
    fn new(file: impl Into<Arc<OpenedFile>>, writable: bool, direct: bool) -> Self {
        let file = file.into();
        Self {
            metadata: file.metadata().clone(),
            file,
            end: Arc::default(),
            writable,
            direct,
            users: 1,
            is_replaced: false,
        }
    }
}

/// What the FUSE callbacks share. The module documentation tells the order of the locks.
pub(super) struct Volume {
    fs: Arc<dyn TargetFilesystem>,
    changes: Arc<Changes>,
    paths: Paths,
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

    /// Do the same for a new object. It is not the one that had the name before.
    fn new_entry(&mut self, parent: u64, name: &str) -> FsResult<u64> {
        self.inodes.remove(parent, name);
        self.entry(parent, name)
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
    ///
    /// Returns whether the programs bypass the cache of the kernel.
    fn join(&mut self, ino: u64, write: bool) -> Option<bool> {
        let open = self.open_files.get_mut(&ino)?;
        if write && !open.writable {
            return None;
        }
        open.users += 1;
        Some(open.direct)
    }

    /// Add a user to a file, with `file` as its shared handle if it has no other one
    /// that is good enough. `direct` tells whether the program wants to bypass the cache
    /// of the kernel.
    ///
    /// Returns also the handle that the file does not need. The caller drops it after the
    /// lock, because the filesystem can have work to do when it closes a file.
    fn attach(
        &mut self,
        ino: u64,
        file: OpenedFile,
        writable: bool,
        direct: bool,
    ) -> (bool, Option<Arc<OpenedFile>>) {
        let file = Arc::new(file);
        // Another request can have opened it in between.
        if let Some(direct) = self.join(ino, writable) {
            return (direct, Some(file));
        }
        if let Some(open) = self.open_files.get_mut(&ino) {
            open.users += 1;
            open.writable = writable;
            return (open.direct, Some(std::mem::replace(&mut open.file, file)));
        }
        let open = OpenFile::new(file, writable, direct);
        self.open_files.insert(ino, open);
        (direct, None)
    }

    /// Take a file away that no program uses and that the kernel does not ask for.
    ///
    /// The caller drops it after the lock.
    fn take_unused(&mut self, ino: u64) -> Option<OpenFile> {
        let open = self.open_files.get(&ino)?;
        let is_kept = open.is_replaced && self.inodes.is_known(ino);
        (open.users == 0 && !is_kept)
            .then(|| self.open_files.remove(&ino))
            .flatten()
    }

    /// Return the handle of a file that a program opened for writes, and its end.
    fn writable_file(&self, ino: u64) -> Option<(Arc<OpenedFile>, Arc<RwLock<()>>)> {
        let open = self.open_files.get(&ino)?;
        open.writable
            .then(|| (Arc::clone(&open.file), Arc::clone(&open.end)))
    }
}

impl Volume {
    pub(super) fn new(fs: Box<dyn TargetFilesystem>, config: &MountConfig) -> Self {
        let total_bytes = total_bytes(&*fs, config);
        let fs = Arc::from(fs);
        Self {
            changes: Changes::new(Arc::clone(&fs)),
            fs,
            paths: Paths::new(config.is_writable()),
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

    /// Return whether programs can change the volume.
    #[cfg(target_os = "linux")]
    pub(super) const fn is_writable(&self) -> bool {
        self.writable
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Return what the volume must store at some time.
    pub(super) fn changes(&self) -> Arc<Changes> {
        Arc::clone(&self.changes)
    }

    /// Return the write side, for a change to `ino` or to an entry in it.
    fn change(&self, ino: u64) -> FsResult<Change<'_>> {
        self.writer(ino)?;
        self.changes.begin()
    }

    /// Return the write side, for a request that changes nothing.
    fn writer(&self, ino: u64) -> FsResult<&dyn WritableFilesystem> {
        if self.writable {
            writer(&*self.fs)
        } else {
            let path = self.state().inodes.path(ino);
            Err(FsError::ReadOnly(path.unwrap_or_default()))
        }
    }

    /// Find the path of a request and take it with `lock`.
    fn locked<'a, P: PartialEq>(
        &'a self,
        find: impl Fn(&State) -> FsResult<P>,
        lock: impl Fn(&'a Paths, &P) -> PathLock<'a>,
    ) -> FsResult<(PathLock<'a>, P)> {
        loop {
            let path = find(&self.state())?;
            let names = lock(&self.paths, &path);
            // A rename can have moved it before this request got the path.
            if !self.writable || find(&self.state())? == path {
                return Ok((names, path));
            }
        }
    }

    fn share(&self, ino: u64) -> FsResult<(PathLock<'_>, String)> {
        self.locked(|state| state.path(ino), |paths, path| paths.share(path))
    }

    /// Take the path of an entry alone, for its creation or removal.
    fn change_child(&self, parent: u64, name: &str) -> FsResult<(PathLock<'_>, String)> {
        self.locked(
            |state| state.child_path(parent, name),
            |paths, path| paths.change(path),
        )
    }

    // ── Names ──────────────────────────────────────────────────

    /// Find `name` in `parent`, and give the kernel a reference to it.
    pub(super) fn lookup(&self, parent: u64, name: &str) -> FsResult<FileAttr> {
        let (_name, path) = self.locked(
            |state| state.child_path(parent, name),
            |paths, path| paths.share(path),
        )?;
        let metadata = self.fs.metadata(&path).map_err(|error| match error {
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
        let unused = {
            let mut state = self.state();
            state.inodes.forget(ino, count);
            state.take_unused(ino)
        };
        drop(unused);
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
        let metadata = self.metadata(ino)?;
        Ok(self.file_attr(&self.state(), ino, &metadata))
    }

    /// Return the metadata of a file, also of an open file without a name.
    fn metadata(&self, ino: u64) -> FsResult<FsMetadata> {
        let current = self
            .share(ino)
            .and_then(|(_name, path)| self.fs.metadata(&path));
        match (current, self.state().open_files.get(&ino)) {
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
        let (_name, path) = self.share(ino)?;
        self.fs.read_link(&path)
    }

    pub(super) fn set_attributes(&self, ino: u64, change: &AttributeChange) -> FsResult<FileAttr> {
        let fs = self.change(ino)?;
        if let Some(size) = change.size {
            self.set_size(&*fs, ino, size)?;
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
            let (_name, path) = self.share(ino)?;
            fs.set_metadata(&path, &update)?;
        }
        let metadata = self.metadata(ino)?;
        Ok(self.file_attr(&self.state(), ino, &metadata))
    }

    fn set_size(&self, fs: &dyn WritableFilesystem, ino: u64, size: u64) -> FsResult<()> {
        let open = self.state().writable_file(ino);
        if let Some((file, end)) = open {
            let _end = end.write().unwrap_or_else(PoisonError::into_inner);
            fs.set_open_file_size(&file, size)?;
            if let Some(open) = self.state().open_files.get_mut(&ino) {
                open.metadata.size = size;
            }
            return Ok(());
        }
        let (_name, path) = self.share(ino)?;
        fs.set_file_size(&path, size)
    }

    // ── Open files ─────────────────────────────────────────────

    /// Open a file. Each success needs one [`release`](Self::release).
    ///
    /// `direct` asks to bypass the cache of the kernel. Returns whether the program does
    /// so. All programs that have the file open at the same time do the same, because the
    /// cache does not see the writes that bypass it.
    pub(super) fn open(&self, ino: u64, write: bool, direct: bool) -> FsResult<bool> {
        let writer = write.then(|| self.writer(ino)).transpose()?;
        if let Some(direct) = self.state().join(ino, write) {
            return Ok(direct);
        }
        let (_name, path) = match self.share(ino) {
            Ok(name) => name,
            // A rename replaced the file after the first look, and kept it open.
            Err(error) => return self.state().join(ino, write).ok_or(error),
        };
        let file = match writer {
            Some(writer) => writer.open_writable(&path)?,
            None => self.fs.open(&path)?.into_file()?,
        };
        let (direct, _unused) = self.state().attach(ino, file, write, direct);
        Ok(direct)
    }

    pub(super) fn release(&self, ino: u64) {
        let unused = {
            let mut state = self.state();
            if let Some(open) = state.open_files.get_mut(&ino) {
                open.users -= 1;
            }
            state.take_unused(ino)
        };
        // The filesystem can have work to do when it closes the file.
        drop(unused);
    }

    /// Fill `buffer` from `offset`, and return the number of bytes read.
    ///
    /// The count is short only at the end of the file, because the kernel takes
    /// a short read for the end.
    pub(super) fn read(&self, ino: u64, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let file = {
            let state = self.state();
            let open = state.open_files.get(&ino);
            Arc::clone(&open.ok_or_else(|| unknown_inode(ino))?.file)
        };
        read_all(offset, buffer, |offset, rest| {
            self.fs.read_open_file(&file, offset, rest)
        })
    }

    /// Write `data` at `offset`, and return the number of bytes written.
    ///
    /// The count is short only if an error follows the bytes that it counts.
    pub(super) fn write(&self, ino: u64, offset: u64, data: &[u8]) -> FsResult<usize> {
        let fs = self.change(ino)?;
        let open = self.state().writable_file(ino);
        let (file, end) = open.ok_or_else(|| unknown_inode(ino))?;
        let _end = end.read().unwrap_or_else(PoisonError::into_inner);
        let written = write_all(&*fs, &file, offset, data)?;
        let end = advance(offset, written)?;
        if let Some(open) = self.state().open_files.get_mut(&ino) {
            open.metadata.size = open.metadata.size.max(end);
        }
        Ok(written)
    }

    /// Make the written data of a file durable, and the other changes of the volume.
    pub(super) fn sync(&self, ino: u64) -> FsResult<()> {
        // Without such a file, no program wrote to it through this mount.
        let open = self.state().writable_file(ino);
        if let Some((file, _)) = open {
            self.writer(ino)?.sync_open_file(&file)?;
        }
        self.sync_all()
    }

    /// Make all changes of the volume durable.
    pub(super) fn sync_all(&self) -> FsResult<()> {
        self.changes.sync()
    }

    // ── Changes to the tree ────────────────────────────────────

    /// Create a file, or open an existing one unless `exclusive` is set.
    ///
    /// Success also opens the file for writes. For `direct` and the second result, see
    /// [`open`](Self::open).
    pub(super) fn create(
        &self,
        parent: u64,
        name: &str,
        mode: u32,
        exclusive: bool,
        direct: bool,
    ) -> FsResult<(FileAttr, bool)> {
        let fs = self.change(parent)?;
        let (_name, path) = self.change_child(parent, name)?;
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
        let (attr, direct, unused) = {
            let mut state = self.state();
            let ino = if created {
                state.new_entry(parent, name)?
            } else {
                state.entry(parent, name)?
            };
            let (direct, unused) = state.attach(ino, file, true, direct);
            (self.file_attr(&state, ino, &metadata), direct, unused)
        };
        drop(unused);
        Ok((attr, direct))
    }

    pub(super) fn create_directory(&self, parent: u64, name: &str) -> FsResult<FileAttr> {
        let fs = self.change(parent)?;
        let (_name, path) = self.change_child(parent, name)?;
        fs.create_directory(&path)?;
        let metadata = self.fs.metadata(&path)?;
        let mut state = self.state();
        let ino = state.new_entry(parent, name)?;
        Ok(self.file_attr(&state, ino, &metadata))
    }

    pub(super) fn remove_file(&self, parent: u64, name: &str) -> FsResult<()> {
        let fs = self.change(parent)?;
        let (_name, path) = self.change_child(parent, name)?;
        self.refresh_open(parent, name, &path);
        fs.remove_file(&path)?;
        self.state().inodes.remove(parent, name);
        Ok(())
    }

    pub(super) fn remove_directory(&self, parent: u64, name: &str) -> FsResult<()> {
        let fs = self.change(parent)?;
        let (_name, path) = self.change_child(parent, name)?;
        fs.remove_directory(&path)?;
        self.state().inodes.remove(parent, name);
        Ok(())
    }

    pub(super) fn rename(&self, from: (u64, &str), to: (u64, &str), replace: bool) -> FsResult<()> {
        let fs = self.change(from.0)?;
        let (_names, (source, target)) = self.locked(
            |state| {
                let source = state.child_path(from.0, from.1)?;
                Ok((source, state.child_path(to.0, to.1)?))
            },
            |paths, (source, target)| paths.change_both(source, target),
        )?;
        if from == to {
            return fs.rename(&source, &target, replace);
        }
        let replaced = self.keep_replaced(&*fs, to.0, to.1, &target);
        self.refresh_open(to.0, to.1, &target);
        let result = fs.rename(&source, &target, replace);
        let unused = {
            let mut state = self.state();
            if result.is_ok() {
                state.inodes.rename(from, to);
            } else if let Some(open) = replaced.and_then(|ino| state.open_files.get_mut(&ino)) {
                open.is_replaced = false;
            }
            replaced.and_then(|ino| state.take_unused(ino))
        };
        drop(unused);
        result
    }

    /// Open a file that a rename is about to replace, if the kernel knows it. Returns its
    /// number.
    ///
    /// A program can look a name up before the rename, and the kernel then opens the old
    /// file after it. The name was there all the time, so this must not fail. The caller
    /// has the path alone.
    fn keep_replaced(
        &self,
        fs: &dyn WritableFilesystem,
        parent: u64,
        name: &str,
        path: &str,
    ) -> Option<u64> {
        let ino = {
            let mut state = self.state();
            let ino = state.inodes.child(parent, name)?;
            if let Some(open) = state.open_files.get_mut(&ino) {
                open.is_replaced = true;
                return Some(ino);
            }
            state.inodes.is_known(ino).then_some(ino)?
        };
        let (file, writable) = match fs.open_writable(path) {
            Ok(file) => (file, true),
            Err(_) => (self.fs.open(path).ok()?.into_file().ok()?, false),
        };
        // No other request can open the file, because this one has the path alone.
        let open = OpenFile {
            users: 0,
            is_replaced: true,
            ..OpenFile::new(file, writable, false)
        };
        self.state().open_files.insert(ino, open);
        Some(ino)
    }

    /// Store the metadata of an open file that is about to lose its name.
    ///
    /// The caller has the path alone. From now on, each write and each change of the size
    /// keeps the stored size up to date.
    fn refresh_open(&self, parent: u64, name: &str, path: &str) {
        let open = {
            let state = self.state();
            let ino = state.inodes.child(parent, name);
            ino.and_then(|ino| Some((ino, Arc::clone(&state.open_files.get(&ino)?.end))))
        };
        let Some((ino, end)) = open else {
            return;
        };
        let _end = end.write().unwrap_or_else(PoisonError::into_inner);
        // An error leaves the last known metadata.
        if let Ok(metadata) = self.fs.metadata(path)
            && let Some(open) = self.state().open_files.get_mut(&ino)
        {
            open.metadata = metadata;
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
        let (_name, path) = self.share(ino)?;
        let entries = self.fs.read_dir(&path)?;

        let mut listing = Vec::with_capacity(entries.len() + 2);
        for name in [".", ".."] {
            listing.push(ListedEntry {
                name: name.to_string(),
                ino,
                kind: FileType::Directory,
            });
        }
        let mut state = self.state();
        for entry in filter_entries(&entries)? {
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
            let free = self.fs.free_space();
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
