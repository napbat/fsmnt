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
//! appends of a file one after the other. A listing uses the open directory in the same
//! way. It takes no lock during its visits, because the filesystem can answer other
//! requests of the same program at that time.

mod attributes;
mod extended;
mod listing;
mod tree;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};

use fsmnt_vfs::{
    FsError, FsMetadata, FsResult, MountConfig, NameLimit, NameUnit, OpenedFile, TargetFilesystem,
    VolumeFeatures, VolumeInfo, WritableFilesystem,
};
use fuser::FileAttr;
use tracing::warn;

use self::extended::Names;
use self::listing::Listing;
use super::inodes::{Identity, Inodes};
use crate::changes::{Change, Changes};
use crate::paths::{PathLock, Paths};
use crate::volume::{advance, read_all, total_bytes, write_all, writer};

pub(super) use self::attributes::AttributeChange;
pub(super) use self::extended::Value;
pub(super) use self::tree::{New, kind_of_node};

/// The longest name that the kernel sends to a FUSE volume, in bytes.
const MAX_NAME: u32 = 1024;
/// The limit of Linux and macOS for a filesystem that does not tell its own.
const DEFAULT_NAME: u32 = 255;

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
    set_ids: SetIds,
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
            set_ids: SetIds::Unknown,
            is_replaced: false,
        }
    }
}

/// Whether a file has a set-user-ID or a set-group-ID bit. A write of a user must take
/// them away.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetIds {
    Unknown,
    Absent,
}

/// What the FUSE callbacks share. The module documentation tells the order of the locks.
pub(super) struct Volume {
    fs: Arc<dyn TargetFilesystem>,
    changes: Arc<Changes>,
    paths: Paths,
    state: Mutex<State>,
    writable: bool,
    total_bytes: u64,
    info: VolumeInfo,
    attribute_names: Names,
}

/// The names, the open files and the listings that the kernel knows.
struct State {
    inodes: Inodes,
    /// The open files, by inode number.
    open_files: HashMap<u64, OpenFile>,
    listings: HashMap<u64, Listing>,
    next_listing: u64,
}

impl State {
    /// Give `name` an inode number and the kernel a reference to it.
    fn entry(&mut self, parent: u64, name: &str, identity: Identity) -> FsResult<u64> {
        let ino = self.inodes.found(parent, name, identity);
        let ino = ino.ok_or_else(|| unknown_inode(parent))?;
        self.inodes.remember(ino);
        Ok(ino)
    }

    /// Do the same for a new object. It is not the one that had the name before.
    fn new_entry(&mut self, parent: u64, name: &str, identity: Identity) -> FsResult<u64> {
        let ino = self.inodes.created(parent, name, identity);
        let ino = ino.ok_or_else(|| unknown_inode(parent))?;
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
        let info = fs.volume_info().unwrap_or_else(|error| {
            warn!(%error, "could not read the limits of the volume");
            VolumeInfo::default()
        });
        let attribute_names = Names::of(&*fs, &info);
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
            info,
            attribute_names,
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
        let found = self.look(&path).map_err(|error| match error {
            // A name that cannot exist does not exist.
            FsError::InvalidPath(path) => FsError::NotFound(path),
            error => error,
        });
        let mut state = self.state();
        if matches!(found, Err(FsError::NotFound(_))) {
            state.inodes.remove(parent, name);
        }
        let found = found?;
        let ino = state.entry(parent, name, self.identity(&found))?;
        Ok(self.file_attr(&state, ino, &found))
    }

    pub(super) fn forget(&self, ino: u64, count: u64) {
        let unused = {
            let mut state = self.state();
            state.inodes.forget(ino, count);
            state.take_unused(ino)
        };
        drop(unused);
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

    fn open_file(&self, ino: u64) -> FsResult<Arc<OpenedFile>> {
        let state = self.state();
        let open = state.open_files.get(&ino);
        Ok(Arc::clone(&open.ok_or_else(|| unknown_inode(ino))?.file))
    }

    /// Fill `buffer` from `offset`, and return the number of bytes read.
    ///
    /// The count is short only at the end of the file, because the kernel takes
    /// a short read for the end.
    pub(super) fn read(&self, ino: u64, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let file = self.open_file(ino)?;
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

    /// Make a file durable.
    pub(super) fn sync(&self, ino: u64) -> FsResult<()> {
        self.writer(ino)?;
        let open = self.state().writable_file(ino);
        match open {
            Some((file, _)) => self.changes.sync_file(&file),
            // Each program that wrote to it closed it. Its changes are somewhere in the
            // volume.
            None => self.sync_all(),
        }
    }

    /// Make all changes of the volume durable.
    pub(super) fn sync_all(&self) -> FsResult<()> {
        self.changes.sync()
    }

    // ── Volume ─────────────────────────────────────────────────

    /// Return the total and the free size in bytes of a writable volume.
    pub(super) fn space(&self) -> Option<(u64, u64)> {
        self.writable.then(|| {
            let free = self.fs.free_space();
            (self.total_bytes, free.unwrap_or(0))
        })
    }

    /// Return the longest name of a file in bytes.
    pub(super) fn name_length(&self) -> u32 {
        self.info
            .name_limit
            .known()
            .map_or(DEFAULT_NAME, name_length)
    }

    /// Return whether two names with the same identifier are one file.
    fn has_unique_ids(&self) -> bool {
        self.info.has(VolumeFeatures::UNIQUE_FILE_IDS) == Some(true)
    }

    /// Return whether a file can have an owner and rights.
    fn stores_owners(&self) -> bool {
        self.info.has(VolumeFeatures::OWNERS) != Some(false)
    }
}

/// Returns a limit in bytes of UTF-8.
fn name_length(limit: NameLimit) -> u32 {
    let bytes = match limit.unit {
        NameUnit::Byte => limit.length,
        // A unit needs at most three bytes, and a pair of units four.
        NameUnit::Utf16 => limit.length.saturating_mul(3),
    };
    bytes.min(MAX_NAME)
}

fn unknown_inode(ino: u64) -> FsError {
    FsError::NotFound(format!("inode {ino}"))
}

#[cfg(test)]
mod tests;
