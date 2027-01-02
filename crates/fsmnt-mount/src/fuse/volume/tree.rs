//! Changes to the names of a volume.

use std::sync::{Arc, PoisonError};

use fsmnt_vfs::{
    DetailChange, DetailMask, FileRef, FsError, FsResult, MetadataChange, NewEntry, NewKind,
    OpenedFile, WritableFilesystem,
};
use fuser::FileAttr;
use tracing::warn;

use super::attributes::{WRITE_BITS, decode_device, permissions};
use super::{OpenFile, Volume};

/// The mode bit that gives the group of a directory to new files in it.
const SET_GROUP: u16 = 0o2000;

/// The bits of a mode that hold the type, and their values. The constants of `libc` do not
/// have the same type on each system.
const TYPE_BITS: u32 = 0o170_000;
const PIPE: u32 = 0o010_000;
const CHAR_DEVICE: u32 = 0o020_000;
const BLOCK_DEVICE: u32 = 0o060_000;
const REGULAR_FILE: u32 = 0o100_000;
const SOCKET: u32 = 0o140_000;

/// The rights and the owner of a new file.
#[derive(Clone, Copy, Debug)]
pub(in crate::fuse) struct New {
    /// The mode, without the bits that the program masks.
    pub(in crate::fuse) mode: u32,
    /// The user and the group of the program.
    pub(in crate::fuse) uid: u32,
    pub(in crate::fuse) gid: u32,
}

/// Returns what `mknod` must make, or `None` for an unknown type.
pub(in crate::fuse) fn kind_of_node(mode: u32, device: u32) -> Option<NewKind<'static>> {
    Some(match mode & TYPE_BITS {
        0 | REGULAR_FILE => NewKind::File,
        PIPE => NewKind::Pipe,
        SOCKET => NewKind::Socket,
        CHAR_DEVICE => NewKind::CharDevice(decode_device(device)),
        BLOCK_DEVICE => NewKind::BlockDevice(decode_device(device)),
        _ => return None,
    })
}

impl Volume {
    /// Create a file, or open an existing one unless `exclusive` is set.
    ///
    /// Success also opens the file for writes. For `direct` and the second result, see
    /// [`open`](Self::open).
    pub(in crate::fuse) fn create(
        &self,
        parent: u64,
        name: &str,
        new: New,
        exclusive: bool,
        direct: bool,
    ) -> FsResult<(FileAttr, bool)> {
        let fs = self.change(parent)?;
        let (_name, path) = self.change_child(parent, name)?;
        let (file, is_new) = match self.make(&*fs, &path, NewKind::File, new) {
            Ok(Some(file)) => (file, true),
            Ok(None) => (fs.open_writable(&path)?, true),
            // Another program added the file to the source after the lookup.
            Err(FsError::AlreadyExists(_)) if !exclusive => (fs.open_writable(&path)?, false),
            Err(error) => return Err(error),
        };
        let found = self.look(&path)?;
        let (attr, direct, unused) = {
            let mut state = self.state();
            let identity = self.identity(&found);
            let ino = if is_new {
                state.new_entry(parent, name, identity)?
            } else {
                state.entry(parent, name, identity)?
            };
            let (direct, unused) = state.attach(ino, file, true, direct);
            (self.file_attr(&state, ino, &found), direct, unused)
        };
        drop(unused);
        Ok((attr, direct))
    }

    /// Create an entry that no program has open.
    pub(in crate::fuse) fn create_node(
        &self,
        parent: u64,
        name: &str,
        kind: NewKind<'_>,
        new: New,
    ) -> FsResult<FileAttr> {
        let fs = self.change(parent)?;
        let (_name, path) = self.change_child(parent, name)?;
        drop(self.make(&*fs, &path, kind, new)?);
        let found = self.look(&path)?;
        let mut state = self.state();
        let ino = state.new_entry(parent, name, self.identity(&found))?;
        Ok(self.file_attr(&state, ino, &found))
    }

    /// Make an entry with its owner and its rights, as far as the filesystem has them.
    fn make(
        &self,
        fs: &dyn WritableFilesystem,
        path: &str,
        kind: NewKind<'_>,
        new: New,
    ) -> FsResult<Option<OpenedFile>> {
        if self.stores_owners() {
            let mut entry = NewEntry::new(kind);
            entry.details = self.new_details(path, &kind, new);
            match fs.create_entry(path, &entry) {
                // Nothing is there then.
                Err(FsError::Unsupported(_)) => {}
                result => return result,
            }
        }
        let file = fs.create_entry(path, &NewEntry::new(kind))?;
        if kind == NewKind::File && new.mode & WRITE_BITS == 0 {
            let change = MetadataChange {
                readonly: Some(true),
                ..MetadataChange::default()
            };
            if let Err(error) = fs.set_metadata(path, &change) {
                warn!(%path, %error, "could not make a new file read-only");
            }
        }
        Ok(file)
    }

    /// Return the owner and the rights of a new entry, with what its directory gives to it.
    fn new_details(&self, path: &str, kind: &NewKind<'_>, new: New) -> DetailChange {
        let parent = path.rsplit_once('/').map_or("", |(parent, _)| parent);
        let wanted = DetailMask::MODE | DetailMask::OWNER;
        let parent = self
            .fs
            .details(FileRef::Path(parent), wanted)
            .unwrap_or_default();
        let has_group_bit = parent
            .mode
            .known()
            .is_some_and(|mode| mode & SET_GROUP != 0);
        // The systems with the rules of BSD always do this.
        let inherits = cfg!(not(target_os = "linux")) || has_group_bit;
        let mode = permissions(new.mode);
        DetailChange {
            mode: match kind {
                NewKind::Symlink { .. } => None,
                NewKind::Directory if has_group_bit => Some(mode | SET_GROUP),
                _ => Some(mode),
            },
            uid: Some(new.uid),
            gid: Some(parent.gid.known().filter(|_| inherits).unwrap_or(new.gid)),
        }
    }

    /// Give a file another name.
    pub(in crate::fuse) fn link(&self, ino: u64, parent: u64, name: &str) -> FsResult<FileAttr> {
        let fs = self.change(parent)?;
        let (_names, (source, target)) = self.locked(
            |state| Ok((state.path(ino).ok(), state.child_path(parent, name)?)),
            |paths, (source, target)| match source {
                Some(source) => paths.change_both(source, target),
                None => paths.change(target),
            },
        )?;
        if let Some(source) = &source {
            fs.create_link(FileRef::Path(source), &target)?;
        } else {
            let file = self.open_file(ino)?;
            fs.create_link(FileRef::File(&file), &target)?;
        }
        let found = self.look(&target)?;
        let mut state = self.state();
        state.inodes.link(ino, parent, name);
        state.inodes.remember(ino);
        Ok(self.file_attr(&state, ino, &found))
    }

    pub(in crate::fuse) fn remove_file(&self, parent: u64, name: &str) -> FsResult<()> {
        let fs = self.change(parent)?;
        let (_name, path) = self.change_child(parent, name)?;
        self.refresh_open(parent, name, &path);
        fs.remove_file(&path)?;
        self.state().inodes.remove(parent, name);
        Ok(())
    }

    pub(in crate::fuse) fn remove_directory(&self, parent: u64, name: &str) -> FsResult<()> {
        let fs = self.change(parent)?;
        let (_name, path) = self.change_child(parent, name)?;
        fs.remove_directory(&path)?;
        self.state().inodes.remove(parent, name);
        Ok(())
    }

    pub(in crate::fuse) fn rename(
        &self,
        from: (u64, &str),
        to: (u64, &str),
        replace: bool,
    ) -> FsResult<()> {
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

    /// Open a file that a rename is about to replace, if the kernel knows it by no other
    /// name. Returns its number.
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
            if state.inodes.names(ino) > 1 {
                return None;
            }
            if let Some(open) = state.open_files.get_mut(&ino) {
                open.is_replaced = true;
                return Some(ino);
            }
            state.inodes.is_known(ino).then_some(ino)?
        };
        // An open of a pipe or a device would wait or do something. They need no open file.
        if !self.look(path).is_ok_and(|found| found.is_regular_file()) {
            return None;
        }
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
}
