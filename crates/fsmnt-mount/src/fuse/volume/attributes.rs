//! The attributes of a file, and their changes.

use std::sync::PoisonError;
use std::time::SystemTime;

use fsmnt_vfs::{
    Detail, DetailChange, DetailMask, DeviceNumber, FileKind, FileRef, FsDetails, FsError,
    FsMetadata, FsResult, MetadataChange, WritableFilesystem, from_system_time, to_system_time,
};
use fuser::{FileAttr, FileType, INodeNo};

use super::{SetIds, State, Volume};
use crate::fuse::inodes::{Identity, ROOT_INO};

/// The mode bits that let someone write, and the one for the owner.
pub(super) const WRITE_BITS: u32 = 0o222;
const OWNER_WRITES: u16 = 0o200;
const RUN_BITS: u16 = 0o111;
/// The bits that give the rights of the owner or the group to a program.
const SET_IDS: u16 = 0o6000;
const SET_GROUP_ID: u16 = 0o2000;
const GROUP_RUNS: u16 = 0o010;
/// The bits of `chmod`.
pub(super) const MODE_BITS: u32 = 0o7777;

/// The attributes that a program changes. `None` keeps a value.
#[derive(Clone, Copy, Default)]
pub(in crate::fuse) struct AttributeChange {
    pub(in crate::fuse) size: Option<u64>,
    pub(in crate::fuse) mode: Option<u32>,
    pub(in crate::fuse) uid: Option<u32>,
    pub(in crate::fuse) gid: Option<u32>,
    pub(in crate::fuse) created: Option<SystemTime>,
    pub(in crate::fuse) modified: Option<SystemTime>,
    pub(in crate::fuse) accessed: Option<SystemTime>,
}

/// What the filesystem tells about a file.
pub(super) struct Found {
    pub(super) metadata: FsMetadata,
    pub(super) details: FsDetails,
}

impl Found {
    pub(super) fn is_regular_file(&self) -> bool {
        self.kind() == FileType::RegularFile
    }

    fn kind(&self) -> FileType {
        match self.details.kind {
            Detail::Known(kind) => file_type(kind),
            _ if self.metadata.is_symlink => FileType::Symlink,
            _ if self.metadata.is_dir => FileType::Directory,
            _ => FileType::RegularFile,
        }
    }

    /// Returns the rights. A filesystem without them has only a read-only state.
    fn rights(&self, is_writable: bool) -> u16 {
        if let Detail::Known(mode) = self.details.mode {
            return mode;
        }
        // Only a file shows its read-only state. On many formats the state of
        // a directory does not protect the entries in it.
        match (self.kind(), is_writable) {
            (FileType::Symlink, _) => 0o777,
            (FileType::Directory, true) => 0o755,
            (FileType::Directory, false) => 0o555,
            (_, true) if !self.metadata.readonly => 0o644,
            _ => 0o444,
        }
    }
}

impl Volume {
    /// Ask the filesystem about an entry. A link is the link itself.
    pub(super) fn look(&self, path: &str) -> FsResult<Found> {
        let details = self.fs.details(FileRef::Path(path), DetailMask::all())?;
        let is_link = details.kind == Detail::Known(FileKind::Symlink);
        let metadata = match self.fs.metadata(path) {
            // A host follows its links, and the target can be missing.
            result if is_link && !result.as_ref().is_ok_and(|found| found.is_symlink) => {
                let changed = details.changed.known();
                FsMetadata {
                    size: self.fs.read_link(path)?.len() as u64,
                    allocated: Some(0),
                    is_symlink: true,
                    created: changed,
                    modified: changed,
                    accessed: changed,
                    ..FsMetadata::default()
                }
            }
            result => result?,
        };
        Ok(Found { metadata, details })
    }

    /// Ask about a file that the kernel knows, also about an open file without a name.
    fn found(&self, ino: u64) -> FsResult<Found> {
        let current = self.share(ino).and_then(|(_name, path)| self.look(&path));
        let Err(FsError::NotFound(_)) = current else {
            return current;
        };
        let open = {
            let state = self.state();
            let open = state.open_files.get(&ino);
            open.map(|open| (open.file.clone(), open.metadata.clone()))
        };
        let Some((file, metadata)) = open else {
            return current;
        };
        Ok(Found {
            metadata,
            // A format can lose the rest with the name.
            details: self
                .fs
                .details(FileRef::File(&file), DetailMask::all())
                .unwrap_or_default(),
        })
    }

    pub(in crate::fuse) fn attributes(&self, ino: u64) -> FsResult<FileAttr> {
        let found = self.found(ino)?;
        Ok(self.file_attr(&self.state(), ino, &found))
    }

    /// Return what tells that two names lead to the same file.
    pub(super) fn identity(&self, found: &Found) -> Identity {
        Identity {
            kind: found.kind(),
            id: found
                .details
                .file_id
                .known()
                .filter(|_| self.has_unique_ids()),
        }
    }

    pub(super) fn file_attr(&self, state: &State, ino: u64, found: &Found) -> FileAttr {
        let Found { metadata, details } = found;
        let links = details
            .links
            .known()
            .map(|links| u32::try_from(links).unwrap_or(u32::MAX));
        let named = match state.inodes.names(ino) {
            _ if metadata.is_dir && (ino == ROOT_INO || state.inodes.names(ino) > 0) => 2,
            names => u32::try_from(names).unwrap_or(u32::MAX),
        };
        FileAttr {
            ino: INodeNo(ino),
            size: metadata.size,
            blocks: metadata.allocated.unwrap_or(metadata.size).div_ceil(512),
            atime: to_system_time(metadata.accessed),
            mtime: to_system_time(metadata.modified),
            ctime: to_system_time(details.changed.known().or(metadata.modified)),
            crtime: to_system_time(metadata.created),
            kind: found.kind(),
            perm: found.rights(self.writable),
            nlink: links.unwrap_or(named),
            uid: details.uid.known().unwrap_or_else(current_uid),
            gid: details.gid.known().unwrap_or_else(current_gid),
            rdev: details.device.known().map_or(0, encode_device),
            blksize: 512,
            flags: 0,
        }
    }

    /// Check that a user can write to a file.
    ///
    /// Only the user of the mount and the administrator reach the volume. This user has the
    /// rights of the owner for each file, because the image or the directory is theirs. A
    /// file that its owner cannot write is protected from mistakes.
    pub(in crate::fuse) fn check_write(&self, ino: u64, uid: u32) -> FsResult<()> {
        if uid == 0 {
            return Ok(());
        }
        let found = self.found(ino)?;
        if found.kind() == FileType::Directory || found.rights(self.writable) & OWNER_WRITES != 0 {
            return Ok(());
        }
        let path = self.state().inodes.path(ino);
        Err(FsError::PermissionDenied(path.unwrap_or_default()))
    }

    /// Check that a user can run a file. Each directory can be entered.
    pub(in crate::fuse) fn check_run(&self, ino: u64) -> FsResult<()> {
        let found = self.found(ino)?;
        if found.kind() == FileType::Directory || found.rights(self.writable) & RUN_BITS != 0 {
            return Ok(());
        }
        let path = self.state().inodes.path(ino);
        Err(FsError::PermissionDenied(path.unwrap_or_default()))
    }

    pub(in crate::fuse) fn read_link(&self, ino: u64) -> FsResult<Vec<u8>> {
        let (_name, path) = self.share(ino)?;
        self.fs.read_link(&path)
    }

    pub(in crate::fuse) fn set_attributes(
        &self,
        ino: u64,
        change: &AttributeChange,
    ) -> FsResult<FileAttr> {
        let fs = self.change(ino)?;
        let mut update = MetadataChange {
            created: change.created.map(checked_time).transpose()?,
            modified: change.modified.map(checked_time).transpose()?,
            accessed: change.accessed.map(checked_time).transpose()?,
            ..MetadataChange::default()
        };
        if let Some(size) = change.size {
            self.set_size(&*fs, ino, size)?;
        }
        if change.mode.is_some() || change.uid.is_some() || change.gid.is_some() {
            update.readonly = self.set_details(&*fs, ino, change)?;
        }
        if update != MetadataChange::default() {
            let (_name, path) = self.share(ino)?;
            fs.set_metadata(&path, &update)?;
        }
        self.attributes(ino)
    }

    /// Change the owner and the rights. Returns the new read-only state if the filesystem
    /// has only that.
    fn set_details(
        &self,
        fs: &dyn WritableFilesystem,
        ino: u64,
        change: &AttributeChange,
    ) -> FsResult<Option<bool>> {
        let mut details = DetailChange {
            mode: change.mode.map(permissions),
            uid: change.uid,
            gid: change.gid,
        };
        if details.mode.is_none() {
            // A new owner did not agree to give the rights away.
            details.mode = self.mode_without_ids(ino)?;
        }
        let refused = if self.stores_owners() {
            match self.with_file(ino, |file| fs.set_details(file, &details)) {
                Err(error @ FsError::Unsupported(_)) => error,
                result => {
                    if let Some(open) = self.state().open_files.get_mut(&ino) {
                        open.set_ids = SetIds::Unknown;
                    }
                    return result.map(|()| None);
                }
            }
        } else {
            FsError::Unsupported("change the owner")
        };
        let found = self.found(ino)?;
        let attr = self.file_attr(&self.state(), ino, &found);
        if matches!(found.details.mode, Detail::Known(_))
            || change.uid.is_some_and(|uid| uid != attr.uid)
            || change.gid.is_some_and(|gid| gid != attr.gid)
        {
            return Err(refused);
        }
        Ok(change
            .mode
            .map(|mode| mode & WRITE_BITS == 0)
            .filter(|readonly| !found.metadata.is_dir && found.metadata.readonly != *readonly))
    }

    /// Take the set-user-ID and the set-group-ID bit from a file that a user changes. Without
    /// that, the new content would run with the rights of the owner.
    pub(in crate::fuse) fn clear_ids(&self, ino: u64) -> FsResult<()> {
        if let Some(open) = self.state().open_files.get_mut(&ino)
            && std::mem::replace(&mut open.set_ids, SetIds::Absent) == SetIds::Absent
        {
            return Ok(());
        }
        let Some(mode) = self.mode_without_ids(ino)? else {
            return Ok(());
        };
        let fs = self.change(ino)?;
        let change = DetailChange {
            mode: Some(mode),
            ..DetailChange::default()
        };
        self.with_file(ino, |file| fs.set_details(file, &change))
    }

    /// Return the new rights of a file that loses these bits, or `None` if it has none.
    fn mode_without_ids(&self, ino: u64) -> FsResult<Option<u16>> {
        if !self.stores_owners() {
            return Ok(None);
        }
        let found = self.found(ino)?;
        let Detail::Known(mode) = found.details.mode else {
            return Ok(None);
        };
        if !found.is_regular_file() || mode & SET_IDS == 0 {
            return Ok(None);
        }
        // Without the right to run for the group, this bit has another meaning.
        let kept = if mode & GROUP_RUNS == 0 {
            SET_GROUP_ID
        } else {
            0
        };
        Ok(Some(mode & (!SET_IDS | kept)).filter(|new| *new != mode))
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

    /// Run a request on a file that the kernel knows, also on an open file without a name.
    pub(super) fn with_file<T>(
        &self,
        ino: u64,
        request: impl FnOnce(FileRef<'_>) -> FsResult<T>,
    ) -> FsResult<T> {
        if let Ok((_name, path)) = self.share(ino) {
            request(FileRef::Path(&path))
        } else {
            let file = self.open_file(ino)?;
            request(FileRef::File(&file))
        }
    }
}

/// Returns the bits of `chmod` in a mode.
pub(super) fn permissions(mode: u32) -> u16 {
    u16::try_from(mode & MODE_BITS).unwrap_or_default()
}

fn checked_time(time: SystemTime) -> FsResult<chrono::DateTime<chrono::Utc>> {
    from_system_time(time).ok_or(FsError::InvalidArgument)
}

pub(super) fn file_type(kind: FileKind) -> FileType {
    match kind {
        FileKind::Directory => FileType::Directory,
        FileKind::Symlink => FileType::Symlink,
        FileKind::Pipe => FileType::NamedPipe,
        FileKind::Socket => FileType::Socket,
        FileKind::CharDevice => FileType::CharDevice,
        FileKind::BlockDevice => FileType::BlockDevice,
        // A later version of the interface can have more types.
        _ => FileType::RegularFile,
    }
}

/// Returns a device number in the form of the protocol. On Linux, this is `new_encode_dev`.
fn encode_device(device: DeviceNumber) -> u32 {
    let DeviceNumber { major, minor } = device;
    if cfg!(target_os = "linux") {
        (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & 0xf_ff00) << 12)
    } else {
        (major & 0xff) << 24 | (minor & 0xff_ffff)
    }
}

/// Returns the number that a program gave to `mknod`.
pub(super) fn decode_device(raw: u32) -> DeviceNumber {
    if cfg!(target_os = "linux") {
        DeviceNumber {
            major: raw >> 8 & 0xfff,
            minor: (raw & 0xff) | (raw >> 12 & 0xf_ff00),
        }
    } else {
        DeviceNumber {
            major: raw >> 24,
            minor: raw & 0xff_ffff,
        }
    }
}

#[expect(unsafe_code, reason = "std has no API for the user ID of the process")]
fn current_uid() -> u32 {
    // SAFETY: `getuid` takes no arguments, always succeeds, and does not
    // touch the memory of the process.
    unsafe { libc::getuid() }
}

#[expect(unsafe_code, reason = "std has no API for the group ID of the process")]
fn current_gid() -> u32 {
    // SAFETY: `getgid` takes no arguments, always succeeds, and does not
    // touch the memory of the process.
    unsafe { libc::getgid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_number_survives_the_protocol() {
        for (major, minor) in [(1, 3), (8, 17), (255, 0xff_ffff), (259, 0xf_ffff)] {
            let limits = if cfg!(target_os = "linux") {
                (0xfff, 0xf_ffff)
            } else {
                (0xff, 0xff_ffff)
            };
            let device = DeviceNumber {
                major: major & limits.0,
                minor: minor & limits.1,
            };
            assert_eq!(decode_device(encode_device(device)), device);
        }
        #[cfg(target_os = "linux")]
        assert_eq!(
            encode_device(DeviceNumber {
                major: 8,
                minor: 0x123
            }),
            0x10_0823
        );
    }
}
