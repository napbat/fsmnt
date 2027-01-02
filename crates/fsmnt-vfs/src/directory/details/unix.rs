//! The calls of Linux and macOS.

use std::fs::{self, OpenOptions};
use std::io;
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use rustix::fs::{
    AtFlags, CWD, Gid, Timespec, Timestamps, UTIME_OMIT, Uid, XattrFlags, chownat, fchown,
    fgetxattr, flistxattr, fremovexattr, fsetxattr, lgetxattr, llistxattr, lremovexattr, lsetxattr,
    utimensat,
};
use rustix::io::Errno;

use super::HostRef;
use crate::directory::list::file_kind;
use crate::{
    AttributeEntry, AttributeNames, AttributeWrite, Detail, DetailChange, DetailMask, DeviceNumber,
    FileKind, FsDetails, MetadataChange, NameLimit, NameUnit, NewKind, StreamEntry, VolumeFeatures,
    VolumeInfo,
};

/// What a file without an attribute gives.
#[cfg(target_os = "linux")]
const NO_ATTRIBUTE: Errno = Errno::NODATA;
#[cfg(not(target_os = "linux"))]
const NO_ATTRIBUTE: Errno = Errno::NOATTR;

fn metadata(file: &HostRef<'_>) -> io::Result<fs::Metadata> {
    match file {
        HostRef::Path(path) => fs::symlink_metadata(path),
        HostRef::File(file) => file.file().metadata(),
    }
}

/// Returns the device of a file that is no link.
pub(super) fn device(path: &Path) -> io::Result<u64> {
    Ok(fs::metadata(path)?.dev())
}

/// Returns also the device that holds the file.
pub(super) fn details(file: &HostRef<'_>, _want: DetailMask) -> io::Result<(FsDetails, u64)> {
    let metadata = metadata(file)?;
    let kind = file_kind(metadata.file_type());
    let is_device = matches!(kind, Some(FileKind::CharDevice | FileKind::BlockDevice));
    let device = host_device(metadata.rdev());
    let device = DeviceNumber {
        major: rustix::fs::major(device),
        minor: rustix::fs::minor(device),
    };
    let nanoseconds = u32::try_from(metadata.ctime_nsec()).unwrap_or_default();
    let changed = DateTime::from_timestamp(metadata.ctime(), nanoseconds);
    let details = FsDetails {
        kind: kind.map_or(Detail::Unknown, Detail::Known),
        // The cast keeps the twelve bits of the mask.
        mode: Detail::Known(u16::try_from(metadata.mode() & 0o7777).unwrap_or_default()),
        uid: Detail::Known(metadata.uid()),
        gid: Detail::Known(metadata.gid()),
        links: Detail::Known(metadata.nlink()),
        device: if is_device {
            Detail::Known(device)
        } else {
            Detail::Absent
        },
        file_id: Detail::Known(metadata.ino()),
        changed: changed.map_or(Detail::Unknown, Detail::Known),
    };
    Ok((details, metadata.dev()))
}

#[cfg(target_os = "linux")]
const fn host_device(number: u64) -> rustix::fs::Dev {
    number
}

/// The device numbers of these systems have 32 bits.
#[cfg(not(target_os = "linux"))]
const fn host_device(number: u64) -> rustix::fs::Dev {
    let [b0, b1, b2, b3, ..] = number.to_le_bytes();
    rustix::fs::Dev::from_le_bytes([b0, b1, b2, b3])
}

/// Calls a function that fills a buffer until the buffer is large enough. Another program can
/// change the length in between.
fn read_growing(read: impl Fn(&mut Vec<u8>) -> Result<usize, Errno>) -> Result<Vec<u8>, Errno> {
    let mut buffer = Vec::new();
    for size in [256, 4096, 65_536, 1 << 20] {
        buffer.reserve_exact(size);
        match read(&mut buffer) {
            Ok(_) => return Ok(buffer),
            Err(Errno::RANGE) => {}
            Err(error) => return Err(error),
        }
    }
    Err(Errno::RANGE)
}

pub(super) fn list_attributes(
    file: &HostRef<'_>,
    visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
) -> io::Result<()> {
    let names = read_growing(|buffer| {
        let buffer = rustix::buffer::spare_capacity(buffer);
        match file {
            HostRef::Path(path) => llistxattr(path, buffer),
            HostRef::File(file) => flistxattr(file.file(), buffer),
        }
    })?;
    for name in names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
    {
        // The attribute can be gone by now.
        let Some(value) = read_attribute(file, name)? else {
            continue;
        };
        let entry = AttributeEntry {
            name,
            size: value.len() as u64,
        };
        if visit(&entry).is_break() {
            break;
        }
    }
    Ok(())
}

pub(super) fn read_attribute(file: &HostRef<'_>, name: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let result = read_growing(|buffer| {
        let buffer = rustix::buffer::spare_capacity(buffer);
        match file {
            HostRef::Path(path) => lgetxattr(path, name, buffer),
            HostRef::File(file) => fgetxattr(file.file(), name, buffer),
        }
    });
    match result {
        Ok(value) => Ok(Some(value)),
        Err(NO_ATTRIBUTE) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn set_attribute(
    file: &HostRef<'_>,
    name: &[u8],
    value: &[u8],
    write: AttributeWrite,
) -> io::Result<bool> {
    let flags = match write {
        AttributeWrite::CreateOrReplace => XattrFlags::empty(),
        AttributeWrite::Create => XattrFlags::CREATE,
        AttributeWrite::Replace => XattrFlags::REPLACE,
    };
    let result = match file {
        HostRef::Path(path) => lsetxattr(path, name, value, flags),
        HostRef::File(file) => fsetxattr(file.file(), name, value, flags),
    };
    match result {
        Ok(()) => Ok(true),
        Err(Errno::EXIST) if write == AttributeWrite::Create => Ok(false),
        Err(NO_ATTRIBUTE) if write == AttributeWrite::Replace => Ok(false),
        Err(error) => Err(error.into()),
    }
}

pub(super) fn remove_attribute(file: &HostRef<'_>, name: &[u8]) -> io::Result<bool> {
    let result = match file {
        HostRef::Path(path) => lremovexattr(path, name),
        HostRef::File(file) => fremovexattr(file.file(), name),
    };
    match result {
        Ok(()) => Ok(true),
        Err(NO_ATTRIBUTE) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

/// These systems have no named streams.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the function for Windows can fail"
)]
pub(super) fn list_streams(
    _file: &HostRef<'_>,
    _visit: &mut dyn FnMut(&StreamEntry<'_>) -> ControlFlow<()>,
) -> io::Result<()> {
    Ok(())
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the function for Windows can fail"
)]
pub(super) fn stream_path(_file: &HostRef<'_>, _name: &str) -> io::Result<Option<PathBuf>> {
    Ok(None)
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "the function for Windows can fail"
)]
pub(super) fn security_descriptor(_file: &HostRef<'_>) -> io::Result<Option<Vec<u8>>> {
    Ok(None)
}

pub(super) fn set_security_descriptor(_file: &HostRef<'_>, _descriptor: &[u8]) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(super) fn set_details(file: &HostRef<'_>, change: &DetailChange) -> io::Result<()> {
    if change.mode.is_some() && metadata(file)?.is_symlink() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    // The change of the owner removes some of the rights, so it comes first.
    if change.uid.is_some() || change.gid.is_some() {
        let (uid, gid) = (change.uid.map(Uid::from_raw), change.gid.map(Gid::from_raw));
        match file {
            HostRef::Path(path) => chownat(CWD, path, uid, gid, AtFlags::SYMLINK_NOFOLLOW)?,
            HostRef::File(file) => fchown(file.file(), uid, gid)?,
        }
    }
    if let Some(mode) = change.mode {
        let permissions = fs::Permissions::from_mode(mode.into());
        match file {
            HostRef::Path(path) => fs::set_permissions(path, permissions)?,
            HostRef::File(file) => file.file().set_permissions(permissions)?,
        }
    }
    Ok(())
}

pub(super) fn volume_info(root: &Path) -> io::Result<VolumeInfo> {
    let limits = rustix::fs::statvfs(root)?;
    let names = if cfg!(target_os = "linux") {
        AttributeNames::Linux
    } else {
        AttributeNames::Plain
    };
    Ok(VolumeInfo {
        name_limit: u32::try_from(limits.f_namemax).map_or(Detail::Unknown, |length| {
            Detail::Known(NameLimit {
                length,
                unit: NameUnit::Byte,
            })
        }),
        attribute_names: Detail::Known(names),
        // `DirFilesystem` hides the identifiers of other devices.
        features: VolumeFeatures::UNIQUE_FILE_IDS,
        missing: VolumeFeatures::NAMED_STREAMS | VolumeFeatures::SECURITY_DESCRIPTORS,
        ..VolumeInfo::default()
    })
}

#[cfg(target_os = "linux")]
pub(super) fn sync(root: &Path) -> io::Result<()> {
    Ok(rustix::fs::syncfs(fs::File::open(root)?)?)
}

#[cfg(target_os = "macos")]
#[expect(unsafe_code, reason = "no crate has this function of the system")]
pub(super) fn sync(root: &Path) -> io::Result<()> {
    use std::ffi::{CString, c_char, c_int};

    // `unistd.h`: write also the cache of the drive, and wait for the end.
    const SYNC_VOLUME_FULLSYNC: c_int = 1;
    const SYNC_VOLUME_WAIT: c_int = 2;
    unsafe extern "C" {
        fn sync_volume_np(path: *const c_char, flags: c_int) -> c_int;
    }

    let root = CString::new(root.as_os_str().as_bytes())?;
    // SAFETY: The path ends with a NUL, and the function only reads it.
    match unsafe { sync_volume_np(root.as_ptr(), SYNC_VOLUME_FULLSYNC | SYNC_VOLUME_WAIT) } {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error)),
    }
}

/// These systems only have a call for all volumes.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[expect(clippy::unnecessary_wraps, reason = "the other systems report errors")]
pub(super) fn sync(_root: &Path) -> io::Result<()> {
    rustix::fs::sync();
    Ok(())
}

/// Sets the times of an entry, without an open of it. An open of a pipe would wait.
pub(super) fn set_times(path: &Path, change: &MetadataChange) -> io::Result<()> {
    let time = |time: Option<DateTime<Utc>>| {
        time.map_or(
            Timespec {
                tv_sec: 0,
                tv_nsec: UTIME_OMIT,
            },
            |time| Timespec {
                tv_sec: time.timestamp(),
                // A leap second has more than one second of them.
                tv_nsec: time.timestamp_subsec_nanos().min(999_999_999).into(),
            },
        )
    };
    let times = Timestamps {
        last_access: time(change.accessed),
        last_modification: time(change.modified),
    };
    Ok(utimensat(CWD, path, &times, AtFlags::SYMLINK_NOFOLLOW)?)
}

/// Gives a new file no more rights than it will have.
pub(super) fn restrict(options: &mut OpenOptions, details: &DetailChange) {
    if *details != DetailChange::default() {
        options.mode(0o600);
    }
}

pub(super) fn create(path: &Path, kind: &NewKind<'_>, details: &DetailChange) -> io::Result<()> {
    let mode: u16 = if *details == DetailChange::default() {
        0o777
    } else {
        0o700
    };
    match kind {
        NewKind::File => Err(io::ErrorKind::InvalidInput.into()),
        NewKind::Directory => {
            use std::os::unix::fs::DirBuilderExt as _;

            fs::DirBuilder::new().mode(mode.into()).create(path)
        }
        NewKind::Symlink { target, .. } => {
            let target = std::ffi::OsStr::from_bytes(target);
            std::os::unix::fs::symlink(target, path)
        }
        NewKind::Pipe | NewKind::Socket | NewKind::CharDevice(_) | NewKind::BlockDevice(_) => {
            create_special(path, kind, mode & 0o666)
        }
    }
}

#[cfg(target_os = "linux")]
fn create_special(path: &Path, kind: &NewKind<'_>, mode: u16) -> io::Result<()> {
    use rustix::fs::{FileType, Mode};

    let (file_type, device) = match kind {
        NewKind::Pipe => (FileType::Fifo, DeviceNumber::default()),
        NewKind::Socket => (FileType::Socket, DeviceNumber::default()),
        NewKind::CharDevice(device) => (FileType::CharacterDevice, *device),
        NewKind::BlockDevice(device) => (FileType::BlockDevice, *device),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let device = rustix::fs::makedev(device.major, device.minor);
    let mode = Mode::from_raw_mode(mode.into());
    Ok(rustix::fs::mknodat(CWD, path, file_type, mode, device)?)
}

/// The library for the system calls has no `mknod` for these systems.
#[cfg(not(target_os = "linux"))]
fn create_special(_path: &Path, _kind: &NewKind<'_>, _mode: u16) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Gives a file another name.
pub(super) fn link(existing: &HostRef<'_>, path: &Path) -> io::Result<()> {
    match existing {
        HostRef::Path(existing) => fs::hard_link(existing, path),
        #[cfg(target_os = "linux")]
        HostRef::File(file) => {
            use std::os::fd::AsRawFd as _;

            // The file can have no name any more, so this goes through its handle.
            let existing = format!("/proc/self/fd/{}", file.file().as_raw_fd());
            Ok(rustix::fs::linkat(
                CWD,
                existing,
                CWD,
                path,
                AtFlags::SYMLINK_FOLLOW,
            )?)
        }
        #[cfg(not(target_os = "linux"))]
        HostRef::File(file) => {
            let existing = rustix::fs::getpath(file.file())?;
            fs::hard_link(std::ffi::OsStr::from_bytes(existing.to_bytes()), path)
        }
    }
}
