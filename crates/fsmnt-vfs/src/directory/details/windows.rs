//! The calls of Windows.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io;
use std::ops::ControlFlow;
use std::os::windows::ffi::{OsStrExt as _, OsStringExt as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use windows_sys::Win32::Foundation::{
    ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetFileSecurityW,
    IsValidSecurityDescriptor, OWNER_SECURITY_INFORMATION, SetFileSecurityW,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_WRITE_ATTRIBUTES, FileBasicInfo,
    FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    GetVolumeInformationW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
    WIN32_FIND_STREAM_DATA,
};

use super::HostRef;
use crate::directory::list::file_kind;
use crate::{
    AttributeEntry, AttributeNames, AttributeWrite, CaseRule, Detail, DetailChange, DetailMask,
    FsDetails, MetadataChange, NameLimit, NameUnit, NewKind, StreamEntry, TimeRule, VolumeFeatures,
    VolumeInfo,
};

/// The parts of a descriptor that need no privilege. The list for the audit needs one.
const SECURITY_PARTS: u32 =
    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
/// The units of a path with the longest form.
const MAX_PATH_UNITS: usize = 32_768;
/// The steps of a file time in one second, and the seconds from 1601 to 1970.
const FILE_TIME_STEPS: i64 = 10_000_000;
const FILE_TIME_EPOCH: i64 = 11_644_473_600;

/// Returns a path with a NUL at its end.
fn wide(path: &OsStr) -> Vec<u16> {
    path.encode_wide().chain([0]).collect()
}

/// Turns the result of a function into an error if it is zero.
fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Returns the present path of a file.
#[expect(unsafe_code, reason = "std has no API for the path of an open file")]
fn path_of(file: &HostRef<'_>) -> io::Result<PathBuf> {
    let file = match file {
        HostRef::Path(path) => return Ok(path.clone()),
        HostRef::File(file) => file.file(),
    };
    let mut buffer = vec![0_u16; MAX_PATH_UNITS];
    let length = u32::try_from(buffer.len()).map_err(io::Error::other)?;
    // SAFETY: The handle is open, and the buffer has `length` writable units.
    let length =
        unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buffer.as_mut_ptr(), length, 0) };
    match usize::try_from(length) {
        Ok(length) if length != 0 && length < buffer.len() => {
            Ok(OsString::from_wide(&buffer[..length]).into())
        }
        _ => Err(io::Error::last_os_error()),
    }
}

/// Opens an entry only to ask about it. A link is the link itself.
fn open_entry(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[expect(unsafe_code, reason = "std gives these numbers only in nightly")]
fn numbers(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: The handle is open, and the structure is valid for writes.
    check(unsafe { GetFileInformationByHandle(file.as_raw_handle(), &raw mut information) })?;
    Ok(information)
}

/// Returns the number of the volume that holds a directory.
pub(super) fn device(path: &Path) -> io::Result<u64> {
    let directory = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    Ok(numbers(&directory)?.dwVolumeSerialNumber.into())
}

/// Returns also the number of the volume that holds the file, if `want` has
/// [`DetailMask::FILE_ID`].
#[expect(unsafe_code, reason = "std has no API for the time of the last change")]
pub(super) fn details(file: &HostRef<'_>, want: DetailMask) -> io::Result<(FsDetails, u64)> {
    let opened;
    let file = match file {
        HostRef::Path(path) => {
            opened = open_entry(path)?;
            &opened
        }
        HostRef::File(file) => file.file(),
    };
    let kind = file_kind(file.metadata()?.file_type());
    let mut details = FsDetails {
        kind: kind.map_or(Detail::Unknown, Detail::Known),
        mode: Detail::Absent,
        uid: Detail::Absent,
        gid: Detail::Absent,
        device: Detail::Absent,
        ..FsDetails::default()
    };
    let handle: HANDLE = file.as_raw_handle();
    let mut device = 0;
    if want.intersects(DetailMask::LINKS | DetailMask::FILE_ID) {
        let information = numbers(file)?;
        device = information.dwVolumeSerialNumber.into();
        details.links = Detail::Known(information.nNumberOfLinks.into());
        let high = u64::from(information.nFileIndexHigh) << 32;
        details.file_id = Detail::Known(high | u64::from(information.nFileIndexLow));
    }
    if want.contains(DetailMask::CHANGED) {
        let mut information = FILE_BASIC_INFO::default();
        let size = u32::try_from(size_of::<FILE_BASIC_INFO>()).map_err(io::Error::other)?;
        // SAFETY: The handle is open, and the structure has `size` writable bytes.
        check(unsafe {
            GetFileInformationByHandleEx(handle, FileBasicInfo, (&raw mut information).cast(), size)
        })?;
        details.changed = file_time(information.ChangeTime);
    }
    Ok((details, device))
}

/// Zero means that the filesystem does not store the time.
fn file_time(time: i64) -> Detail<DateTime<Utc>> {
    if time == 0 {
        return Detail::Absent;
    }
    let seconds = time.div_euclid(FILE_TIME_STEPS) - FILE_TIME_EPOCH;
    let steps = u32::try_from(time.rem_euclid(FILE_TIME_STEPS)).unwrap_or_default();
    DateTime::from_timestamp(seconds, steps * 100).map_or(Detail::Unknown, Detail::Known)
}

/// The attributes of NTFS need a function for drivers.
pub(super) fn list_attributes(
    _file: &HostRef<'_>,
    _visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(super) fn read_attribute(_file: &HostRef<'_>, _name: &[u8]) -> io::Result<Option<Vec<u8>>> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(super) fn set_attribute(
    _file: &HostRef<'_>,
    _name: &[u8],
    _value: &[u8],
    _write: AttributeWrite,
) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

pub(super) fn remove_attribute(_file: &HostRef<'_>, _name: &[u8]) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

/// A search for streams. It closes its handle.
struct StreamSearch(HANDLE);

impl Drop for StreamSearch {
    #[expect(unsafe_code, reason = "std has no API for named streams")]
    fn drop(&mut self) {
        // SAFETY: The handle comes from `FindFirstStreamW` and closes only here.
        unsafe { FindClose(self.0) };
    }
}

#[expect(unsafe_code, reason = "std has no API for named streams")]
pub(super) fn list_streams(
    file: &HostRef<'_>,
    visit: &mut dyn FnMut(&StreamEntry<'_>) -> ControlFlow<()>,
) -> io::Result<()> {
    let path = wide(path_of(file)?.as_os_str());
    let mut data = Box::new(WIN32_FIND_STREAM_DATA::default());
    let is_end = |error: &io::Error| error.raw_os_error() == Some(ERROR_HANDLE_EOF.cast_signed());
    // SAFETY: The path ends with a NUL, and the structure is the one for this level.
    let search = unsafe {
        FindFirstStreamW(
            path.as_ptr(),
            FindStreamInfoStandard,
            (&raw mut *data).cast(),
            0,
        )
    };
    if search == INVALID_HANDLE_VALUE {
        let error = io::Error::last_os_error();
        // A directory has no stream without a name.
        return if is_end(&error) { Ok(()) } else { Err(error) };
    }
    let search = StreamSearch(search);
    loop {
        let end = data.cStreamName.iter().position(|unit| *unit == 0);
        let name = String::from_utf16_lossy(&data.cStreamName[..end.unwrap_or_default()]);
        // The form is `:name:$DATA`.
        let name = name
            .strip_prefix(':')
            .and_then(|name| name.strip_suffix(":$DATA"));
        if let Some(name) = name.filter(|name| !name.is_empty()) {
            let size = u64::try_from(data.StreamSize).unwrap_or_default();
            if visit(&StreamEntry::new(name, size)).is_break() {
                return Ok(());
            }
        }
        // SAFETY: The search is open, and the structure is the one of its level.
        if let Err(error) = check(unsafe { FindNextStreamW(search.0, (&raw mut *data).cast()) }) {
            return if is_end(&error) { Ok(()) } else { Err(error) };
        }
    }
}

/// Returns the path of a stream. The caller checked the name.
pub(super) fn stream_path(file: &HostRef<'_>, name: &str) -> io::Result<Option<PathBuf>> {
    let mut path = path_of(file)?.into_os_string();
    path.push(":");
    path.push(name);
    Ok(Some(path.into()))
}

#[expect(unsafe_code, reason = "std has no API for security descriptors")]
pub(super) fn security_descriptor(file: &HostRef<'_>) -> io::Result<Option<Vec<u8>>> {
    let path = wide(path_of(file)?.as_os_str());
    let mut descriptor: Vec<u8> = Vec::new();
    loop {
        let size = u32::try_from(descriptor.len()).map_err(io::Error::other)?;
        let mut needed = 0;
        // SAFETY: The path ends with a NUL. The buffer has `size` writable bytes, and the
        // function needs no alignment for a self-relative descriptor of bytes.
        let result = check(unsafe {
            GetFileSecurityW(
                path.as_ptr(),
                SECURITY_PARTS,
                descriptor.as_mut_ptr().cast(),
                size,
                &raw mut needed,
            )
        });
        match result {
            Ok(()) => return Ok(Some(descriptor)),
            Err(error)
                if error.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER.cast_signed())
                    && needed > size =>
            {
                descriptor.resize(usize::try_from(needed).map_err(io::Error::other)?, 0);
            }
            Err(error) => return Err(error),
        }
    }
}

#[expect(unsafe_code, reason = "std has no API for security descriptors")]
pub(super) fn set_security_descriptor(file: &HostRef<'_>, descriptor: &[u8]) -> io::Result<()> {
    let parts = security_parts(descriptor).ok_or(io::ErrorKind::InvalidInput)?;
    let path = wide(path_of(file)?.as_os_str());
    // The functions read the header as a structure, so the copy has its alignment.
    let mut aligned = vec![0_u64; descriptor.len().div_ceil(size_of::<u64>())];
    for (word, bytes) in aligned.iter_mut().zip(descriptor.chunks(size_of::<u64>())) {
        let mut buffer = [0; size_of::<u64>()];
        buffer[..bytes.len()].copy_from_slice(bytes);
        *word = u64::from_ne_bytes(buffer);
    }
    let pointer = aligned.as_mut_ptr().cast();
    // SAFETY: `security_parts` checked that each part is in the buffer, and the path ends
    // with a NUL.
    unsafe {
        if IsValidSecurityDescriptor(pointer) == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        check(SetFileSecurityW(path.as_ptr(), parts, pointer))
    }
}

/// Returns which parts a self-relative descriptor has, or `None` if a part is not in the
/// bytes.
fn security_parts(descriptor: &[u8]) -> Option<u32> {
    const SELF_RELATIVE: u16 = 0x8000;
    const DACL_PRESENT: u16 = 0x0004;
    let field = |offset: usize| {
        let bytes = descriptor.get(offset..)?.first_chunk()?;
        usize::try_from(u32::from_le_bytes(*bytes)).ok()
    };
    let control = u16::from_le_bytes(*descriptor.get(2..)?.first_chunk()?);
    if descriptor[0] != 1 || control & SELF_RELATIVE == 0 {
        return None;
    }
    let mut parts = 0;
    for (offset, part) in [
        (4, OWNER_SECURITY_INFORMATION),
        (8, GROUP_SECURITY_INFORMATION),
    ] {
        let start = field(offset)?;
        if start != 0 {
            // A SID has eight bytes and four for each of its numbers.
            let count = usize::from(*descriptor.get(start.checked_add(1)?)?);
            descriptor.get(start..start.checked_add(8 + 4 * count)?)?;
            parts |= part;
        }
    }
    let start = field(16)?;
    if control & DACL_PRESENT != 0 {
        if start != 0 {
            let size = descriptor.get(start.checked_add(2)?..)?.first_chunk()?;
            let size = usize::from(u16::from_le_bytes(*size));
            descriptor.get(start..start.checked_add(size.max(8))?)?;
        }
        parts |= DACL_SECURITY_INFORMATION;
    }
    Some(parts)
}

pub(super) fn set_details(_file: &HostRef<'_>, _change: &DetailChange) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Returns the path of the volume that holds `root`, with a NUL at its end.
#[expect(unsafe_code, reason = "std has no API for the path of a volume")]
fn volume_path(root: &Path) -> io::Result<Vec<u16>> {
    let path = wide(fs::canonicalize(root)?.as_os_str());
    let mut volume = vec![0_u16; MAX_PATH_UNITS];
    let size = u32::try_from(volume.len()).map_err(io::Error::other)?;
    // SAFETY: The path ends with a NUL, and the buffer has `size` writable units.
    check(unsafe { GetVolumePathNameW(path.as_ptr(), volume.as_mut_ptr(), size) })?;
    Ok(volume)
}

/// Flushes the volume, if the user can open it.
#[expect(unsafe_code, reason = "std has no API for the name of a volume")]
pub(super) fn sync(root: &Path) -> io::Result<()> {
    /// The units of `\\?\Volume{GUID}\` with its NUL.
    const NAME_UNITS: u32 = 50;
    let path = volume_path(root)?;
    let mut name = [0_u16; NAME_UNITS as usize];
    // SAFETY: The path ends with a NUL, and the buffer has `NAME_UNITS` writable units.
    let result = check(unsafe {
        GetVolumeNameForVolumeMountPointW(path.as_ptr(), name.as_mut_ptr(), NAME_UNITS)
    });
    if result.is_err() {
        // A share of another computer has no such name, and its host does the work.
        return Ok(());
    }
    // With the backslash at the end, this would be the root directory.
    let end = name.iter().position(|unit| *unit == 0).unwrap_or(1) - 1;
    let volume = OpenOptions::new()
        .write(true)
        .open(OsString::from_wide(&name[..end]));
    match volume {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        volume => volume?.sync_all(),
    }
}

pub(super) fn set_times(path: &Path, change: &MetadataChange) -> io::Result<()> {
    let mut times = FileTimes::new();
    if let Some(accessed) = change.accessed {
        times = times.set_accessed(SystemTime::from(accessed));
    }
    if let Some(modified) = change.modified {
        times = times.set_modified(SystemTime::from(modified));
    }
    OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        // Windows opens a directory only with this flag.
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?
        .set_times(times)
}

#[expect(unsafe_code, reason = "std has no API for the information of a volume")]
pub(super) fn volume_info(root: &Path) -> io::Result<VolumeInfo> {
    /// These flags tell about the filesystem (`winnt.h`).
    const FLAGS: [(u32, VolumeFeatures); 7] = [
        (0x0040_0000, VolumeFeatures::HARD_LINKS),
        (0x0000_0080, VolumeFeatures::SYMLINKS),
        (0x0004_0000, VolumeFeatures::NAMED_STREAMS),
        (0x0000_0008, VolumeFeatures::SECURITY_DESCRIPTORS),
        (0x0000_0040, VolumeFeatures::SPARSE_FILES),
        (0x0000_0010, VolumeFeatures::COMPRESSION),
        (0x0002_0000, VolumeFeatures::ENCRYPTION),
    ];
    let volume = volume_path(root)?;
    let mut label = [0_u16; 261];
    let (mut name_length, mut flags) = (0, 0);
    // SAFETY: The path of the volume ends with a NUL. The buffer has 261 units, and the
    // pointers that are null are optional.
    check(unsafe {
        GetVolumeInformationW(
            volume.as_ptr(),
            label.as_mut_ptr(),
            261,
            ptr::null_mut(),
            &raw mut name_length,
            &raw mut flags,
            ptr::null_mut(),
            0,
        )
    })?;
    let end = label.iter().position(|unit| *unit == 0).unwrap_or(0);
    let mut info = VolumeInfo {
        label: Detail::Known(String::from_utf16_lossy(&label[..end])),
        name_limit: Detail::Known(NameLimit {
            length: name_length,
            unit: NameUnit::Utf16,
        }),
        case_rule: Detail::Known(CaseRule::Insensitive),
        attribute_names: Detail::Known(AttributeNames::Plain),
        missing: VolumeFeatures::OWNERS
            | VolumeFeatures::POSIX_ACLS
            | VolumeFeatures::SPECIAL_FILES,
        ..VolumeInfo::default()
    };
    for (flag, feature) in FLAGS {
        if flags & flag != 0 {
            info.features |= feature;
        } else {
            info.missing |= feature;
        }
    }
    // Only NTFS and its successor have streams, and both store the time of the system.
    if info.features.contains(VolumeFeatures::NAMED_STREAMS)
        && let (Detail::Known(first), Detail::Known(last)) = (file_time(1), file_time(i64::MAX))
    {
        let rule = Detail::Known(TimeRule {
            resolution: 100,
            first,
            last,
        });
        info.created = rule;
        info.modified = rule;
        info.accessed = rule;
        info.changed = rule;
    }
    Ok(info)
}

/// Windows gives a new file the rights of its directory.
pub(super) fn restrict(_options: &mut OpenOptions, _details: &DetailChange) {}

pub(super) fn create(path: &Path, kind: &NewKind<'_>, _details: &DetailChange) -> io::Result<()> {
    match kind {
        NewKind::Directory => fs::create_dir(path),
        NewKind::Symlink { target, is_dir } => {
            let target = str::from_utf8(target).map_err(|_| io::ErrorKind::InvalidInput)?;
            if *is_dir {
                std::os::windows::fs::symlink_dir(target, path)
            } else {
                std::os::windows::fs::symlink_file(target, path)
            }
        }
        NewKind::File => Err(io::ErrorKind::InvalidInput.into()),
        NewKind::Pipe | NewKind::Socket | NewKind::CharDevice(_) | NewKind::BlockDevice(_) => {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

/// Gives a file another name.
pub(super) fn link(existing: &HostRef<'_>, path: &Path) -> io::Result<()> {
    fs::hard_link(path_of(existing)?, path)
}
