//! Conversions between the filesystem interface and Windows.

use dokan::{FileAttributes, FileInfo, FileTimeOperation, FileTimes, OperationResult};
use fsmnt_core::{FsMetadata, MetadataChange, from_system_time, to_system_time};
use widestring::U16CStr;

use super::status::INVALID_TIME;

/// Converts a Dokan wide-string path (`\foo\bar`) to the internal
/// forward-slash representation (`foo/bar`) expected by
/// [`TargetFilesystem`](fsmnt_core::TargetFilesystem).
pub(super) fn to_internal_path(name: &U16CStr) -> Box<str> {
    let units = name.as_slice();
    let relative = units
        .iter()
        .copied()
        .skip_while(|unit| *unit == u16::from(b'\\'));
    let mut path = String::with_capacity(units.len());
    for decoded in char::decode_utf16(relative) {
        let character = decoded.unwrap_or(char::REPLACEMENT_CHARACTER);
        path.push(if character == '\\' { '/' } else { character });
    }
    path.into_boxed_str()
}

/// Translates [`FsMetadata`] flags into Win32 `FILE_ATTRIBUTE_*` bits.
fn meta_to_attributes(m: &FsMetadata, writable: bool) -> FileAttributes {
    if writable {
        writable_attributes(m)
    } else {
        read_only_attributes(m)
    }
}

/// The attributes on a read-only volume.
///
/// `FILE_ATTRIBUTE_READONLY` is always set because the volume is mounted
/// write-protected.
///
/// `FILE_ATTRIBUTE_SYSTEM` is intentionally **not** reported even when the
/// on-disk attribute is set.  Explorer hides `HIDDEN | SYSTEM` files unless
/// the user disables "Hide protected operating system files", which defeats
/// the purpose of a mount where everything should be visible.  The `system`
/// flag is still recorded in [`FsMetadata`] for programmatic access.
fn read_only_attributes(m: &FsMetadata) -> FileAttributes {
    let mut attrs = FileAttributes::READ_ONLY;
    attrs.set(FileAttributes::DIRECTORY, m.is_dir);
    attrs.set(FileAttributes::HIDDEN, m.hidden);
    attrs
}

/// The attributes on a writable volume.
///
/// These are exact, because a program can read them and write them back.
fn writable_attributes(m: &FsMetadata) -> FileAttributes {
    let mut attrs = FileAttributes::empty();
    attrs.set(FileAttributes::DIRECTORY, m.is_dir);
    attrs.set(FileAttributes::HIDDEN, m.hidden);
    attrs.set(FileAttributes::SYSTEM, m.system);
    attrs.set(FileAttributes::READ_ONLY, m.readonly);
    attrs
}

/// Builds a Dokan [`FileInfo`] from [`FsMetadata`].
pub(super) fn meta_to_file_info(m: &FsMetadata, writable: bool) -> FileInfo {
    FileInfo {
        attributes: meta_to_attributes(m, writable),
        times: FileTimes {
            creation: to_system_time(m.created),
            last_access: to_system_time(m.accessed),
            last_write: to_system_time(m.modified),
        },
        size: m.size,
        ..FileInfo::default()
    }
}

/// Returns what `attributes` changes on an object with the metadata `current`.
///
/// Attributes that the filesystem interface does not know are ignored.
pub(super) fn attribute_change(attributes: FileAttributes, current: &FsMetadata) -> MetadataChange {
    let changed = |flag, current| {
        let new = attributes.contains(flag);
        (new != current).then_some(new)
    };
    MetadataChange {
        readonly: changed(FileAttributes::READ_ONLY, current.readonly),
        hidden: changed(FileAttributes::HIDDEN, current.hidden),
        system: changed(FileAttributes::SYSTEM, current.system),
        ..MetadataChange::default()
    }
}

/// Returns the change for the three times of a `SetFileTime` request.
pub(super) fn time_change(times: &FileTimes<FileTimeOperation>) -> OperationResult<MetadataChange> {
    // The operations without a time control the automatic updates of the handle.
    // The filesystem decides about those.
    let convert = |operation: FileTimeOperation| {
        let time = operation.new_time();
        time.map(|time| from_system_time(time).ok_or(INVALID_TIME))
            .transpose()
    };
    Ok(MetadataChange {
        created: convert(times.creation)?,
        accessed: convert(times.last_access)?,
        modified: convert(times.last_write)?,
        ..MetadataChange::default()
    })
}

#[cfg(test)]
mod tests;
