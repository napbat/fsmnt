//! The facts of a file record, extended attributes, streams, security and the volume.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::ControlFlow;

use fs_ntfs::structured_values::{NtfsEa, NtfsFileAttributeFlags, NtfsFileName, NtfsReparseTag};
use fs_ntfs::{
    KnownNtfsFileRecordNumber, Ntfs, NtfsAttributeItem, NtfsAttributeType, NtfsError, NtfsFile,
    NtfsFileNamespace, NtfsTime, ntfs_secure_lookup,
};
use fsmnt_parser_core::io::{Read, Seek};
use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_parser_core::memory::{OutOfMemory, try_string, try_zeroed};
use fsmnt_vfs::{
    AttributeNames, CaseRule, Detail, DetailMask, DeviceNumber, FileKind, FsDetails, FsMetadata,
    NameLimit, NameUnit, StreamEntry, TimeRule, VolumeFeatures, VolumeInfo,
};

use super::{link, ntfs_time_to_datetime, readable};

/// The bytes before the descriptor in an entry of `$Secure`.
const SDS_HEADER_SIZE: usize = 20;
/// The longest security descriptor. The size of an access list has 16 bits.
const MAX_DESCRIPTOR: u64 = 256 * 1024;

/// Converts UTF-16 to a text. Each damaged code unit becomes U+FFFD.
fn text(units: impl Iterator<Item = u16>) -> Result<String, OutOfMemory> {
    let characters = char::decode_utf16(units);
    try_string(characters.map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER)))
}

/// Calls `visit` with each attribute of the file that has this type, until it breaks.
fn for_each_of<R: Read + Seek>(
    file: &NtfsFile<'_>,
    reader: &mut R,
    wanted: NtfsAttributeType,
    mut visit: impl FnMut(&NtfsAttributeItem<'_, '_>, &mut R) -> Result<ControlFlow<()>, NtfsError>,
) -> Result<(), NtfsError> {
    let mut attributes = file.attributes();
    while let Some(item) = attributes.try_next(reader)? {
        // A type that this library does not know is no error.
        if item.to_attribute()?.ty().is_ok_and(|found| found == wanted)
            && visit(&item, reader)?.is_break()
        {
            break;
        }
    }
    Ok(())
}

pub(super) fn metadata<R: Read + Seek>(
    file: &NtfsFile<'_>,
    reader: &mut R,
) -> Result<FsMetadata, NtfsError> {
    let is_dir = file.is_directory();
    let info = file.info()?;
    let flags = info.file_attributes();
    // A damaged reparse point is no link.
    let is_symlink = flags.contains(NtfsFileAttributeFlags::REPARSE_POINT)
        && match file.reparse_point(reader) {
            Some(point) => readable(point)?.is_some_and(|point| link::is_link(point.tag())),
            None => false,
        };
    let mut metadata = FsMetadata {
        size: 0,
        allocated: None,
        is_dir,
        is_symlink,
        created: ntfs_time_to_datetime(info.creation_time()),
        modified: ntfs_time_to_datetime(info.modification_time()),
        accessed: ntfs_time_to_datetime(info.access_time()),
        readonly: flags.contains(NtfsFileAttributeFlags::READ_ONLY),
        hidden: flags.contains(NtfsFileAttributeFlags::HIDDEN),
        system: flags.contains(NtfsFileAttributeFlags::SYSTEM),
    };
    if !is_dir
        && let Some(data) = file.data(reader, "")
        && let Some(data) = readable(data)?
        && let Some(attribute) = readable(data.to_attribute())?
    {
        metadata.size = attribute.value_length();
    }
    Ok(metadata)
}

/// Returns the type of a special file or a link with this tag.
pub(super) fn kind_of_tag(tag: u32) -> Option<FileKind> {
    match NtfsReparseTag::from_u32(tag) {
        NtfsReparseTag::LxFifo => Some(FileKind::Pipe),
        NtfsReparseTag::LxChr => Some(FileKind::CharDevice),
        NtfsReparseTag::LxBlk => Some(FileKind::BlockDevice),
        NtfsReparseTag::AfUnix => Some(FileKind::Socket),
        _ if link::is_link(tag) => Some(FileKind::Symlink),
        _ => None,
    }
}

/// Returns the type of a file that is not regular, or `None`.
fn tagged_kind<R: Read + Seek>(
    file: &NtfsFile<'_>,
    reader: &mut R,
) -> Result<Option<FileKind>, NtfsError> {
    let flags = file.info()?.file_attributes();
    if !flags.contains(NtfsFileAttributeFlags::REPARSE_POINT) {
        return Ok(None);
    }
    let Some(point) = file
        .reparse_point(reader)
        .map(readable)
        .transpose()?
        .flatten()
    else {
        return Ok(None);
    };
    Ok(kind_of_tag(point.tag()))
}

/// Returns whether the file is a pipe, a socket or a device of WSL.
pub(super) fn is_special<R: Read + Seek>(
    file: &NtfsFile<'_>,
    reader: &mut R,
) -> Result<bool, NtfsError> {
    Ok(tagged_kind(file, reader)?.is_some_and(FileKind::is_special))
}

/// Counts the names of a file, as Windows does: a short name belongs to its long one.
fn link_count<R: Read + Seek>(file: &NtfsFile<'_>, reader: &mut R) -> Result<u64, NtfsError> {
    let mut count = 0;
    for_each_of(file, reader, NtfsAttributeType::FileName, |item, reader| {
        let name: NtfsFileName = item.to_attribute()?.structured_value(reader)?;
        count += u64::from(name.namespace() != NtfsFileNamespace::Dos);
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(count)
}

pub(super) fn of<R: Read + Seek>(
    file: &NtfsFile<'_>,
    reader: &mut R,
    want: DetailMask,
) -> Result<FsDetails, NtfsError> {
    let mut details = FsDetails::default();
    details.file_id = Detail::Known(file.file_record_number());
    let changed = ntfs_time_to_datetime(file.info()?.mft_record_modification_time());
    details.changed = changed.map_or(Detail::Absent, Detail::Known);
    let plain = if file.is_directory() {
        FileKind::Directory
    } else {
        FileKind::File
    };
    details.kind = Detail::Known(tagged_kind(file, reader)?.unwrap_or(plain));
    if want.contains(DetailMask::LINKS) {
        details.links = Detail::Known(link_count(file, reader)?);
    }
    if want.intersects(DetailMask::MODE | DetailMask::OWNER | DetailMask::DEVICE) {
        add_wsl_facts(&mut details, file, reader)?;
    }
    Ok(details)
}

/// Reads the owner, the rights and the device that WSL stores as extended attributes. Other
/// files have none.
fn add_wsl_facts<R: Read + Seek>(
    details: &mut FsDetails,
    file: &NtfsFile<'_>,
    reader: &mut R,
) -> Result<(), NtfsError> {
    details.mode = Detail::Absent;
    details.uid = Detail::Absent;
    details.gid = Detail::Absent;
    details.device = Detail::Absent;
    for_each_ea(file, reader, |name, value| {
        let number = |index: usize| {
            let (numbers, _) = value.as_chunks::<4>();
            numbers.get(index).map(|bytes| u32::from_le_bytes(*bytes))
        };
        let Some(first) = number(0) else {
            return ControlFlow::Continue(());
        };
        match name {
            b"$LXUID" => details.uid = Detail::Known(first),
            b"$LXGID" => details.gid = Detail::Known(first),
            b"$LXMOD" => {
                let [low, high, ..] = first.to_le_bytes();
                details.mode = Detail::Known(u16::from_le_bytes([low, high]) & 0o7777);
            }
            b"$LXDEV" => {
                if let Some(minor) = number(1) {
                    details.device = Detail::Known(DeviceNumber {
                        major: first,
                        minor,
                    });
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    })
}

/// Calls `visit` with the name and the value of each extended attribute, until it breaks.
pub(super) fn for_each_ea<R: Read + Seek>(
    file: &NtfsFile<'_>,
    reader: &mut R,
    mut visit: impl FnMut(&[u8], &[u8]) -> ControlFlow<()>,
) -> Result<(), NtfsError> {
    for_each_of(file, reader, NtfsAttributeType::EA, |item, reader| {
        let list: NtfsEa = item.to_attribute()?.structured_value(reader)?;
        for entry in list.entries() {
            let entry = entry?;
            if visit(entry.name(), entry.value()).is_break() {
                return Ok(ControlFlow::Break(()));
            }
        }
        Ok(ControlFlow::Continue(()))
    })
}

pub(super) fn list_streams<R: Read + Seek>(
    file: &NtfsFile<'_>,
    reader: &mut R,
    visit: &mut dyn FnMut(&StreamEntry<'_>) -> ControlFlow<()>,
) -> Result<(), NtfsError> {
    for_each_of(file, reader, NtfsAttributeType::Data, |item, _| {
        let data = item.to_attribute()?;
        let name = data.name()?;
        if name.is_empty() {
            return Ok(ControlFlow::Continue(()));
        }
        let name = text(name.u16_iter())?;
        Ok(visit(&StreamEntry::new(&name, data.value_length())))
    })
}

/// Reads the descriptor from `$Secure`. A file of an old volume has its own.
pub(super) fn security_descriptor<R: Read + Seek>(
    ntfs: &Ntfs,
    file: &NtfsFile<'_>,
    reader: &mut R,
) -> Result<Option<Vec<u8>>, NtfsError> {
    if let Some(id) = file.info()?.security_id().filter(|id| *id != 0) {
        let secure = ntfs.file(reader, KnownNtfsFileRecordNumber::Secure.as_u64())?;
        let mut entry = Vec::new();
        ntfs_secure_lookup(&secure, reader, id, &mut entry)?;
        entry.drain(..SDS_HEADER_SIZE);
        return Ok(Some(entry));
    }
    let mut descriptor = None;
    for_each_of(
        file,
        reader,
        NtfsAttributeType::SecurityDescriptor,
        |item, reader| {
            let attribute = item.to_attribute()?;
            let value = attribute.value(reader)?.into_owned(reader)?;
            if value.len() > MAX_DESCRIPTOR {
                return Err(NtfsError::InvalidSecurityDescriptor {
                    position: attribute.position(),
                    reason: "it is too long",
                });
            }
            let mut bytes = try_zeroed(usize::try_from(value.len()).unwrap_or_default())?;
            let mut filled = 0;
            while filled < bytes.len() {
                match value.read_at(reader, filled as u64, &mut bytes[filled..])? {
                    0 => break,
                    count => filled += count,
                }
            }
            bytes.truncate(filled);
            descriptor = Some(bytes);
            Ok(ControlFlow::Break(()))
        },
    )?;
    Ok(descriptor)
}

pub(super) fn volume<R: Read + Seek>(ntfs: &Ntfs, reader: &mut R) -> Result<VolumeInfo, NtfsError> {
    let mut info = VolumeInfo::default();
    let label = match ntfs.volume_name(reader).transpose()? {
        Some(label) => text(label.name().u16_iter())?,
        None => String::new(),
    };
    info.label = Detail::Known(label);
    info.name_limit = Detail::Known(NameLimit {
        length: 255,
        unit: NameUnit::Utf16,
    });
    info.case_rule = Detail::Known(CaseRule::Insensitive);
    info.attribute_names = Detail::Known(AttributeNames::Plain);
    // Windows takes the time as a number with a sign, and zero means that there is none.
    let times = Detail::Known(TimeRule {
        resolution: 100,
        first: NtfsTime::from(1).into(),
        last: NtfsTime::from(i64::MAX.cast_unsigned()).into(),
    });
    info.created = times;
    info.modified = times;
    info.accessed = times;
    info.changed = times;
    info.features = VolumeFeatures::HARD_LINKS
        | VolumeFeatures::SYMLINKS
        | VolumeFeatures::SPECIAL_FILES
        | VolumeFeatures::EXTENDED_ATTRIBUTES
        | VolumeFeatures::NAMED_STREAMS
        | VolumeFeatures::SECURITY_DESCRIPTORS
        | VolumeFeatures::SPARSE_FILES
        | VolumeFeatures::COMPRESSION
        | VolumeFeatures::UNIQUE_FILE_IDS;
    info.missing = VolumeFeatures::OWNERS | VolumeFeatures::POSIX_ACLS;
    Ok(info)
}
