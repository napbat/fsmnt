//! The APFS adapter over a source that can change.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::ControlFlow;

use chrono::{DateTime, Utc};
use fs_apfs::{
    Apfs, ApfsAttributeChange, ApfsError, ApfsHandle, ApfsNewKind, ApfsNewObject, ApfsObject,
    ApfsTimes, ApfsWriter, Inode, NameComparison, Xattr,
};
use fsmnt_driver_api::{Clock, FilesystemOpenOptions, OpenError};
use fsmnt_parser_core::io::{ReadCursor, WriteAt, read_growing};
use fsmnt_parser_core::memory::{try_push, try_to_string};
use fsmnt_vfs::{
    AttributeEntry, AttributeWrite, DetailChange, DetailMask, FileRef, FsDetails, FsEntry, FsError,
    FsMetadata, FsResult, MetadataChange, NewEntry, NewKind, OpenedDirectory, OpenedFile,
    OpenedTarget, TargetFilesystem, VolumeInfo, WritableFilesystem, relative_path,
};
use tracing::warn;

use super::details::{self, is_internal};
use super::{
    ApfsNode, BSD_COMPRESSED, NAME, VolumeSelector, metadata_of, readable_volume, requested_volume,
    stream_sizes,
};
use crate::adapter::{AtPath, link_flags};
use crate::identity;

/// The bits of `chmod` that [`DetailChange::mode`] can have.
const MODE: u16 = 0o7777;
/// The user and the group of files without an owner, as macOS shows them (`_unknown`).
const NOBODY: u32 = 99;

/// An APFS volume that can change its container, with many requests at the same time.
///
/// A change is durable after [`sync`](WritableFilesystem::sync), which the drop also does. A
/// stop of the system before that leaves the volume as it was at the last `sync`.
///
/// New objects belong to the user and the group 99, unless the program states others. macOS
/// shows such a file to each user as an own one.
///
/// No macOS has checked the volumes. See [`ApfsWriter`]. So an open fails unless
/// [the options accept that](FilesystemOpenOptions::with_unproven_writes).
pub struct WritableApfsFilesystem<S: WriteAt> {
    writer: ApfsWriter<S>,
    clock: Clock,
    size: u64,
    label: String,
    names: NameComparison,
    uuid: Option<String>,
    notice: Option<String>,
}

impl<S: WriteAt> fmt::Debug for WritableApfsFilesystem<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritableApfsFilesystem")
            .field("writer", &self.writer)
            .finish_non_exhaustive()
    }
}

/// Converts a time. One that the format cannot store becomes the nearest one.
fn nanoseconds(time: DateTime<Utc>) -> u64 {
    if time < DateTime::UNIX_EPOCH {
        return 0;
    }
    let seconds = time.timestamp().unsigned_abs();
    let rest = u64::from(time.timestamp_subsec_nanos());
    seconds.saturating_mul(1_000_000_000).saturating_add(rest)
}

fn times_of(change: &MetadataChange) -> ApfsTimes {
    ApfsTimes {
        created: change.created.map(nanoseconds),
        modified: change.modified.map(nanoseconds),
        accessed: change.accessed.map(nanoseconds),
    }
}

fn mode_of(change: &DetailChange) -> FsResult<Option<u16>> {
    match change.mode {
        Some(mode) if mode & !MODE != 0 => Err(FsError::InvalidArgument),
        mode => Ok(mode),
    }
}

fn utf8(name: &[u8]) -> FsResult<&str> {
    core::str::from_utf8(name).map_err(|_| FsError::InvalidArgument)
}

fn object(file: FileRef<'_>) -> FsResult<ApfsObject<'_>> {
    Ok(match file {
        FileRef::Path(path) => ApfsObject::Path(relative_path(path)),
        FileRef::File(file) => ApfsObject::Handle(file.context()?),
        FileRef::Directory(directory) => ApfsObject::Handle(directory.context()?),
    })
}

/// The name in the error is that of the attribute, and not one in the path.
fn attribute_error(error: ApfsError, path: &str) -> FsError {
    match error {
        ApfsError::InvalidName => FsError::InvalidArgument,
        error => Err::<(), _>(error).at(path).unwrap_err(),
    }
}

impl<S: WriteAt> WritableApfsFilesystem<S> {
    /// Open the volume of a container that the root of `options` names, with their clock and
    /// their locks. If they permit a repair, a container that was not closed also opens,
    /// with the state of its last checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`OpenError::UnprovenWrites`] if the options do not accept such changes, and
    /// another error if the container does not have the volume, if the volume is encrypted,
    /// or if the writer does not know something in the container.
    pub fn with_options(device: S, options: &FilesystemOpenOptions) -> FsResult<Self> {
        if !options.unproven_writes() {
            return Err(OpenError::UnprovenWrites { driver: NAME }.into());
        }
        Self::open_volume(device, &requested_volume(options.root())?, options)
    }

    fn open_volume(
        device: S,
        selector: &VolumeSelector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Self> {
        let (index, label, names, uuid, size) = {
            let mut cursor = ReadCursor::new(&device);
            let apfs = Apfs::new(&mut cursor).at("/")?;
            let (index, mut superblock) = readable_volume(&apfs, &mut cursor, selector)?;
            let folds_case = superblock.is_case_insensitive();
            let names = NameComparison {
                hashed: folds_case || superblock.is_normalization_insensitive(),
                case_insensitive: folds_case,
            };
            (
                index,
                core::mem::take(&mut superblock.name),
                names,
                identity::uuid(&superblock.vol_uuid.0).ok(),
                apfs.block_count()
                    .saturating_mul(u64::from(apfs.block_size())),
            )
        };
        let mut notice = None;
        let mut accepts_unclosed = false;
        if options.repair()
            && matches!(
                ApfsWriter::new(&device, index, false, options.locks()),
                Err(ApfsError::NotClosed)
            )
        {
            accepts_unclosed = true;
            notice = Some(try_to_string(
                "The last program did not close this APFS container. It has the state of the \
                 last checkpoint, and later changes are lost.",
            )?);
        }
        Ok(Self {
            writer: ApfsWriter::new(device, index, accepts_unclosed, options.locks()).at("/")?,
            clock: options.clock(),
            size,
            label,
            names,
            uuid,
            notice,
        })
    }

    fn now(&self) -> u64 {
        nanoseconds(self.clock.now())
    }

    fn metadata_by(&self, object: ApfsObject<'_>, path: &str) -> FsResult<FsMetadata> {
        let (_, inode) = self.writer.inode(object).at(path)?;
        Ok(metadata_of(&inode, &stream_sizes(&inode).at(path)?))
    }

    fn list(&self, object: ApfsObject<'_>, path: &str) -> FsResult<Vec<FsEntry>> {
        let mut entries = Vec::new();
        self.writer
            .visit_directory(object, |entry, inode| {
                let metadata = metadata_of(inode, &stream_sizes(inode)?);
                let entry = FsEntry {
                    name: try_to_string(&entry.name)?,
                    flags: link_flags(metadata.is_symlink),
                    file_id: Some(entry.file_id),
                    metadata,
                };
                Ok(try_push(&mut entries, entry)?)
            })
            .at(path)?;
        Ok(entries)
    }

    /// Reads the attributes that a program can see.
    fn attributes_of(&self, file: FileRef<'_>) -> FsResult<Vec<Xattr>> {
        let mut attributes = self.writer.attributes(object(file)?).at(file.path())?;
        attributes.retain(|attribute| !is_internal(attribute));
        Ok(attributes)
    }

    /// Returns whether `test` accepts the object. A missing path is `false`.
    fn is(&self, path: &str, test: impl FnOnce(&FsMetadata) -> bool) -> FsResult<bool> {
        match self.metadata(path) {
            Ok(metadata) => Ok(test(&metadata)),
            Err(FsError::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn create_file_as(&self, path: &str, new: &ApfsNewObject) -> FsResult<OpenedFile> {
        // The handle comes first, because the file must not stay when there is no memory
        // for it.
        let handle = self.writer.new_handle().at(path)?;
        let time = |nanoseconds: Option<u64>| {
            let time = i64::try_from(nanoseconds.unwrap_or(new.time)).unwrap_or(i64::MAX);
            Some(DateTime::from_timestamp_nanos(time))
        };
        let metadata = FsMetadata {
            allocated: Some(0),
            created: time(new.times.created),
            modified: time(new.times.modified),
            accessed: time(new.times.accessed),
            readonly: new.permissions & 0o222 == 0,
            ..FsMetadata::default()
        };
        let file = OpenedFile::new(path, metadata, handle)?;
        self.writer
            .create_at(file.context()?, relative_path(path), new)
            .at(path)?;
        Ok(file)
    }

    fn new_object(&self, permissions: u16) -> ApfsNewObject {
        ApfsNewObject {
            permissions,
            uid: NOBODY,
            gid: NOBODY,
            time: self.now(),
            times: ApfsTimes::default(),
        }
    }
}

impl<S: WriteAt> Drop for WritableApfsFilesystem<S> {
    fn drop(&mut self) {
        if let Err(error) = self.writer.finish() {
            warn!(%error, "could not close an APFS container; it has the state of the last checkpoint");
        }
    }
}

impl<S: WriteAt> TargetFilesystem for WritableApfsFilesystem<S> {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        let handle = self.writer.open(relative_path(path)).at(path)?;
        let (_, inode) = self.writer.inode(&handle).at(path)?;
        if inode.bsd_flags & BSD_COMPRESSED != 0 {
            return Err(FsError::Unsupported(
                "read a file that APFS compressed (decmpfs)",
            ));
        }
        let metadata = metadata_of(&inode, &stream_sizes(&inode).at(path)?);
        Ok(if metadata.is_dir {
            OpenedTarget::directory(path, metadata, handle)?
        } else {
            OpenedTarget::file(path, metadata, handle)?
        })
    }

    fn read_open_file(&self, file: &OpenedFile, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.writer
            .read(file.context()?, offset, buffer)
            .at(file.path())
    }

    fn load_open_directory(&self, directory: &OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        self.list(object(directory.into())?, directory.path())
    }

    fn details(&self, file: FileRef<'_>, want: DetailMask) -> FsResult<FsDetails> {
        let path = file.path();
        let (obj_id, inode): (u64, Inode) = self.writer.inode(object(file)?).at(path)?;
        details::of(&ApfsNode { obj_id, inode }, want).at(path)
    }

    fn list_attributes(
        &self,
        file: FileRef<'_>,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        for attribute in self.attributes_of(file)? {
            let entry = AttributeEntry {
                name: attribute.name.as_bytes(),
                size: attribute.len(),
            };
            if visit(&entry).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn read_attribute(
        &self,
        file: FileRef<'_>,
        name: &[u8],
        offset: u64,
        buffer: &mut [u8],
    ) -> FsResult<Option<usize>> {
        let Ok(name) = core::str::from_utf8(name) else {
            return Ok(None);
        };
        // The prefix of the attributes that the filesystem has for itself.
        if name.starts_with("com.apple.fs.") {
            return Ok(None);
        }
        self.writer
            .read_attribute(object(file)?, name, offset, buffer)
            .at(file.path())
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        Ok(details::volume(&self.label, self.names)?)
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        let file = self.open(path)?.into_file()?;
        let length = usize::try_from(file.metadata().size).map_err(|_| FsError::OutOfMemory)?;
        let mut content = Vec::new();
        read_growing(
            &mut content,
            length,
            || FsError::OutOfMemory,
            |offset, buffer| self.read_open_file(&file, offset, buffer),
        )?;
        Ok(content)
    }

    fn read_at(&self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let file = self.open(path)?.into_file()?;
        self.read_open_file(&file, offset, buffer)
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        self.is(path, |_| true)
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        self.is(path, |metadata| metadata.is_dir)
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        self.is(path, |metadata| !metadata.is_dir)
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        self.metadata_by(ApfsObject::Path(relative_path(path)), path)
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.list(ApfsObject::Path(relative_path(path)), path)
    }

    fn read_link(&self, path: &str) -> FsResult<Vec<u8>> {
        self.writer.read_link(relative_path(path)).at(path)
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.size)
    }

    /// The space that files can have. All volumes of the container share it.
    /// A volume has no links to directories.
    fn directory_places(&self) -> Option<usize> {
        Some(1)
    }

    fn free_space(&self) -> Option<u64> {
        Some(self.writer.free_blocks() * u64::from(self.writer.block_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        try_to_string(self.uuid.as_deref()?).ok()
    }

    fn notices(&self) -> Vec<String> {
        self.notice.iter().cloned().collect()
    }
}

impl<S: WriteAt> WritableFilesystem for WritableApfsFilesystem<S> {
    fn open_writable(&self, path: &str) -> FsResult<OpenedFile> {
        let file = self.open(path)?.into_file()?;
        if file.metadata().is_symlink {
            return Err(FsError::with_path(FsError::NotAFile, path));
        }
        if file.metadata().readonly {
            return Err(FsError::with_path(FsError::PermissionDenied, path));
        }
        Ok(file)
    }

    fn create_file(&self, path: &str) -> FsResult<OpenedFile> {
        self.create_file_as(path, &self.new_object(0o644))
    }

    fn write_open_file(&self, file: &OpenedFile, offset: u64, data: &[u8]) -> FsResult<usize> {
        self.writer
            .write(file.context()?, offset, data, self.now())
            .at(file.path())
    }

    /// After an error, the changes stay in memory for the next call.
    fn sync(&self) -> FsResult<()> {
        self.writer.flush().at("/")
    }

    /// A checkpoint has all files, so this stores the other ones too.
    fn sync_open_file(&self, file: &OpenedFile) -> FsResult<()> {
        file.context::<ApfsHandle>()?;
        self.writer.flush().at(file.path())
    }

    fn set_file_size(&self, path: &str, size: u64) -> FsResult<()> {
        let file = self.open_writable(path)?;
        self.set_open_file_size(&file, size)
    }

    fn set_open_file_size(&self, file: &OpenedFile, size: u64) -> FsResult<()> {
        self.writer
            .set_size(file.context()?, size, self.now())
            .at(file.path())
    }

    fn set_metadata(&self, path: &str, change: &MetadataChange) -> FsResult<()> {
        let change = ApfsAttributeChange {
            read_only: change.readonly,
            times: times_of(change),
            ..ApfsAttributeChange::default()
        };
        self.writer
            .set_attributes(relative_path(path), &change, self.now())
            .at(path)
    }

    fn set_details(&self, file: FileRef<'_>, change: &DetailChange) -> FsResult<()> {
        let change = ApfsAttributeChange {
            permissions: mode_of(change)?,
            uid: change.uid,
            gid: change.gid,
            ..ApfsAttributeChange::default()
        };
        self.writer
            .set_attributes(object(file)?, &change, self.now())
            .at(file.path())
    }

    fn create_directory(&self, path: &str) -> FsResult<()> {
        self.writer
            .create(
                relative_path(path),
                ApfsNewKind::Directory,
                &self.new_object(0o755),
            )
            .at(path)
    }

    fn create_entry(&self, path: &str, new: &NewEntry<'_>) -> FsResult<Option<OpenedFile>> {
        let is_windows_only = [new.metadata.hidden, new.metadata.system].contains(&Some(true));
        if is_windows_only || new.security.is_some() {
            return Err(FsError::Unsupported("store the attributes of Windows"));
        }
        let default = match new.kind {
            NewKind::File => 0o644,
            NewKind::Symlink { .. } => 0o777,
            _ => 0o755,
        };
        let mut permissions = mode_of(&new.details)?.unwrap_or(default);
        if new.metadata.readonly == Some(true) {
            permissions &= !0o222;
        }
        let object = ApfsNewObject {
            uid: new.details.uid.unwrap_or(NOBODY),
            gid: new.details.gid.unwrap_or(NOBODY),
            times: times_of(&new.metadata),
            ..self.new_object(permissions)
        };
        let kind = match new.kind {
            NewKind::File => return self.create_file_as(path, &object).map(Some),
            NewKind::Directory => ApfsNewKind::Directory,
            NewKind::Symlink { target, .. } => ApfsNewKind::SymbolicLink(target),
            NewKind::Pipe => ApfsNewKind::Pipe,
            NewKind::Socket => ApfsNewKind::Socket,
            NewKind::CharDevice(number) => ApfsNewKind::CharDevice(number.major, number.minor),
            NewKind::BlockDevice(number) => ApfsNewKind::BlockDevice(number.major, number.minor),
            _ => return Err(FsError::Unsupported("create a special file")),
        };
        self.writer
            .create(relative_path(path), kind, &object)
            .at(path)?;
        Ok(None)
    }

    fn set_attribute(
        &self,
        file: FileRef<'_>,
        name: &[u8],
        value: &[u8],
        write: AttributeWrite,
    ) -> FsResult<bool> {
        let is_allowed = |exists: bool| match write {
            AttributeWrite::CreateOrReplace => true,
            AttributeWrite::Create => !exists,
            AttributeWrite::Replace => exists,
        };
        let existed = self
            .writer
            .set_attribute(
                object(file)?,
                utf8(name)?,
                Some(value),
                is_allowed,
                self.now(),
            )
            .map_err(|error| attribute_error(error, file.path()))?;
        Ok(is_allowed(existed))
    }

    fn remove_attribute(&self, file: FileRef<'_>, name: &[u8]) -> FsResult<bool> {
        self.writer
            .set_attribute(object(file)?, utf8(name)?, None, |_| true, self.now())
            .map_err(|error| attribute_error(error, file.path()))
    }

    fn create_link(&self, existing: FileRef<'_>, path: &str) -> FsResult<()> {
        self.writer
            .create_link(object(existing)?, relative_path(path), self.now())
            .at(path)
    }

    fn remove_file(&self, path: &str) -> FsResult<()> {
        self.writer
            .remove_file(relative_path(path), self.now())
            .at(path)
    }

    fn remove_directory(&self, path: &str) -> FsResult<()> {
        self.writer
            .remove_directory(relative_path(path), self.now())
            .at(path)
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        self.writer
            .rename(relative_path(from), relative_path(to), replace, self.now())
            .at(from)
            .map_err(|error| {
                // These say something about the new path.
                let kind: fn(String) -> FsError = match error {
                    FsError::AlreadyExists(_) => FsError::AlreadyExists,
                    FsError::DirectoryNotEmpty(_) => FsError::DirectoryNotEmpty,
                    FsError::InvalidPath(_) => FsError::InvalidPath,
                    error => return error,
                };
                FsError::with_path(kind, to)
            })
    }
}
