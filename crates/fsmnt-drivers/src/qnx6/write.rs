//! The QNX6 adapter over a source that can change.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chrono::{DateTime, Utc};
use fs_qnx6::{
    Qnx6, Qnx6AttributeChange, Qnx6Handle, Qnx6NewObject, Qnx6Object, Qnx6Times, Qnx6Writer,
};
use fsmnt_driver_api::{Clock, FilesystemOpenOptions};
use fsmnt_parser_core::io::{WriteAt, read_growing};
use fsmnt_parser_core::memory::{try_format, try_push, try_to_string, try_to_vec};
use fsmnt_vfs::{
    DetailChange, DetailMask, FileRef, FsDetails, FsEntry, FsError, FsMetadata, FsResult,
    MetadataChange, NewEntry, NewKind, OpenedDirectory, OpenedFile, OpenedTarget, TargetFilesystem,
    VolumeInfo, WritableFilesystem, relative_path,
};
use tracing::warn;

use super::{details, entry_flags, metadata_of, timestamp};
use crate::adapter::{AtPath, string_from_bytes};
use crate::identity;

/// The bits of `chmod` that [`DetailChange::mode`] can have.
const MODE: u16 = 0o7777;

/// A QNX6 volume that can change its source, with many requests at the same time.
///
/// A change is durable after [`sync`](WritableFilesystem::sync), which the drop also does. A
/// stop of the system before that leaves the volume as it was at the last `sync`.
///
/// New objects belong to the user and the group 0, unless the program states others.
///
/// No QNX system has checked the volumes. See [`Qnx6Writer`].
pub struct WritableQnx6Filesystem<S: WriteAt> {
    writer: Qnx6Writer<S>,
    clock: Clock,
    size: Option<u64>,
    uuid: Option<String>,
    notice: Option<String>,
}

impl<S: WriteAt> fmt::Debug for WritableQnx6Filesystem<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritableQnx6Filesystem")
            .field("writer", &self.writer)
            .finish_non_exhaustive()
    }
}

/// Converts a time. One that the format cannot store becomes the nearest one.
fn seconds(time: DateTime<Utc>) -> u32 {
    let seconds = time.timestamp().max(0);
    u32::try_from(seconds).unwrap_or(u32::MAX)
}

fn times_of(change: &MetadataChange) -> Qnx6Times {
    Qnx6Times {
        created: change.created.map(seconds),
        modified: change.modified.map(seconds),
        accessed: change.accessed.map(seconds),
    }
}

fn mode_of(change: &DetailChange) -> FsResult<Option<u16>> {
    match change.mode {
        Some(mode) if mode & !MODE != 0 => Err(FsError::InvalidArgument),
        mode => Ok(mode),
    }
}

fn bytes(path: &str) -> &[u8] {
    relative_path(path).as_bytes()
}

fn object(file: FileRef<'_>) -> FsResult<Qnx6Object<'_>> {
    Ok(match file {
        FileRef::Path(path) => Qnx6Object::Path(bytes(path)),
        FileRef::File(file) => Qnx6Object::Handle(file.context()?),
        FileRef::Directory(directory) => Qnx6Object::Handle(directory.context()?),
    })
}

impl<S: WriteAt> WritableQnx6Filesystem<S> {
    /// Open a volume from `device` (offset 0 = start of the volume), with the
    /// default options.
    ///
    /// # Errors
    ///
    /// Returns an error if the volume does not have the format, if one of its superblocks
    /// is damaged, or if the writer does not know its layout.
    pub fn new(device: S) -> FsResult<Self> {
        Self::with_options(device, &FilesystemOpenOptions::new())
    }

    /// Open a volume with the clock and the locks of `options`. If they permit a repair,
    /// this replaces a damaged superblock first.
    ///
    /// # Errors
    ///
    /// See [`new`](Self::new).
    pub fn with_options(device: S, options: &FilesystemOpenOptions) -> FsResult<Self> {
        let mut notice = None;
        if options.repair()
            && let Some(copy) = Qnx6Writer::repair_superblock(&device).at("/")?
        {
            notice = Some(try_format(format_args!(
                "The {copy:?} superblock of this QNX6 volume was damaged, and the other one \
                 replaced it. The last changes can be lost, so look at the files."
            ))?);
        }
        let (size, uuid) = {
            let volume = Qnx6::new(&device).at("/")?;
            let superblock = volume.superblock();
            (
                superblock.volume_size().ok(),
                identity::uuid(superblock.volume_id()).ok(),
            )
        };
        Ok(Self {
            writer: Qnx6Writer::new(device, options.locks()).at("/")?,
            clock: options.clock(),
            size,
            uuid,
            notice,
        })
    }

    fn now(&self) -> u32 {
        seconds(self.clock.now())
    }

    fn metadata_by(&self, object: Qnx6Object<'_>, path: &str) -> FsResult<FsMetadata> {
        let inode = self.writer.inode(object).at(path)?;
        Ok(metadata_of(&inode, self.writer.block_size()))
    }

    fn list(&self, object: Qnx6Object<'_>, path: &str) -> FsResult<Vec<FsEntry>> {
        let mut entries = Vec::new();
        let block_size = self.writer.block_size();
        self.writer
            .visit_directory(object, |name, inode| {
                let entry = FsEntry {
                    name: string_from_bytes(try_to_vec(name)?)?,
                    flags: entry_flags(inode, false),
                    file_id: Some(u64::from(inode.number())),
                    metadata: metadata_of(inode, block_size),
                };
                Ok(try_push(&mut entries, entry)?)
            })
            .at(path)?;
        Ok(entries)
    }

    /// Returns whether `test` accepts the object. A missing path is `false`.
    fn is(&self, path: &str, test: impl FnOnce(&FsMetadata) -> bool) -> FsResult<bool> {
        match self.metadata(path) {
            Ok(metadata) => Ok(test(&metadata)),
            Err(FsError::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn create_file_as(&self, path: &str, new: &Qnx6NewObject) -> FsResult<OpenedFile> {
        // The handle comes first, because the file must not stay when there is no memory
        // for it.
        let handle = self.writer.new_handle().at(path)?;
        let metadata = FsMetadata {
            allocated: Some(0),
            created: timestamp(new.times.created.unwrap_or(new.time)),
            modified: timestamp(new.times.modified.unwrap_or(new.time)),
            accessed: timestamp(new.times.accessed.unwrap_or(new.time)),
            readonly: new.permissions & 0o222 == 0,
            ..FsMetadata::default()
        };
        let file = OpenedFile::new(path, metadata, handle)?;
        self.writer
            .create_at(file.context()?, bytes(path), new)
            .at(path)?;
        Ok(file)
    }

    fn new_object(&self, permissions: u16) -> Qnx6NewObject {
        Qnx6NewObject {
            permissions,
            time: self.now(),
            ..Qnx6NewObject::default()
        }
    }
}

impl<S: WriteAt> Drop for WritableQnx6Filesystem<S> {
    fn drop(&mut self) {
        if let Err(error) = self.writer.finish() {
            warn!(%error, "could not close a QNX6 volume; it has the state of the last snapshot");
        }
    }
}

impl<S: WriteAt> TargetFilesystem for WritableQnx6Filesystem<S> {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        let handle = self.writer.open(bytes(path)).at(path)?;
        let metadata = self.metadata_by(Qnx6Object::Handle(&handle), path)?;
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

    fn details(&self, file: FileRef<'_>, _want: DetailMask) -> FsResult<FsDetails> {
        let inode = self.writer.inode(object(file)?).at(file.path())?;
        Ok(details::of(&inode))
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        Ok(details::volume())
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
        self.metadata_by(Qnx6Object::Path(bytes(path)), path)
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.list(Qnx6Object::Path(bytes(path)), path)
    }

    fn read_link(&self, path: &str) -> FsResult<Vec<u8>> {
        self.writer.read_link(bytes(path)).at(path)
    }

    fn total_size(&self) -> Option<u64> {
        self.size
    }

    /// The space that files can have. The system keeps the rest for its next snapshot.
    /// A volume has no links to directories.
    fn directory_places(&self) -> Option<usize> {
        Some(1)
    }

    fn free_space(&self) -> Option<u64> {
        Some(u64::from(self.writer.free_blocks()) * u64::from(self.writer.block_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        try_to_string(self.uuid.as_deref()?).ok()
    }

    fn notices(&self) -> Vec<String> {
        self.notice.iter().cloned().collect()
    }
}

impl<S: WriteAt> WritableFilesystem for WritableQnx6Filesystem<S> {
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

    /// A snapshot has all files, so this stores the other ones too.
    fn sync_open_file(&self, file: &OpenedFile) -> FsResult<()> {
        file.context::<Qnx6Handle>()?;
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
        let change = Qnx6AttributeChange {
            read_only: change.readonly,
            times: times_of(change),
            ..Qnx6AttributeChange::default()
        };
        self.writer
            .set_attributes(bytes(path), &change, self.now())
            .at(path)
    }

    fn set_details(&self, file: FileRef<'_>, change: &DetailChange) -> FsResult<()> {
        let change = Qnx6AttributeChange {
            permissions: mode_of(change)?,
            uid: change.uid,
            gid: change.gid,
            ..Qnx6AttributeChange::default()
        };
        self.writer
            .set_attributes(object(file)?, &change, self.now())
            .at(file.path())
    }

    fn create_directory(&self, path: &str) -> FsResult<()> {
        self.writer
            .create_directory(bytes(path), &self.new_object(0o755))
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
        let object = Qnx6NewObject {
            uid: new.details.uid.unwrap_or(0),
            gid: new.details.gid.unwrap_or(0),
            times: times_of(&new.metadata),
            ..self.new_object(permissions)
        };
        let path_bytes = bytes(path);
        match new.kind {
            NewKind::File => return self.create_file_as(path, &object).map(Some),
            NewKind::Directory => self.writer.create_directory(path_bytes, &object),
            NewKind::Symlink { target, .. } => {
                let writer = &self.writer;
                writer.create_symbolic_link(path_bytes, target, &object)
            }
            _ => return Err(FsError::Unsupported("create a special file")),
        }
        .at(path)?;
        Ok(None)
    }

    fn create_link(&self, existing: FileRef<'_>, path: &str) -> FsResult<()> {
        self.writer
            .create_link(object(existing)?, bytes(path), self.now())
            .at(path)
    }

    fn remove_file(&self, path: &str) -> FsResult<()> {
        self.writer.remove_file(bytes(path), self.now()).at(path)
    }

    fn remove_directory(&self, path: &str) -> FsResult<()> {
        self.writer
            .remove_directory(bytes(path), self.now())
            .at(path)
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        self.writer
            .rename(bytes(from), bytes(to), replace, self.now())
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
