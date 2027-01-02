//! The ext adapter over a source that can change.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::ControlFlow;

use chrono::{DateTime, Utc};
use fs_ext::{
    Ext, ExtAttributeChange, ExtCreate, ExtDeviceId, ExtError, ExtHandle, ExtRecovery,
    ExtSpecialFile, ExtTimestamp, ExtView, ExtWriter, ExtXattrWrite,
};
use fsmnt_driver_api::{
    Clock, FilesystemOpenOptions, reject_unsupported_recovery, reject_unsupported_root,
};
use fsmnt_parser_core::io::{ReadCursor, WriteAt, read_growing};
use fsmnt_parser_core::memory::{
    try_box, try_format, try_lossy_string, try_push, try_to_string, try_to_vec,
};
use fsmnt_vfs::{
    AttributeEntry, AttributeWrite, Detail, DetailChange, DetailMask, DeviceNumber, FileKind,
    FileRef, FsDetails, FsEntry, FsEntryFlags, FsError, FsMetadata, FsResult, ListDetail,
    ListEntry, ListOutcome, ListPosition, MetadataChange, NewEntry, NewKind, OpenedDirectory,
    OpenedFile, OpenedTarget, TargetFilesystem, VolumeInfo, WritableFilesystem,
};
use spin::Once;
use tracing::warn;

use super::{EXT4_ROOT_INO, ExtOpenError, details, dir, fscrypt, metadata_of, ts_to_utc};
use crate::adapter::{AtPath, FormatError};
use crate::identity;
use crate::posix::copy_from;

/// The bits of `chmod` that [`DetailChange::mode`] can have.
const MODE: u16 = 0o7777;
/// The bits that permit a write.
const WRITE_BITS: u16 = 0o222;

/// An ext2, ext3 or ext4 volume that can change its source, with many requests at the
/// same time.
///
/// A change is durable after [`sync`](WritableFilesystem::sync), which the drop also
/// does. On a volume with a journal, a stop of the system before that leaves the state
/// after one of the earlier changes.
///
/// The system that uses the volume has to check the rights of its programs. New objects
/// belong to the user and the group 0, unless the program states others or the
/// directory has the set-group-ID bit.
pub struct WritableExtFilesystem<D: WriteAt> {
    device: D,
    /// On the heap, because it is large for the stack of a kernel.
    writer: Box<ExtWriter>,
    clock: Clock,
    notices: Vec<String>,
}

impl<D: WriteAt> fmt::Debug for WritableExtFilesystem<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritableExtFilesystem")
            .field("writer", &self.writer)
            .finish_non_exhaustive()
    }
}

/// The state of an open file or directory. A new file gets it before the volume has the
/// file, so that a change never fails after its end.
struct Opened(Once<ExtHandle>);

impl Opened {
    fn new(handle: ExtHandle) -> Self {
        Self(Once::initialized(handle))
    }

    fn handle(&self) -> FsResult<&ExtHandle> {
        self.0.get().ok_or(FsError::ForeignHandle)
    }
}

/// The handle of a request: the one of an open file, or a new one.
enum Found<'f> {
    Open(&'f ExtHandle),
    New(ExtHandle),
}

impl core::ops::Deref for Found<'_> {
    type Target = ExtHandle;

    fn deref(&self) -> &ExtHandle {
        match self {
            Self::Open(handle) => handle,
            Self::New(handle) => handle,
        }
    }
}

fn open_handle(file: &OpenedFile) -> FsResult<&ExtHandle> {
    file.context::<Opened>()?.handle()
}

fn timestamp(time: DateTime<Utc>) -> ExtTimestamp {
    ExtTimestamp {
        seconds: time.timestamp(),
        // A leap second has more nanoseconds than the format can store.
        nanoseconds: time.timestamp_subsec_nanos().min(999_999_999),
    }
}

fn mode_of(change: &DetailChange) -> FsResult<Option<u16>> {
    match change.mode {
        Some(mode) if mode & !MODE != 0 => Err(FsError::InvalidArgument),
        mode => Ok(mode),
    }
}

/// An entry of a listing that is no longer in the blocks of the volume.
struct Listed {
    name: String,
    flags: FsEntryFlags,
    file_id: Option<u64>,
    kind: Option<FileKind>,
    metadata: Option<FsMetadata>,
    next: ListPosition,
}

impl<D: WriteAt> WritableExtFilesystem<D> {
    /// Open a volume from `device` (offset 0 = start of the volume), with the default
    /// options.
    ///
    /// # Errors
    ///
    /// Returns an error if the volume does not have the format, if it needs a recovery, or
    /// if it has a feature that the writer would damage.
    pub fn new(device: D) -> FsResult<Self> {
        Self::with_options(device, &FilesystemOpenOptions::new())
    }

    /// Open a volume with the clock, the locks and the keys of `options`.
    ///
    /// A volume that nobody closed has changes in its journal. Only if the options permit
    /// a [repair](FilesystemOpenOptions::with_repair), this brings them to their places.
    ///
    /// # Errors
    ///
    /// Returns an [`FsError::Format`] with [`ExtOpenError::NeedsRepair`] if the volume
    /// needs a recovery and the options do not permit it. See also [`new`](Self::new).
    pub fn with_options(device: D, options: &FilesystemOpenOptions) -> FsResult<Self> {
        let writer = open_writer(&device, options)?;
        let mut volume = Self {
            device,
            writer,
            clock: options.clock(),
            notices: Vec::new(),
        };
        fscrypt::register_keys(volume.writer.ext_mut(), options.fscrypt_keys())?;
        volume.check_root()?;
        volume.add_notices()?;
        Ok(volume)
    }

    /// See the check of the same name for volumes that only read.
    fn check_root(&self) -> FsResult<()> {
        let is_directory = self.with_view(|ext, view| {
            let root = ext.inode(view, EXT4_ROOT_INO);
            root.map(|root| root.is_directory())
        });
        if !is_directory.map_err(ExtOpenError::RootUnreadable)? {
            return Err(ExtOpenError::RootNotADirectory.into());
        }
        let (root, start) = ((EXT4_ROOT_INO, "/"), ListPosition::START);
        let mut first = |_: &ListEntry<'_>| ControlFlow::Break(());
        self.with_view(|ext, view| {
            dir::list_from(ext, view, root, start, ListDetail::Names, &mut first)
        })
        .map(drop)
        .map_err(|error| ExtOpenError::RootNotListable(error).into())
    }

    fn add_notices(&mut self) -> FsResult<()> {
        if let Some(recovery) = self.writer.recovery() {
            let ExtRecovery {
                transactions,
                fast_commits,
                removed_files,
                cut_files,
            } = recovery;
            let notice = try_format(format_args!(
                "The last program did not close this ext volume. The repair wrote {transactions} \
                 transactions and {fast_commits} fast commits of the journal to their places, \
                 freed {removed_files} removed files that were still open, and cut {cut_files} \
                 files to their size."
            ))?;
            try_push(&mut self.notices, notice)?;
        }
        if self.writer.was_dirty() {
            let notice = try_to_string(
                "The last program did not close this ext volume, which has no journal. It can \
                 have errors, so check it.",
            )?;
            try_push(&mut self.notices, notice)?;
        }
        for notice in self.with_view(|ext, view| fscrypt::notices(ext, view))? {
            try_push(&mut self.notices, notice)?;
        }
        Ok(())
    }

    /// The position of one request in the source.
    fn cursor(&self) -> ReadCursor<'_, D> {
        ReadCursor::new(&self.device)
    }

    fn now(&self) -> ExtTimestamp {
        timestamp(self.clock.now())
    }

    /// Calls `read` with the state of the volume, which does not change meanwhile.
    fn with_view<R>(
        &self,
        read: impl FnOnce(&Ext, &mut ExtView<'_, '_, ReadCursor<'_, D>>) -> R,
    ) -> R {
        self.writer.with_view(&mut self.cursor(), read)
    }

    fn find<'f>(&self, file: FileRef<'f>) -> FsResult<Found<'f>> {
        let opened: &Opened = match file {
            FileRef::Path(path) => {
                let handle = self.writer.open(&mut self.cursor(), path).at(path)?;
                return Ok(Found::New(handle));
            }
            FileRef::File(file) => file.context()?,
            FileRef::Directory(directory) => directory.context()?,
        };
        opened.handle().map(Found::Open)
    }

    fn number(&self, handle: &ExtHandle, path: &str) -> FsResult<u32> {
        self.writer.inode_number(handle).at(path)
    }

    fn metadata_by(&self, handle: &ExtHandle, path: &str) -> FsResult<FsMetadata> {
        let inode = self.writer.inode(&mut self.cursor(), handle).at(path)?;
        Ok(metadata_of(&inode))
    }

    fn list(&self, handle: &ExtHandle, path: &str) -> FsResult<Vec<FsEntry>> {
        let number = self.number(handle, path)?;
        self.with_view(|ext, view| dir::list(ext, view, number, path))
    }

    /// Returns whether `test` accepts the object. A missing path is `false`.
    fn is(&self, path: &str, test: impl FnOnce(&FsMetadata) -> bool) -> FsResult<bool> {
        match self.metadata(path) {
            Ok(metadata) => Ok(test(&metadata)),
            Err(FsError::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn create_file_as(&self, path: &str, new: &ExtCreate) -> FsResult<OpenedFile> {
        let now = self.now();
        let time = |own: Option<ExtTimestamp>| ts_to_utc(own.unwrap_or(now));
        let metadata = FsMetadata {
            allocated: Some(0),
            created: self.stores_creation().then(|| time(new.created)).flatten(),
            modified: time(new.modified),
            accessed: time(new.accessed),
            readonly: new.mode & WRITE_BITS == 0,
            ..FsMetadata::default()
        };
        let file = OpenedFile::new(path, metadata, Opened(Once::new()))?;
        let handle = self
            .writer
            .create_file(&mut self.cursor(), path, new, now)
            .at(path)?;
        file.context::<Opened>()?.0.call_once(|| handle);
        Ok(file)
    }

    /// Whether the inodes have a field for the creation time.
    fn stores_creation(&self) -> bool {
        self.writer.ext().inode_size() > 128
    }

    fn change(
        &self,
        file: FileRef<'_>,
        change: impl FnOnce(u16) -> ExtAttributeChange,
    ) -> FsResult<()> {
        let path = file.path();
        let handle = self.find(file)?;
        let inode = self.writer.inode(&mut self.cursor(), &handle).at(path)?;
        self.writer
            .set_attributes(
                &mut self.cursor(),
                &handle,
                &change(inode.mode()),
                self.now(),
            )
            .at(path)
    }
}

/// Opens the writer, on the heap. This is not part of its caller, so that the stack of the
/// open does not add up with the one of the checks after it.
#[inline(never)]
fn open_writer<D: WriteAt>(
    device: &D,
    options: &FilesystemOpenOptions,
) -> FsResult<Box<ExtWriter>> {
    match ExtWriter::new(&mut ReadCursor::new(device), options.locks()) {
        Ok(writer) => Ok(try_box(writer)?),
        Err(source @ (ExtError::NeedsRecovery | ExtError::OrphanRecoveryRequired)) => {
            if !options.repair() {
                return Err(ExtOpenError::NeedsRepair(source).into());
            }
            recover(device, options)
        }
        Err(error) => Err(error.at("/")),
    }
}

/// Opens a volume after a recovery. This needs much more stack than the usual way.
#[inline(never)]
fn recover<D: WriteAt>(device: &D, options: &FilesystemOpenOptions) -> FsResult<Box<ExtWriter>> {
    let now = timestamp(options.clock().now());
    let writer = ExtWriter::recover(&mut ReadCursor::new(device), options.locks(), now);
    let writer = writer.map_err(|source| ExtOpenError::Repair { source })?;
    Ok(try_box(writer)?)
}

/// The attributes of a new object.
fn create(mode: u16) -> ExtCreate {
    ExtCreate {
        mode,
        ..ExtCreate::default()
    }
}

impl<D: WriteAt> Drop for WritableExtFilesystem<D> {
    fn drop(&mut self) {
        let now = self.now();
        let mut cursor = ReadCursor::new(&self.device);
        if let Err(error) = self.writer.finish(&mut cursor, now) {
            warn!(%error, "could not close an ext volume; it needs a recovery");
        }
    }
}

impl<D: WriteAt> TargetFilesystem for WritableExtFilesystem<D> {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        let handle = self.writer.open(&mut self.cursor(), path).at(path)?;
        let metadata = self.metadata_by(&handle, path)?;
        let opened = Opened::new(handle);
        Ok(if metadata.is_dir {
            OpenedTarget::directory(path, metadata, opened)?
        } else {
            OpenedTarget::file(path, metadata, opened)?
        })
    }

    fn read_open_file(&self, file: &OpenedFile, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.writer
            .read(&mut self.cursor(), open_handle(file)?, offset, buffer)
            .at(file.path())
    }

    fn load_open_directory(&self, directory: &OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let opened = directory.context::<Opened>()?;
        self.list(opened.handle()?, directory.path())
    }

    /// Nobody can change the volume while this reads it. So it copies some entries, and
    /// then gives them to `visit`, which can take long.
    fn list_open_directory(
        &self,
        directory: &OpenedDirectory,
        mut from: ListPosition,
        detail: ListDetail,
        visit: &mut dyn FnMut(&ListEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<ListOutcome> {
        const PART: usize = 64;

        let path = directory.path();
        let number = self.number(directory.context::<Opened>()?.handle()?, path)?;
        let mut part: Vec<Listed> = Vec::new();
        part.try_reserve_exact(PART)
            .map_err(|_| FsError::OutOfMemory)?;
        loop {
            part.clear();
            let mut failed = None;
            let mut keep = |entry: &ListEntry<'_>| {
                if part.len() == PART {
                    return ControlFlow::Break(());
                }
                let name = match try_to_string(entry.name) {
                    Ok(name) => name,
                    Err(error) => {
                        failed = Some(error);
                        return ControlFlow::Break(());
                    }
                };
                part.push(Listed {
                    name,
                    flags: entry.flags,
                    file_id: entry.file_id,
                    kind: entry.kind,
                    metadata: entry.metadata.cloned(),
                    next: entry.next,
                });
                ControlFlow::Continue(())
            };
            let outcome = self.with_view(|ext, view| {
                dir::list_from(ext, view, (number, path), from, detail, &mut keep)
            })?;
            if let Some(error) = failed {
                return Err(error.into());
            }
            for listed in &part {
                let mut entry = ListEntry::new(&listed.name, listed.next);
                entry.flags = listed.flags;
                entry.file_id = listed.file_id;
                entry.kind = listed.kind;
                entry.metadata = listed.metadata.as_ref();
                if visit(&entry).is_break() {
                    return Ok(ListOutcome::Stopped);
                }
                from = listed.next;
            }
            if matches!(outcome, ListOutcome::End) {
                return Ok(outcome);
            }
        }
    }

    fn details(&self, file: FileRef<'_>, _want: DetailMask) -> FsResult<FsDetails> {
        let handle = self.find(file)?;
        let inode = self.writer.inode(&mut self.cursor(), &handle);
        Ok(details::of(&inode.at(file.path())?))
    }

    /// `visit` runs after the read, so that changes do not wait for it.
    fn list_attributes(
        &self,
        file: FileRef<'_>,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        let path = file.path();
        let number = self.number(&*self.find(file)?, path)?;
        let mut found: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut result = Ok(());
        let mut keep = |entry: &AttributeEntry<'_>| {
            result =
                try_to_vec(entry.name).and_then(|name| try_push(&mut found, (name, entry.size)));
            match result {
                Ok(()) => ControlFlow::Continue(()),
                Err(_) => ControlFlow::Break(()),
            }
        };
        self.with_view(|ext, view| details::list_xattrs(ext, view, number, path, &mut keep))?;
        result?;
        for (name, size) in &found {
            let entry = AttributeEntry { name, size: *size };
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
        let path = file.path();
        let number = self.number(&*self.find(file)?, path)?;
        let value = self.with_view(|ext, view| details::xattr(ext, view, number, name));
        Ok(value
            .at(path)?
            .map(|value| copy_from(&value, offset, buffer)))
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        let mut info = details::volume(self.writer.ext())?;
        let label = self.writer.label();
        let length = label.iter().position(|&byte| byte == 0);
        let label = &label[..length.unwrap_or(label.len())];
        info.label = Detail::Known(try_lossy_string(label)?);
        Ok(info)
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
        let handle = self.find(path.into())?;
        self.writer
            .read(&mut self.cursor(), &handle, offset, buffer)
            .at(path)
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        self.is(path, |_| true)
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        self.is(path, |metadata| metadata.is_dir)
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        let kind = match self.details(path.into(), DetailMask::KIND) {
            Ok(details) => details.kind,
            Err(FsError::NotFound(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        Ok(kind == Detail::Known(FileKind::File))
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        self.metadata_by(&*self.find(path.into())?, path)
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.list(&*self.find(path.into())?, path)
    }

    fn read_link(&self, path: &str) -> FsResult<Vec<u8>> {
        let handle = self.find(path.into())?;
        let mut cursor = self.cursor();
        if !self
            .writer
            .inode(&mut cursor, &handle)
            .at(path)?
            .is_symlink()
        {
            return Err(FsError::with_path(FsError::InvalidPath, path));
        }
        self.writer.read_link(&mut cursor, &handle).at(path)
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.writer.ext().size())
    }

    /// A volume has no links to directories.
    fn directory_places(&self) -> Option<usize> {
        Some(1)
    }

    fn free_space(&self) -> Option<u64> {
        let blocks = self.writer.free_blocks(&mut self.cursor(), self.now());
        Some(blocks.ok()? * u64::from(self.writer.ext().block_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::uuid(self.writer.ext().uuid()).ok()
    }

    fn notices(&self) -> Vec<String> {
        self.notices.clone()
    }
}

impl<D: WriteAt> WritableFilesystem for WritableExtFilesystem<D> {
    fn open_writable(&self, path: &str) -> FsResult<OpenedFile> {
        let file = self.open(path)?.into_file()?;
        let details = self.details((&file).into(), DetailMask::KIND)?;
        if details.kind != Detail::Known(FileKind::File) {
            return Err(FsError::with_path(FsError::NotAFile, path));
        }
        if file.metadata().readonly {
            return Err(FsError::with_path(FsError::PermissionDenied, path));
        }
        Ok(file)
    }

    fn create_file(&self, path: &str) -> FsResult<OpenedFile> {
        self.create_file_as(path, &create(0o644))
    }

    fn write_open_file(&self, file: &OpenedFile, offset: u64, data: &[u8]) -> FsResult<usize> {
        let (handle, now) = (open_handle(file)?, self.now());
        self.writer
            .write(&mut self.cursor(), handle, offset, data, now)
            .at(file.path())
    }

    /// The transaction has the changes of all files. Calls at the same time share one.
    fn sync_open_file(&self, file: &OpenedFile) -> FsResult<()> {
        open_handle(file)?;
        self.writer.sync(&mut self.cursor()).at(file.path())
    }

    fn sync(&self) -> FsResult<()> {
        self.writer.sync(&mut self.cursor()).at("/")
    }

    fn set_file_size(&self, path: &str, size: u64) -> FsResult<()> {
        let file = self.open_writable(path)?;
        self.set_open_file_size(&file, size)
    }

    fn set_open_file_size(&self, file: &OpenedFile, size: u64) -> FsResult<()> {
        let (handle, now) = (open_handle(file)?, self.now());
        self.writer
            .set_size(&mut self.cursor(), handle, size, now)
            .at(file.path())
    }

    /// The read-only state is the bits of the mode that permit a write, as for a file
    /// server.
    fn set_metadata(&self, path: &str, change: &MetadataChange) -> FsResult<()> {
        self.change(path.into(), |mode| ExtAttributeChange {
            mode: change.readonly.map(|readonly| {
                if readonly {
                    mode & !WRITE_BITS
                } else if mode & WRITE_BITS == 0 {
                    mode | 0o200
                } else {
                    mode
                }
            }),
            created: change.created.map(timestamp),
            modified: change.modified.map(timestamp),
            accessed: change.accessed.map(timestamp),
            ..ExtAttributeChange::default()
        })
    }

    fn set_details(&self, file: FileRef<'_>, change: &DetailChange) -> FsResult<()> {
        let mode = mode_of(change)?;
        self.change(file, |_| ExtAttributeChange {
            mode,
            uid: change.uid,
            gid: change.gid,
            ..ExtAttributeChange::default()
        })
    }

    fn set_attribute(
        &self,
        file: FileRef<'_>,
        name: &[u8],
        value: &[u8],
        write: AttributeWrite,
    ) -> FsResult<bool> {
        let write = match write {
            AttributeWrite::CreateOrReplace => ExtXattrWrite::CreateOrReplace,
            AttributeWrite::Create => ExtXattrWrite::Create,
            AttributeWrite::Replace => ExtXattrWrite::Replace,
        };
        let (handle, now) = (self.find(file)?, self.now());
        self.writer
            .set_xattr(&mut self.cursor(), &handle, name, value, write, now)
            .at(file.path())
    }

    fn remove_attribute(&self, file: FileRef<'_>, name: &[u8]) -> FsResult<bool> {
        let (handle, now) = (self.find(file)?, self.now());
        self.writer
            .remove_xattr(&mut self.cursor(), &handle, name, now)
            .at(file.path())
    }

    fn set_label(&self, label: &str) -> FsResult<()> {
        match self
            .writer
            .set_label(&mut self.cursor(), label.as_bytes(), self.now())
        {
            Err(ExtError::InvalidName) => Err(FsError::InvalidArgument),
            result => result.at("/"),
        }
    }

    fn create_directory(&self, path: &str) -> FsResult<()> {
        self.writer
            .create_directory(&mut self.cursor(), path, &create(0o755), self.now())
            .at(path)
            .map(drop)
    }

    fn create_entry(&self, path: &str, new: &NewEntry<'_>) -> FsResult<Option<OpenedFile>> {
        let is_windows_only = [new.metadata.hidden, new.metadata.system].contains(&Some(true));
        if is_windows_only || new.security.is_some() {
            return Err(FsError::Unsupported("store the attributes of Windows"));
        }
        let default = if matches!(new.kind, NewKind::Directory) {
            0o755
        } else {
            0o644
        };
        let mut mode = mode_of(&new.details)?.unwrap_or(default);
        if new.metadata.readonly == Some(true) {
            mode &= !WRITE_BITS;
        }
        let create = ExtCreate {
            mode,
            uid: new.details.uid.unwrap_or(0),
            gid: new.details.gid.unwrap_or(0),
            accessed: new.metadata.accessed.map(timestamp),
            modified: new.metadata.modified.map(timestamp),
            created: new.metadata.created.map(timestamp),
        };
        let device = |DeviceNumber { major, minor }| ExtDeviceId { major, minor };
        let special = match new.kind {
            NewKind::File => return self.create_file_as(path, &create).map(Some),
            NewKind::Pipe => Some(ExtSpecialFile::Pipe),
            NewKind::Socket => Some(ExtSpecialFile::Socket),
            NewKind::CharDevice(number) => Some(ExtSpecialFile::CharDevice(device(number))),
            NewKind::BlockDevice(number) => Some(ExtSpecialFile::BlockDevice(device(number))),
            _ => None,
        };
        let (mut cursor, now) = (self.cursor(), self.now());
        let writer = &self.writer;
        match (special, new.kind) {
            (Some(special), _) => writer.create_special(&mut cursor, path, special, &create, now),
            (None, NewKind::Directory) => writer.create_directory(&mut cursor, path, &create, now),
            (None, NewKind::Symlink { target, .. }) => {
                writer.create_symlink(&mut cursor, path, target, &create, now)
            }
            _ => return Err(FsError::Unsupported("create a file of this type")),
        }
        .at(path)?;
        Ok(None)
    }

    fn create_link(&self, existing: FileRef<'_>, path: &str) -> FsResult<()> {
        let (handle, now) = (self.find(existing)?, self.now());
        self.writer
            .create_link(&mut self.cursor(), &handle, path, now)
            .at(path)
    }

    fn remove_file(&self, path: &str) -> FsResult<()> {
        self.writer
            .remove_file(&mut self.cursor(), path, self.now())
            .at(path)
    }

    fn remove_directory(&self, path: &str) -> FsResult<()> {
        self.writer
            .remove_directory(&mut self.cursor(), path, self.now())
            .at(path)
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        self.writer
            .rename(&mut self.cursor(), from, to, replace, self.now())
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

/// Opens a volume for [`FilesystemDriver::open_writable`].
///
/// [`FilesystemDriver::open_writable`]: fsmnt_driver_api::FilesystemDriver::open_writable
pub(super) fn open_writable(
    driver: &'static str,
    device: Box<dyn WriteAt>,
    options: &FilesystemOpenOptions,
) -> FsResult<Box<dyn TargetFilesystem>> {
    reject_unsupported_root(driver, options)?;
    reject_unsupported_recovery(driver, options)?;
    Ok(try_box(WritableExtFilesystem::with_options(
        device, options,
    )?)?)
}
