//! The NTFS adapter over a source that can change.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::ops::ControlFlow;

use chrono::{DateTime, Utc};
use fs_ntfs::structured_values::NtfsFileAttributeFlags as Flags;
use fs_ntfs::{
    NtfsAttributeChange, NtfsCreate, NtfsEaChange, NtfsEaCondition, NtfsError, NtfsFile,
    NtfsHandle, NtfsNewKind, NtfsTarget, NtfsTime, NtfsWriter,
};
use fsmnt_driver_api::{
    Clock, FilesystemOpenOptions, reject_unsupported_recovery, reject_unsupported_repair,
    reject_unsupported_root,
};
use fsmnt_parser_core::io::{ReadCursor, WriteAt, read_growing};
use fsmnt_parser_core::memory::{try_box, try_push, try_to_vec};
use fsmnt_vfs::{
    AttributeEntry, AttributeWrite, Detail, DetailChange, DetailMask, DeviceNumber, FileKind,
    FileRef, FsDetails, FsEntry, FsError, FsMetadata, FsResult, ListDetail, ListOutcome,
    ListPosition, MetadataChange, NewEntry, NewKind, OpenedDirectory, OpenedFile, OpenedTarget,
    StreamEntry, TargetFilesystem, VolumeFeatures, VolumeInfo, WritableFilesystem,
};
use spin::Once;
use tracing::warn;

use super::error::open_error;
use super::listing::{self, ListNames, Listed};
use super::{details, link, ntfs_time_to_datetime};
use crate::adapter::AtPath;
use crate::boot_backup;
use crate::identity;
use crate::posix::copy_from;

/// The bits of `chmod` that [`DetailChange::mode`] can have.
const MODE: u16 = 0o7777;

type Cursor<'d, D> = ReadCursor<'d, D>;

/// An NTFS volume that can change its source, with many requests at the same time.
///
/// The first change marks the volume as dirty, and the drop marks it as clean. So Windows
/// checks the volume after a stop of the system in between.
///
/// The system that uses the volume has to check the rights of its programs. A new file gets
/// the security descriptor that Windows would make from the one of the directory. The owner
/// and the rights of Unix are extended attributes, as WSL stores them.
pub struct WritableNtfsFilesystem<D: WriteAt> {
    device: D,
    /// On the heap, because it is large for the stack of a kernel.
    writer: Box<NtfsWriter>,
    clock: Clock,
}

impl<D: WriteAt> fmt::Debug for WritableNtfsFilesystem<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritableNtfsFilesystem")
            .field("writer", &self.writer)
            .finish_non_exhaustive()
    }
}

/// The state of an open file or directory.
struct Opened {
    /// A new file gets it before the volume has the file, so that a change never fails after
    /// its end.
    handle: Once<NtfsHandle>,
    names: ListNames,
}

impl Opened {
    fn new(handle: Once<NtfsHandle>) -> Self {
        Self {
            handle,
            names: ListNames::default(),
        }
    }

    fn handle(&self) -> FsResult<&NtfsHandle> {
        self.handle.get().ok_or(FsError::ForeignHandle)
    }
}

fn open_handle(file: &OpenedFile) -> FsResult<&NtfsHandle> {
    file.context::<Opened>()?.handle()
}

fn target(file: FileRef<'_>) -> FsResult<NtfsTarget<'_>> {
    Ok(NtfsTarget::Handle(match file {
        FileRef::Path(path) => return Ok(NtfsTarget::Path(path)),
        FileRef::File(file) => open_handle(file)?,
        FileRef::Directory(directory) => directory.context::<Opened>()?.handle()?,
    }))
}

fn timestamp(time: Option<DateTime<Utc>>) -> FsResult<Option<NtfsTime>> {
    let time = time.map(NtfsTime::try_from).transpose();
    // Zero means that there is no time.
    time.ok()
        .filter(|time| time.is_none_or(|time| time.nt_timestamp() != 0))
        .ok_or(FsError::InvalidArgument)
}

/// The bits of a mode that tell the type of a file.
fn type_bits(kind: FileKind) -> u16 {
    match kind {
        FileKind::Directory => 0o040_000,
        FileKind::Symlink => 0o120_000,
        FileKind::Pipe => 0o010_000,
        FileKind::Socket => 0o140_000,
        FileKind::CharDevice => 0o020_000,
        FileKind::BlockDevice => 0o060_000,
        _ => 0o100_000,
    }
}

/// The name and the value of an extended attribute.
type Pair<'a> = (&'a [u8], &'a [u8]);

/// The values of the extended attributes in which WSL stores the owner and the rights.
struct Owner([(&'static [u8], Option<[u8; 4]>); 3]);

impl Owner {
    fn new(change: &DetailChange, kind: FileKind) -> FsResult<Self> {
        if change.mode.is_some_and(|mode| mode & !MODE != 0) {
            return Err(FsError::InvalidArgument);
        }
        let mode = change.mode.map(|mode| u32::from(mode | type_bits(kind)));
        Ok(Self([
            (b"$LXUID", change.uid.map(u32::to_le_bytes)),
            (b"$LXGID", change.gid.map(u32::to_le_bytes)),
            (b"$LXMOD", mode.map(u32::to_le_bytes)),
        ]))
    }

    /// Returns the values that are there, and their number.
    fn pairs(&self) -> ([Pair<'_>; 3], usize) {
        let mut pairs = [(&[][..], &[][..]); 3];
        let mut count = 0;
        for (name, value) in &self.0 {
            if let Some(value) = value {
                pairs[count] = (name, value);
                count += 1;
            }
        }
        (pairs, count)
    }
}

/// Chooses the form of a link. Windows follows its own links, and a link of WSL keeps each
/// byte.
fn link_kind(target: &[u8], is_directory: bool) -> NtfsNewKind<'_> {
    let linux = NtfsNewKind::WslLink { target };
    let Ok(text) = str::from_utf8(target) else {
        return linux;
    };
    let has_drive =
        matches!(target, [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic());
    let is_windows = has_drive || text.starts_with(r"\\");
    let is_changed = |character: char| {
        character < ' ' || matches!(character, '"' | '*' | ':' | '<' | '>' | '?' | '\\' | '|')
    };
    if !is_windows && (text.starts_with("//") || text.contains(is_changed)) {
        return linux;
    }
    NtfsNewKind::SymbolicLink {
        target: text,
        is_directory,
    }
}

fn flags_of(change: &MetadataChange, wanted: bool) -> Flags {
    let pairs = [
        (change.readonly, Flags::READ_ONLY),
        (change.hidden, Flags::HIDDEN),
        (change.system, Flags::SYSTEM),
    ];
    let pairs = pairs.iter().filter(|(value, _)| *value == Some(wanted));
    pairs.fold(Flags::empty(), |flags, (_, flag)| flags | *flag)
}

/// Returns the error for a bad argument that is no path.
fn argument(error: NtfsError, path: &str) -> FsError {
    match error {
        NtfsError::InvalidName | NtfsError::InvalidSecurityDescriptor { .. } => {
            FsError::InvalidArgument
        }
        // All attributes of a file share a limit.
        NtfsError::FileTooLarge => FsError::NoSpace,
        error => AtPath::<()>::at(Err(error), path).expect_err("an error stays one"),
    }
}

impl<D: WriteAt> WritableNtfsFilesystem<D> {
    /// Open a volume from `device` (offset 0 = start of the volume), with the default
    /// options.
    ///
    /// # Errors
    ///
    /// See [`with_options`](Self::with_options).
    pub fn new(device: D) -> FsResult<Self> {
        Self::with_options(device, &FilesystemOpenOptions::new())
    }

    /// Open a volume with the clock and the locks of `options`.
    ///
    /// # Errors
    ///
    /// Returns an [`FsError::Format`] with an
    /// [`NtfsOpenError`](super::NtfsOpenError) if a change would damage the volume, for
    /// example because a Windows that sleeps uses it, and another error if the volume does
    /// not have the format.
    pub fn with_options(device: D, options: &FilesystemOpenOptions) -> FsResult<Self> {
        let writer = NtfsWriter::new(&mut ReadCursor::new(&device), options.locks());
        Ok(Self {
            writer: try_box(writer.map_err(open_error)?)?,
            device,
            clock: options.clock(),
        })
    }

    /// The position of one request in the source.
    fn cursor(&self) -> Cursor<'_, D> {
        ReadCursor::new(&self.device)
    }

    fn now(&self) -> FsResult<NtfsTime> {
        timestamp(Some(self.clock.now()))?.ok_or(FsError::InvalidArgument)
    }

    /// Calls `read` with the record of a file. The volume does not change meanwhile.
    fn inspect<R>(
        &self,
        file: FileRef<'_>,
        read: impl FnOnce(&NtfsFile<'_>, &mut Cursor<'_, D>) -> Result<R, NtfsError>,
    ) -> FsResult<R> {
        self.writer
            .inspect(&mut self.cursor(), target(file)?, read)
            .at(file.path())
    }

    fn metadata_of(&self, file: FileRef<'_>) -> FsResult<FsMetadata> {
        self.target_metadata(target(file)?, file.path())
    }

    fn target_metadata(&self, file: NtfsTarget<'_>, path: &str) -> FsResult<FsMetadata> {
        let read = |file: &NtfsFile<'_>, reader: &mut Cursor<'_, D>| {
            let mut metadata = details::metadata(file, reader)?;
            let number = file.file_record_number();
            for (written, time) in self.writer.unwritten_times()? {
                if written == number {
                    metadata.modified = ntfs_time_to_datetime(time);
                }
            }
            Ok(metadata)
        };
        self.writer.inspect(&mut self.cursor(), file, read).at(path)
    }

    /// Gives the entries the times that their records do not have yet.
    fn add_times<'e>(
        &self,
        entries: impl IntoIterator<Item = &'e mut FsEntry>,
    ) -> Result<(), NtfsError> {
        let times = self.writer.unwritten_times()?;
        if times.is_empty() {
            return Ok(());
        }
        for entry in entries {
            let time = times
                .iter()
                .find(|(number, _)| entry.file_id == Some(*number));
            if let Some((_, time)) = time {
                entry.metadata.modified = ntfs_time_to_datetime(*time);
            }
        }
        Ok(())
    }

    fn list(&self, directory: FileRef<'_>) -> FsResult<Vec<FsEntry>> {
        self.inspect(directory, |directory, reader| {
            let mut entries = listing::all(directory, reader)?;
            self.add_times(&mut entries)?;
            Ok(entries)
        })
    }

    /// Returns whether `test` accepts the object. A missing path is `false`.
    fn is(&self, path: &str, test: impl FnOnce(&FsMetadata) -> bool) -> FsResult<bool> {
        match self.metadata(path) {
            Ok(metadata) => Ok(test(&metadata)),
            Err(FsError::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    fn kind(&self, file: FileRef<'_>) -> FsResult<FileKind> {
        let details = self.details(file, DetailMask::KIND)?;
        Ok(details.kind.known().unwrap_or(FileKind::File))
    }

    /// Makes an open named stream from its handle.
    fn stream(
        &self,
        file: FileRef<'_>,
        metadata: &FsMetadata,
        handle: NtfsHandle,
    ) -> FsResult<OpenedFile> {
        let metadata = FsMetadata {
            size: self.writer.size(&handle).at(file.path())?,
            allocated: None,
            is_dir: false,
            is_symlink: false,
            ..metadata.clone()
        };
        let opened = Opened::new(Once::initialized(handle));
        Ok(OpenedFile::new(file.path(), metadata, opened)?)
    }

    fn open_named(&self, file: FileRef<'_>, name: &str) -> FsResult<NtfsHandle> {
        if name.is_empty() {
            return Err(FsError::with_path(FsError::InvalidPath, file.path()));
        }
        self.writer
            .open_stream(&mut self.cursor(), target(file)?, name)
            .at(file.path())
    }

    fn create(&self, path: &str, new: &NtfsCreate<'_>) -> FsResult<Option<OpenedFile>> {
        let now = self.now()?;
        let mut file = None;
        if new.kind == NtfsNewKind::File {
            let time = |own: Option<NtfsTime>| ntfs_time_to_datetime(own.unwrap_or(now));
            let metadata = FsMetadata {
                created: time(new.created),
                modified: time(new.modified),
                accessed: time(new.accessed),
                readonly: new.attributes.contains(Flags::READ_ONLY),
                hidden: new.attributes.contains(Flags::HIDDEN),
                system: new.attributes.contains(Flags::SYSTEM),
                ..FsMetadata::default()
            };
            file = Some(OpenedFile::new(path, metadata, Opened::new(Once::new()))?);
        }
        let handle = self.writer.create(&mut self.cursor(), path, new, now);
        let handle = match handle {
            Err(error @ NtfsError::InvalidSecurityDescriptor { .. }) => {
                return Err(argument(error, path));
            }
            handle => handle.at(path)?,
        };
        if let Some(file) = &file {
            file.context::<Opened>()?.handle.call_once(|| handle);
        }
        Ok(file)
    }

    fn change_extended(&self, file: FileRef<'_>, changes: &[NtfsEaChange<'_>]) -> FsResult<bool> {
        let (target, now) = (target(file)?, self.now()?);
        self.writer
            .change_extended_attributes(&mut self.cursor(), target, changes, now)
            .map_err(|error| argument(error, file.path()))
    }
}

impl<D: WriteAt> Drop for WritableNtfsFilesystem<D> {
    fn drop(&mut self) {
        let mut cursor = ReadCursor::new(&self.device);
        if let Err(error) = self.writer.finish(&mut cursor) {
            warn!(%error, "could not close an NTFS volume; Windows will check it");
        }
    }
}

impl<D: WriteAt> TargetFilesystem for WritableNtfsFilesystem<D> {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        let handle = self.writer.open(&mut self.cursor(), path).at(path)?;
        let metadata = self.target_metadata((&handle).into(), path)?;
        let opened = Opened::new(Once::initialized(handle));
        if metadata.is_dir {
            return Ok(OpenedTarget::directory(path, metadata, opened)?);
        }
        if self.kind(path.into())?.is_special() {
            return Err(FsError::with_path(FsError::NotAFile, path));
        }
        Ok(OpenedTarget::file(path, metadata, opened)?)
    }

    fn read_open_file(&self, file: &OpenedFile, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.writer
            .read(&mut self.cursor(), open_handle(file)?, offset, buffer)
            .at(file.path())
    }

    fn load_open_directory(&self, directory: &OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        self.list(directory.into())
    }

    /// Nobody can change the volume while this reads it. So it copies some entries, and then
    /// gives them to `visit`, which can take long.
    fn list_open_directory(
        &self,
        directory: &OpenedDirectory,
        from: ListPosition,
        _detail: ListDetail,
        visit: &mut dyn FnMut(&fsmnt_vfs::ListEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<ListOutcome> {
        const PART: usize = 64;

        let mut pass = directory.context::<Opened>()?.names.pass(from)?;
        let mut part: Vec<Listed> = Vec::new();
        part.try_reserve_exact(PART)
            .map_err(|_| FsError::OutOfMemory)?;
        loop {
            let start = pass.start()?;
            let ntfs = self.writer.ntfs();
            let (outcome, state) = self.inspect(directory.into(), |directory, reader| {
                let outcome = listing::read(ntfs, directory, reader, &start, |listed| {
                    part.push(listed);
                    Ok(if part.len() == PART {
                        ControlFlow::Break(())
                    } else {
                        ControlFlow::Continue(())
                    })
                })?;
                self.add_times(part.iter_mut().map(|listed| &mut listed.entry))?;
                Ok((outcome, self.writer.changes()))
            })?;
            pass.set_state(state)?;
            for listed in part.drain(..) {
                if pass.visit(listed, visit)?.is_break() {
                    return Ok(ListOutcome::Stopped);
                }
            }
            if outcome == ListOutcome::End {
                return Ok(outcome);
            }
        }
    }

    fn details(&self, file: FileRef<'_>, want: DetailMask) -> FsResult<FsDetails> {
        let found = self.inspect(file, |file, reader| details::of(file, reader, want));
        match (found, file) {
            // The file has no name any more, but the handle can still use its content.
            (Err(FsError::NotFound(_)), FileRef::File(_)) => {
                let mut details = FsDetails::default();
                details.kind = Detail::Known(FileKind::File);
                details.links = Detail::Known(0);
                Ok(details)
            }
            (found, _) => found,
        }
    }

    /// `visit` runs after the read, so that changes do not wait for it.
    fn list_attributes(
        &self,
        file: FileRef<'_>,
        visit: &mut dyn FnMut(&AttributeEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        let mut found: Vec<(Vec<u8>, u64)> = Vec::new();
        self.inspect(file, |file, reader| {
            let mut result = Ok(());
            details::for_each_ea(file, reader, |name, value| {
                result = try_to_vec(name)
                    .and_then(|name| try_push(&mut found, (name, value.len() as u64)));
                match result {
                    Ok(()) => ControlFlow::Continue(()),
                    Err(_) => ControlFlow::Break(()),
                }
            })?;
            Ok(result?)
        })?;
        for (name, size) in &found {
            if visit(&AttributeEntry { name, size: *size }).is_break() {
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
        self.inspect(file, |file, reader| {
            let mut count = None;
            details::for_each_ea(file, reader, |found, value| {
                if !found.eq_ignore_ascii_case(name) {
                    return ControlFlow::Continue(());
                }
                count = Some(copy_from(value, offset, buffer));
                ControlFlow::Break(())
            })?;
            Ok(count)
        })
    }

    fn list_streams(
        &self,
        file: FileRef<'_>,
        visit: &mut dyn FnMut(&StreamEntry<'_>) -> ControlFlow<()>,
    ) -> FsResult<()> {
        let streams = self.writer.streams(&mut self.cursor(), target(file)?);
        for stream in streams.at(file.path())? {
            if visit(&StreamEntry::new(&stream.name, stream.size)).is_break() {
                break;
            }
        }
        Ok(())
    }

    fn open_stream(&self, file: FileRef<'_>, name: &str) -> FsResult<OpenedFile> {
        let handle = self.open_named(file, name)?;
        self.stream(file, &self.metadata_of(file)?, handle)
    }

    fn security_descriptor(&self, file: FileRef<'_>) -> FsResult<Option<Vec<u8>>> {
        let ntfs = self.writer.ntfs();
        self.inspect(file, |file, reader| {
            details::security_descriptor(ntfs, file, reader)
        })
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        let ntfs = self.writer.ntfs();
        let mut info = self.inspect("/".into(), |_, reader| details::volume(ntfs, reader))?;
        // This side also stores them.
        info.missing.remove(VolumeFeatures::OWNERS);
        info.features |= VolumeFeatures::OWNERS;
        Ok(info)
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        let file = self.open(path)?.into_file()?;
        let size = self.writer.size(open_handle(&file)?).at(path)?;
        let length = usize::try_from(size).map_err(|_| FsError::OutOfMemory)?;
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
        match self.kind(path.into()) {
            Ok(kind) if kind.is_special() => Ok(false),
            Err(FsError::NotFound(_)) => Ok(false),
            Ok(_) => self.is(path, |metadata| !metadata.is_dir),
            Err(error) => Err(error),
        }
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        self.metadata_of(path.into())
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.list(path.into())
    }

    fn read_link(&self, path: &str) -> FsResult<Vec<u8>> {
        self.inspect(path.into(), |file, reader| link::of(file, reader))?
            .ok_or_else(|| FsError::with_path(FsError::InvalidPath, path))
    }

    fn total_size(&self) -> Option<u64> {
        Some(self.writer.ntfs().size())
    }

    /// A volume has no links to directories.
    fn directory_places(&self) -> Option<usize> {
        Some(1)
    }

    fn free_space(&self) -> Option<u64> {
        Some(self.writer.free_clusters() * u64::from(self.writer.ntfs().cluster_size()))
    }

    fn volume_uuid(&self) -> Option<String> {
        identity::ntfs_serial(self.writer.ntfs().serial_number()).ok()
    }
}

impl<D: WriteAt> WritableFilesystem for WritableNtfsFilesystem<D> {
    fn open_writable(&self, path: &str) -> FsResult<OpenedFile> {
        let file = self.open(path)?.into_file()?;
        if file.metadata().readonly {
            return Err(FsError::with_path(FsError::PermissionDenied, path));
        }
        Ok(file)
    }

    fn create_file(&self, path: &str) -> FsResult<OpenedFile> {
        let file = self.create(path, &NtfsCreate::new(NtfsNewKind::File))?;
        file.ok_or(FsError::ForeignHandle)
    }

    fn write_open_file(&self, file: &OpenedFile, offset: u64, data: &[u8]) -> FsResult<usize> {
        let (handle, now) = (open_handle(file)?, self.now()?);
        self.writer
            .write(&mut self.cursor(), handle, offset, data, now)
            .at(file.path())
    }

    fn sync_open_file(&self, file: &OpenedFile) -> FsResult<()> {
        open_handle(file)?;
        self.writer.flush(&mut self.cursor()).at(file.path())
    }

    fn sync(&self) -> FsResult<()> {
        self.writer.flush(&mut self.cursor()).at("/")
    }

    fn set_file_size(&self, path: &str, size: u64) -> FsResult<()> {
        let file = self.open_writable(path)?;
        self.set_open_file_size(&file, size)
    }

    fn set_open_file_size(&self, file: &OpenedFile, size: u64) -> FsResult<()> {
        let (handle, now) = (open_handle(file)?, self.now()?);
        self.writer
            .set_size(&mut self.cursor(), handle, size, now)
            .at(file.path())
    }

    fn set_metadata(&self, path: &str, change: &MetadataChange) -> FsResult<()> {
        let change = NtfsAttributeChange {
            created: timestamp(change.created)?,
            modified: timestamp(change.modified)?,
            accessed: timestamp(change.accessed)?,
            set: flags_of(change, true),
            clear: flags_of(change, false),
        };
        self.writer
            .set_attributes(&mut self.cursor(), path, &change, self.now()?)
            .at(path)
    }

    fn set_details(&self, file: FileRef<'_>, change: &DetailChange) -> FsResult<()> {
        let owner = Owner::new(change, self.kind(file)?)?;
        let (pairs, count) = owner.pairs();
        let changes = pairs.map(|(name, value)| NtfsEaChange::set(name, value));
        if count > 0 {
            self.change_extended(file, &changes[..count])?;
        }
        Ok(())
    }

    fn set_attribute(
        &self,
        file: FileRef<'_>,
        name: &[u8],
        value: &[u8],
        write: AttributeWrite,
    ) -> FsResult<bool> {
        let change = NtfsEaChange {
            name,
            value: Some(value),
            condition: match write {
                AttributeWrite::CreateOrReplace => NtfsEaCondition::Always,
                AttributeWrite::Create => NtfsEaCondition::Missing,
                AttributeWrite::Replace => NtfsEaCondition::Present,
            },
        };
        self.change_extended(file, &[change])
    }

    fn remove_attribute(&self, file: FileRef<'_>, name: &[u8]) -> FsResult<bool> {
        let change = NtfsEaChange {
            name,
            value: None,
            condition: NtfsEaCondition::Present,
        };
        self.change_extended(file, &[change])
    }

    fn open_stream_writable(
        &self,
        file: FileRef<'_>,
        name: &str,
        create: bool,
    ) -> FsResult<OpenedFile> {
        let metadata = self.metadata_of(file)?;
        if metadata.readonly {
            return Err(FsError::with_path(FsError::PermissionDenied, file.path()));
        }
        let handle = if create {
            let (target, now) = (target(file)?, self.now()?);
            self.writer
                .create_stream(&mut self.cursor(), target, name, now)
                .at(file.path())?
        } else {
            self.open_named(file, name)?
        };
        self.stream(file, &metadata, handle)
    }

    fn remove_stream(&self, file: FileRef<'_>, name: &str) -> FsResult<()> {
        let (target, now) = (target(file)?, self.now()?);
        self.writer
            .remove_stream(&mut self.cursor(), target, name, now)
            .at(file.path())
    }

    fn set_security_descriptor(&self, file: FileRef<'_>, descriptor: &[u8]) -> FsResult<()> {
        let (target, now) = (target(file)?, self.now()?);
        self.writer
            .set_security_descriptor(&mut self.cursor(), target, descriptor, now)
            .map_err(|error| argument(error, file.path()))
    }

    fn set_label(&self, label: &str) -> FsResult<()> {
        self.writer
            .set_label(&mut self.cursor(), label, self.now()?)
            .map_err(|error| argument(error, "/"))
    }

    fn create_directory(&self, path: &str) -> FsResult<()> {
        self.create(path, &NtfsCreate::new(NtfsNewKind::Directory))
            .map(drop)
    }

    fn create_entry(&self, path: &str, new: &NewEntry<'_>) -> FsResult<Option<OpenedFile>> {
        let (ntfs_kind, kind) = match new.kind {
            NewKind::File => (NtfsNewKind::File, FileKind::File),
            NewKind::Directory => (NtfsNewKind::Directory, FileKind::Directory),
            NewKind::Symlink { target, is_dir } => (link_kind(target, is_dir), FileKind::Symlink),
            NewKind::Pipe => (NtfsNewKind::Pipe, FileKind::Pipe),
            NewKind::Socket => (NtfsNewKind::Socket, FileKind::Socket),
            NewKind::CharDevice(DeviceNumber { major, minor }) => (
                NtfsNewKind::CharDevice { major, minor },
                FileKind::CharDevice,
            ),
            NewKind::BlockDevice(DeviceNumber { major, minor }) => (
                NtfsNewKind::BlockDevice { major, minor },
                FileKind::BlockDevice,
            ),
            _ => return Err(FsError::Unsupported("create a file of this type")),
        };
        let owner = Owner::new(&new.details, kind)?;
        let (pairs, count) = owner.pairs();
        self.create(
            path,
            &NtfsCreate {
                attributes: flags_of(&new.metadata, true),
                created: timestamp(new.metadata.created)?,
                modified: timestamp(new.metadata.modified)?,
                accessed: timestamp(new.metadata.accessed)?,
                security: new.security,
                extended: &pairs[..count],
                ..NtfsCreate::new(ntfs_kind)
            },
        )
    }

    fn create_link(&self, existing: FileRef<'_>, path: &str) -> FsResult<()> {
        let (target, now) = (target(existing)?, self.now()?);
        self.writer
            .create_hard_link(&mut self.cursor(), target, path, now)
            .at(path)
    }

    fn remove_file(&self, path: &str) -> FsResult<()> {
        self.writer
            .remove_file(&mut self.cursor(), path, self.now()?)
            .at(path)
    }

    fn remove_directory(&self, path: &str) -> FsResult<()> {
        self.writer
            .remove_directory(&mut self.cursor(), path, self.now()?)
            .at(path)
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        self.writer
            .rename(&mut self.cursor(), from, to, replace, self.now()?)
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
    reject_unsupported_repair(driver, options)?;
    if let Some(backup) = boot_backup::find_if_primary_damaged(&device, boot_backup::Family::Ntfs)?
    {
        return Err(FsError::format(backup.as_error()));
    }
    Ok(try_box(WritableNtfsFilesystem::with_options(
        device, options,
    )?)?)
}
