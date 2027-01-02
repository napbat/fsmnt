//! The write side of FAT and exFAT, whose writers have the same operations.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chrono::{DateTime, Utc};
use fsmnt_driver_api::{
    Clock, FilesystemOpenOptions, reject_unsupported_recovery, reject_unsupported_repair,
    reject_unsupported_root,
};
use fsmnt_parser_core::io::{Read, ReadCursor, Seek, StagedSectors, Write, WriteAt, read_growing};
use fsmnt_parser_core::memory::{Shared, try_box, try_format};
use fsmnt_parser_core::sync::Locks;
use fsmnt_vfs::{
    DetailMask, FileRef, FsDetails, FsEntry, FsError, FsMetadata, FsResult, ListDetail,
    ListOutcome, ListPosition, MetadataChange, OpenedDirectory, OpenedFile, OpenedTarget,
    TargetFilesystem, VolumeInfo, WritableFilesystem, relative_path,
};
use tracing::warn;

use super::slots::{self, SlotVisitor};
use super::{AtPath, Format, FormatError, FormatFilesystem, ListVisitor};
use crate::boot_backup;

/// A [`Format`] whose volume can change.
pub trait WritableFormat: Format + Sized {
    /// The source of the volume.
    type Device: WriteAt;
    /// The writer of the parser.
    type Writer: VolumeWriter<Error = Self::Error>;
    /// The name of the format, for a message.
    const NAME: &'static str;

    /// Opens the volume for reads. They see the changes that wait in `stage`.
    fn open(device: Self::Device, stage: Shared<StagedSectors>)
    -> FsResult<FormatFilesystem<Self>>;

    /// Returns the source for the writer, without the changes that wait.
    fn device(&self) -> &Self::Device;
}

/// The operations of a writer. Each one is an operation of the parser with the
/// same name.
///
/// Many threads can use a writer at the same time, each with a `device` of its own.
/// The writer has the locks.
pub trait VolumeWriter: fmt::Debug + Send + Sync + Sized {
    /// The error type of the parser.
    type Error: FormatError;
    /// An open file or directory.
    type Handle: Send + Sync + 'static;
    /// A timestamp as the format stores it.
    type Time: Copy;

    /// Converts a time to the nearest one that the format can store.
    fn time(time: DateTime<Utc>) -> Self::Time;
    /// Returns the metadata of a new file.
    fn new_file(time: Self::Time) -> FsMetadata;

    /// Starts the changes of a volume.
    fn new<D: Read + Write + Seek>(
        device: &mut D,
        locks: Locks,
        stage_bytes: usize,
    ) -> Result<Self, Self::Error>;
    /// Whether the last writer did not close the volume.
    fn was_dirty(&self) -> bool;
    /// The changes that the writer holds back.
    fn stage(&self) -> &Shared<StagedSectors>;
    /// Writes what the writer holds back, and makes it durable.
    fn flush<D: Read + Write + Seek>(&self, device: &mut D) -> Result<(), Self::Error>;
    /// Ends the changes, and marks the volume as clean.
    fn finish<D: Read + Write + Seek>(&mut self, device: &mut D) -> Result<(), Self::Error>;
    /// Returns the free space in bytes.
    fn free_space(&self) -> u64;
    /// Calls `read` while no directory changes. It must not use the writer.
    fn without_changes<R>(&self, read: impl FnOnce() -> R) -> R;

    /// Opens a file or a directory, and calls `read` before it can change.
    fn open_with<D: Read + Seek, R>(
        &self,
        device: &mut D,
        path: &str,
        read: impl FnOnce() -> R,
    ) -> Result<(Self::Handle, R), Self::Error>;
    /// Gives the entries of an open directory to `visit`, from the slot `from` on.
    /// `visit` must not use the writer.
    fn read_directory<D: Read + Seek>(
        &self,
        device: &mut D,
        handle: &Self::Handle,
        from: u32,
        visit: &mut SlotVisitor<'_>,
    ) -> Result<(), Self::Error>;
    /// Returns the first cluster of an open object.
    fn first_cluster(&self, handle: &Self::Handle) -> Result<Option<u32>, Self::Error>;
    /// Reads an open file.
    fn read<D: Read + Seek>(
        &self,
        device: &mut D,
        handle: &Self::Handle,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, Self::Error>;
    /// Writes to an open file.
    fn write<D: Read + Write + Seek>(
        &self,
        device: &mut D,
        handle: &Self::Handle,
        offset: u64,
        data: &[u8],
        time: Self::Time,
    ) -> Result<usize, Self::Error>;
    /// Changes the length of an open file.
    fn set_size<D: Read + Write + Seek>(
        &self,
        device: &mut D,
        handle: &Self::Handle,
        size: u64,
        time: Self::Time,
    ) -> Result<(), Self::Error>;

    /// Makes a handle for [`create_at`](Self::create_at).
    fn new_handle(&self) -> Result<Self::Handle, Self::Error>;
    /// Creates an empty file for a new handle.
    fn create_at<D: Read + Write + Seek>(
        &self,
        device: &mut D,
        handle: &Self::Handle,
        path: &str,
        time: Self::Time,
    ) -> Result<(), Self::Error>;
    /// Creates an empty directory.
    fn create_directory<D: Read + Write + Seek>(
        &self,
        device: &mut D,
        path: &str,
        time: Self::Time,
    ) -> Result<(), Self::Error>;
    /// Removes a file.
    fn remove_file<D: Read + Write + Seek>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Self::Error>;
    /// Removes an empty directory.
    fn remove_directory<D: Read + Write + Seek>(
        &self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Self::Error>;
    /// Moves a file or a directory.
    fn rename<D: Read + Write + Seek>(
        &self,
        device: &mut D,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<(), Self::Error>;
    /// Changes the label of the volume.
    fn set_label<D: Read + Write + Seek>(
        &self,
        device: &mut D,
        label: &str,
        time: Self::Time,
    ) -> Result<(), Self::Error>;
    /// Changes the times and the attributes.
    fn set_metadata<D: Read + Write + Seek>(
        &self,
        device: &mut D,
        path: &str,
        change: &MetadataChange,
    ) -> Result<(), Self::Error>;
}

/// Implements [`VolumeWriter`] with the operations of a writer that have the
/// same names.
macro_rules! volume_writer {
    (
        $writer:ty {
            error: $error:ty,
            handle: $handle:ty,
            time: $time:ty,
            change: $change:ident,
            attributes: $attributes:ident,
            volume: $volume:ident,
            convert: $convert:expr,
            new_file: $new_file:expr,
            read_directory: $read_directory:expr,
            set_label: $set_label:expr $(,)?
        }
    ) => {
        impl $crate::adapter::VolumeWriter for $writer {
            type Error = $error;
            type Handle = $handle;
            type Time = $time;

            fn time(time: DateTime<Utc>) -> $time {
                $convert(time)
            }

            fn new_file(time: $time) -> FsMetadata {
                $new_file(time)
            }

            fn new<D: Read + Write + Seek>(
                device: &mut D,
                locks: Locks,
                stage_bytes: usize,
            ) -> Result<Self, $error> {
                <$writer>::with_stage(device, locks, stage_bytes)
            }

            fn was_dirty(&self) -> bool {
                <$writer>::was_dirty(self)
            }

            fn stage(&self) -> &Shared<StagedSectors> {
                <$writer>::stage(self)
            }

            fn flush<D: Read + Write + Seek>(&self, device: &mut D) -> Result<(), $error> {
                <$writer>::flush(self, device)
            }

            fn finish<D: Read + Write + Seek>(&mut self, device: &mut D) -> Result<(), $error> {
                <$writer>::finish(self, device)
            }

            fn free_space(&self) -> u64 {
                u64::from(self.free_clusters()) * u64::from(self.$volume().cluster_size())
            }

            fn without_changes<R>(&self, read: impl FnOnce() -> R) -> R {
                <$writer>::without_changes(self, read)
            }

            fn open_with<D: Read + Seek, R>(
                &self,
                device: &mut D,
                path: &str,
                read: impl FnOnce() -> R,
            ) -> Result<($handle, R), $error> {
                <$writer>::open_with(self, device, path, |_| read())
            }

            fn read_directory<D: Read + Seek>(
                &self,
                device: &mut D,
                handle: &$handle,
                from: u32,
                visit: &mut $crate::adapter::slots::SlotVisitor<'_>,
            ) -> Result<(), $error> {
                <$writer>::list(self, device, handle, |entries, device| {
                    $read_directory(self.$volume(), entries, device, from, visit)
                })?
            }

            fn first_cluster(&self, handle: &$handle) -> Result<Option<u32>, $error> {
                <$writer>::first_cluster(self, handle)
            }

            fn read<D: Read + Seek>(
                &self,
                device: &mut D,
                handle: &$handle,
                offset: u64,
                buffer: &mut [u8],
            ) -> Result<usize, $error> {
                <$writer>::read(self, device, handle, offset, buffer)
            }

            fn write<D: Read + Write + Seek>(
                &self,
                device: &mut D,
                handle: &$handle,
                offset: u64,
                data: &[u8],
                time: $time,
            ) -> Result<usize, $error> {
                <$writer>::write(self, device, handle, offset, data, time)
            }

            fn set_size<D: Read + Write + Seek>(
                &self,
                device: &mut D,
                handle: &$handle,
                size: u64,
                time: $time,
            ) -> Result<(), $error> {
                <$writer>::set_size(self, device, handle, size, time)
            }

            fn new_handle(&self) -> Result<$handle, $error> {
                <$writer>::new_handle(self)
            }

            fn create_at<D: Read + Write + Seek>(
                &self,
                device: &mut D,
                handle: &$handle,
                path: &str,
                time: $time,
            ) -> Result<(), $error> {
                <$writer>::create_at(self, device, handle, path, time)
            }

            fn create_directory<D: Read + Write + Seek>(
                &self,
                device: &mut D,
                path: &str,
                time: $time,
            ) -> Result<(), $error> {
                <$writer>::create_directory(self, device, path, time)
            }

            fn remove_file<D: Read + Write + Seek>(
                &self,
                device: &mut D,
                path: &str,
            ) -> Result<(), $error> {
                <$writer>::remove_file(self, device, path)
            }

            fn remove_directory<D: Read + Write + Seek>(
                &self,
                device: &mut D,
                path: &str,
            ) -> Result<(), $error> {
                <$writer>::remove_directory(self, device, path)
            }

            fn rename<D: Read + Write + Seek>(
                &self,
                device: &mut D,
                from: &str,
                to: &str,
                replace: bool,
            ) -> Result<(), $error> {
                <$writer>::rename(self, device, from, to, replace)
            }

            fn set_label<D: Read + Write + Seek>(
                &self,
                device: &mut D,
                label: &str,
                time: $time,
            ) -> Result<(), $error> {
                $set_label(self, device, label, time)
            }

            fn set_metadata<D: Read + Write + Seek>(
                &self,
                device: &mut D,
                path: &str,
                change: &MetadataChange,
            ) -> Result<(), $error> {
                let mut update = $change {
                    created: change.created.map($convert),
                    modified: change.modified.map($convert),
                    accessed: change.accessed.map($convert),
                    ..$change::default()
                };
                for (value, attribute) in [
                    (change.readonly, $attributes::READ_ONLY),
                    (change.hidden, $attributes::HIDDEN),
                    (change.system, $attributes::SYSTEM),
                ] {
                    match value {
                        Some(true) => update.set |= attribute,
                        Some(false) => update.clear |= attribute,
                        None => {}
                    }
                }
                self.set_attributes(device, path, &update)
            }
        }
    };
}
pub(crate) use volume_writer;

/// Implements [`FormatError`] for the error type of a FAT format. Both have the
/// same variants for what a path or a full volume can cause.
macro_rules! fat_error {
    ($error:ident) => {
        impl $crate::adapter::FormatError for $error {
            fn at(self, path: &str) -> FsError {
                let kind: fn(alloc::string::String) -> FsError = match self {
                    Self::NotFound => FsError::NotFound,
                    Self::NotADirectory => FsError::NotADirectory,
                    Self::IsADirectory => FsError::NotAFile,
                    Self::AlreadyExists => FsError::AlreadyExists,
                    Self::DirectoryNotEmpty => FsError::DirectoryNotEmpty,
                    Self::InvalidName | Self::MoveIntoItself => FsError::InvalidPath,
                    Self::Io(error) => return FsError::Io(error),
                    Self::OutOfMemory => return FsError::OutOfMemory,
                    Self::Cancelled => return FsError::Cancelled,
                    Self::DiskFull | Self::DirectoryFull => return FsError::NoSpace,
                    Self::FileTooLarge => return FsError::FileTooLarge,
                    Self::UnknownHandle => return FsError::ForeignHandle,
                    error => return FsError::format(error),
                };
                FsError::with_path(kind, path)
            }
        }
    };
}
pub(crate) use fat_error;

/// A volume that can change its source, with many requests at the same time.
///
/// The writer of the parser has the locks, and it finds the file of a handle also
/// after a move or a removal. The [`FormatFilesystem`] inside reads the directories,
/// while the writer keeps them as they are.
///
/// Changes of the metadata wait in memory until [`sync`](WritableFilesystem::sync) or
/// [`sync_open_file`](WritableFilesystem::sync_open_file), or until there are many of
/// them. Call `sync` some seconds after a change.
///
/// The drop ends the changes: it frees the space of removed files that were
/// still open, and marks the volume as clean.
///
/// A program uses it through the name for its format, such as
/// `WritableFatFilesystem`.
pub struct WritableVolume<F: WritableFormat> {
    volume: FormatFilesystem<F>,
    writer: F::Writer,
    clock: Clock,
}

impl<F: WritableFormat + fmt::Debug> fmt::Debug for WritableVolume<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WritableVolume")
            .field("volume", &self.volume)
            .finish_non_exhaustive()
    }
}

impl<F: WritableFormat> WritableVolume<F> {
    /// Open a volume from `device` (offset 0 = start of the volume), with the
    /// default options.
    ///
    /// # Errors
    ///
    /// Returns an error if the volume does not have the format, or if its
    /// layout is not safe to change.
    pub fn new(device: F::Device) -> FsResult<Self> {
        Self::with_options(device, &FilesystemOpenOptions::new())
    }

    /// Open a volume with the clock, the locks and the stage of `options`.
    ///
    /// # Errors
    ///
    /// See [`new`](Self::new).
    pub fn with_options(device: F::Device, options: &FilesystemOpenOptions) -> FsResult<Self> {
        let mut cursor = ReadCursor::new(&device);
        let writer = F::Writer::new(&mut cursor, options.locks(), options.stage_bytes()).at("/")?;
        let mut volume = F::open(device, writer.stage().clone())?;
        if writer.was_dirty() {
            volume.add_notice(&try_format(format_args!(
                "The last program did not close this {} volume. It can have errors, so check it.",
                F::NAME
            ))?)?;
        }
        Ok(Self {
            volume,
            writer,
            clock: options.clock(),
        })
    }

    /// The position of one request in the source.
    fn device(&self) -> ReadCursor<'_, F::Device> {
        ReadCursor::new(self.volume.format.device())
    }

    /// The present time.
    fn now(&self) -> <F::Writer as VolumeWriter>::Time {
        F::Writer::time(self.clock.now())
    }

    fn read_directory(
        &self,
        directory: &OpenedDirectory,
        from: u32,
        visit: &mut SlotVisitor<'_>,
    ) -> FsResult<()> {
        self.writer
            .read_directory(&mut self.device(), directory.context()?, from, visit)
            .at(directory.path())
    }

    /// Reads through a path, while no directory changes.
    fn lookup<R>(&self, read: impl FnOnce(&FormatFilesystem<F>) -> R) -> R {
        self.writer.without_changes(|| read(&self.volume))
    }
}

impl<F: WritableFormat> Drop for WritableVolume<F> {
    fn drop(&mut self) {
        let mut device = ReadCursor::new(self.volume.format.device());
        if let Err(error) = self.writer.finish(&mut device) {
            warn!(format = F::NAME, %error, "could not close a volume; it needs a check");
        }
    }
}

impl<F: WritableFormat> TargetFilesystem for WritableVolume<F> {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        let (handle, metadata) = self
            .writer
            .open_with(&mut self.device(), relative_path(path), || {
                self.volume.metadata(path)
            })
            .at(path)?;
        let metadata = metadata?;
        Ok(if metadata.is_dir {
            OpenedTarget::directory(path, metadata, handle)?
        } else {
            OpenedTarget::file(path, metadata, handle)?
        })
    }

    fn read_open_file(&self, file: &OpenedFile, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.writer
            .read(&mut self.device(), file.context()?, offset, buffer)
            .at(file.path())
    }

    fn load_open_directory(&self, directory: &OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let mut entries = Vec::new();
        self.read_directory(directory, 0, &mut slots::keep_all(&mut entries))?;
        Ok(entries)
    }

    fn list_open_directory(
        &self,
        directory: &OpenedDirectory,
        from: ListPosition,
        _detail: ListDetail,
        visit: &mut ListVisitor<'_>,
    ) -> FsResult<ListOutcome> {
        slots::list_slots(from, visit, |from, visit| {
            self.read_directory(directory, from, visit)
        })
    }

    /// The handle knows the first cluster also after a write.
    fn details(&self, file: FileRef<'_>, want: DetailMask) -> FsResult<FsDetails> {
        let (is_directory, handle) = match file {
            FileRef::Path(_) => return self.lookup(|volume| volume.details(file, want)),
            FileRef::File(file) => (false, file.context()?),
            FileRef::Directory(directory) => (true, directory.context()?),
        };
        let cluster = self.writer.first_cluster(handle).at(file.path())?;
        Ok(slots::details(
            is_directory,
            cluster.and_then(slots::file_id),
        ))
    }

    fn volume_info(&self) -> FsResult<VolumeInfo> {
        self.lookup(TargetFilesystem::volume_info)
    }

    /// The handle keeps the clusters of the file, also if another request removes or
    /// cuts it.
    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        let file = self.open(path)?.into_file()?;
        let handle = file.context()?;
        let mut device = self.device();
        let length = usize::try_from(file.metadata().size).map_err(|_| FsError::OutOfMemory)?;
        let mut content = Vec::new();
        read_growing(
            &mut content,
            length,
            || FsError::OutOfMemory,
            |offset, buffer| {
                let count = self.writer.read(&mut device, handle, offset, buffer);
                count.at(path)
            },
        )?;
        Ok(content)
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        self.lookup(|volume| volume.try_exists(path))
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        self.lookup(|volume| volume.try_is_dir(path))
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        self.lookup(|volume| volume.try_is_file(path))
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        self.lookup(|volume| volume.metadata(path))
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.lookup(|volume| volume.read_dir(path))
    }

    fn total_size(&self) -> Option<u64> {
        self.volume.total_size()
    }

    /// A volume has no links to directories.
    fn directory_places(&self) -> Option<usize> {
        Some(1)
    }

    fn free_space(&self) -> Option<u64> {
        Some(self.writer.free_space())
    }

    fn volume_uuid(&self) -> Option<String> {
        self.volume.volume_uuid()
    }

    fn notices(&self) -> Vec<String> {
        self.volume.notices()
    }
}

/// The writer gets each path as it is. [`fsmnt_vfs::normalize_path`] would cut `a:` from
/// the name `a:b`, and the file would get another name.
impl<F: WritableFormat> WritableFilesystem for WritableVolume<F> {
    fn open_writable(&self, path: &str) -> FsResult<OpenedFile> {
        let file = self.open(path)?.into_file()?;
        if file.metadata().readonly {
            return Err(FsError::with_path(FsError::PermissionDenied, path));
        }
        Ok(file)
    }

    /// The handle comes first, because the file must not stay when there is no memory
    /// for it.
    fn create_file(&self, path: &str) -> FsResult<OpenedFile> {
        let now = self.now();
        let handle = self.writer.new_handle().at(path)?;
        let file = OpenedFile::new(path, F::Writer::new_file(now), handle)?;
        self.writer
            .create_at(&mut self.device(), file.context()?, path, now)
            .at(path)?;
        Ok(file)
    }

    fn write_open_file(&self, file: &OpenedFile, offset: u64, data: &[u8]) -> FsResult<usize> {
        self.writer
            .write(
                &mut self.device(),
                file.context()?,
                offset,
                data,
                self.now(),
            )
            .at(file.path())
    }

    fn sync_open_file(&self, file: &OpenedFile) -> FsResult<()> {
        file.context::<<F::Writer as VolumeWriter>::Handle>()?;
        self.writer.flush(&mut self.device()).at(file.path())
    }

    fn sync(&self) -> FsResult<()> {
        self.writer.flush(&mut self.device()).at("/")
    }

    fn set_file_size(&self, path: &str, size: u64) -> FsResult<()> {
        let file = self.open_writable(path)?;
        self.set_open_file_size(&file, size)
    }

    fn set_open_file_size(&self, file: &OpenedFile, size: u64) -> FsResult<()> {
        self.writer
            .set_size(&mut self.device(), file.context()?, size, self.now())
            .at(file.path())
    }

    fn set_metadata(&self, path: &str, change: &MetadataChange) -> FsResult<()> {
        self.writer
            .set_metadata(&mut self.device(), path, change)
            .at(path)
    }

    fn set_label(&self, label: &str) -> FsResult<()> {
        self.writer
            .set_label(&mut self.device(), label, self.now())
            .at("/")
            .map_err(|error| match error {
                FsError::InvalidPath(_) => FsError::InvalidArgument,
                error => error,
            })
    }

    fn create_directory(&self, path: &str) -> FsResult<()> {
        self.writer
            .create_directory(&mut self.device(), path, self.now())
            .at(path)
    }

    fn remove_file(&self, path: &str) -> FsResult<()> {
        self.writer.remove_file(&mut self.device(), path).at(path)
    }

    fn remove_directory(&self, path: &str) -> FsResult<()> {
        self.writer
            .remove_directory(&mut self.device(), path)
            .at(path)
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        self.writer
            .rename(&mut self.device(), from, to, replace)
            .at(from)
            .map_err(|error| match error {
                FsError::AlreadyExists(_) => FsError::with_path(FsError::AlreadyExists, to),
                FsError::DirectoryNotEmpty(_) => FsError::with_path(FsError::DirectoryNotEmpty, to),
                FsError::InvalidPath(_) => FsError::with_path(FsError::InvalidPath, to),
                error => error,
            })
    }
}

/// Opens a volume for [`FilesystemDriver::open_writable`].
///
/// A volume with a damaged boot sector only opens for reads, because a checker
/// must repair it first.
///
/// [`FilesystemDriver::open_writable`]: fsmnt_driver_api::FilesystemDriver::open_writable
pub(crate) fn open_writable<F>(
    driver: &'static str,
    family: boot_backup::Family,
    device: Box<dyn WriteAt>,
    options: &FilesystemOpenOptions,
) -> FsResult<Box<dyn TargetFilesystem>>
where
    F: WritableFormat<Device = Box<dyn WriteAt>> + 'static,
{
    reject_unsupported_root(driver, options)?;
    reject_unsupported_recovery(driver, options)?;
    reject_unsupported_repair(driver, options)?;
    if let Some(backup) = boot_backup::find_if_primary_damaged(&device, family)? {
        return Err(FsError::format(backup.as_error()));
    }
    let volume = WritableVolume::<F>::with_options(device, options)?;
    Ok(try_box(volume)?)
}
