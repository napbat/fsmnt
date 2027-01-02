//! The write side of FAT and exFAT, whose writers have the same operations.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use chrono::{DateTime, Utc};
use fsmnt_driver_api::{
    Clock, FilesystemOpenOptions, reject_unsupported_recovery, reject_unsupported_root,
};
use fsmnt_parser_core::io::{self, Read, ReadCursor, Seek, Write, WriteAt};
use fsmnt_parser_core::memory::{try_box, try_format};
use fsmnt_parser_core::sync::{Lock, LockRank};
use fsmnt_vfs::{
    FsEntry, FsError, FsMetadata, FsResult, MetadataChange, OpenedDirectory, OpenedFile,
    OpenedTarget, TargetFilesystem, WritableFilesystem, relative_path,
};
use tracing::warn;

use super::{AtPath, Format, FormatError, FormatFilesystem};
use crate::boot_backup;

/// A [`Format`] whose volume can change.
pub trait WritableFormat: Format + Sized {
    /// The source of the volume.
    type Device: WriteAt;
    /// The writer of the parser.
    type Writer: VolumeWriter<Error = Self::Error>;
    /// The name of the format, for a message.
    const NAME: &'static str;

    /// Opens the volume for reads.
    fn open(device: Self::Device) -> FsResult<FormatFilesystem<Self>>;

    /// Returns the source, for the writer.
    fn device(&self) -> &Self::Device;
}

/// The operations of a writer. Each one is an operation of the parser with the
/// same name.
///
/// The writer does not wait for a lock during I/O: many threads can read at the
/// same time, and a change runs alone.
pub trait VolumeWriter: fmt::Debug + Send + Sync + Sized {
    /// The error type of the parser.
    type Error: FormatError;
    /// An open file or directory.
    type Handle: Send + Sync + 'static;
    /// A timestamp as the format stores it.
    type Time: Copy;
    /// The start of 1980, which is the first time of the formats.
    const START: Self::Time;

    /// Converts a time, if the format can store it.
    fn time(time: DateTime<Utc>) -> Option<Self::Time>;

    /// Starts the changes of a volume.
    fn new<D: Read + Write + Seek>(device: &mut D) -> Result<Self, Self::Error>;
    /// Whether the last writer did not close the volume.
    fn was_dirty(&self) -> bool;
    /// Writes what the writer holds back.
    fn flush<D: Read + Write + Seek>(&mut self, device: &mut D) -> Result<(), Self::Error>;
    /// Ends the changes, and marks the volume as clean.
    fn finish<D: Read + Write + Seek>(&mut self, device: &mut D) -> Result<(), Self::Error>;
    /// Returns the free space in bytes.
    fn free_space(&self) -> u64;

    /// Opens a file or a directory.
    fn open<D: Read + Seek>(&self, device: &mut D, path: &str)
    -> Result<Self::Handle, Self::Error>;
    /// Reads the entries of an open directory.
    fn list<D: Read + Seek>(
        &self,
        device: &mut D,
        handle: &Self::Handle,
    ) -> Result<Vec<FsEntry>, Self::Error>;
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
        &mut self,
        device: &mut D,
        handle: &Self::Handle,
        offset: u64,
        data: &[u8],
        time: Self::Time,
    ) -> Result<usize, Self::Error>;
    /// Changes the length of an open file.
    fn set_size<D: Read + Write + Seek>(
        &mut self,
        device: &mut D,
        handle: &Self::Handle,
        size: u64,
        time: Self::Time,
    ) -> Result<(), Self::Error>;

    /// Creates an empty file and opens it.
    fn create_file<D: Read + Write + Seek>(
        &mut self,
        device: &mut D,
        path: &str,
        time: Self::Time,
    ) -> Result<Self::Handle, Self::Error>;
    /// Creates an empty directory.
    fn create_directory<D: Read + Write + Seek>(
        &mut self,
        device: &mut D,
        path: &str,
        time: Self::Time,
    ) -> Result<(), Self::Error>;
    /// Removes a file.
    fn remove_file<D: Read + Write + Seek>(
        &mut self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Self::Error>;
    /// Removes an empty directory.
    fn remove_directory<D: Read + Write + Seek>(
        &mut self,
        device: &mut D,
        path: &str,
    ) -> Result<(), Self::Error>;
    /// Moves a file or a directory.
    fn rename<D: Read + Write + Seek>(
        &mut self,
        device: &mut D,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<(), Self::Error>;
    /// Changes the times and the attributes. It leaves out a time that the
    /// format cannot store.
    fn set_metadata<D: Read + Write + Seek>(
        &mut self,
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
            start: $start:expr,
            convert: $convert:expr,
            list: $list:expr $(,)?
        }
    ) => {
        impl $crate::adapter::VolumeWriter for $writer {
            type Error = $error;
            type Handle = $handle;
            type Time = $time;
            const START: $time = $start;

            fn time(time: DateTime<Utc>) -> Option<$time> {
                $convert(time)
            }

            fn new<D: Read + Write + Seek>(device: &mut D) -> Result<Self, $error> {
                <$writer>::new(device)
            }

            fn was_dirty(&self) -> bool {
                <$writer>::was_dirty(self)
            }

            fn flush<D: Read + Write + Seek>(&mut self, device: &mut D) -> Result<(), $error> {
                <$writer>::flush(self, device)
            }

            fn finish<D: Read + Write + Seek>(&mut self, device: &mut D) -> Result<(), $error> {
                <$writer>::finish(self, device)
            }

            fn free_space(&self) -> u64 {
                u64::from(self.free_clusters()) * u64::from(self.$volume().cluster_size())
            }

            fn open<D: Read + Seek>(&self, device: &mut D, path: &str) -> Result<$handle, $error> {
                <$writer>::open(self, device, path)
            }

            fn list<D: Read + Seek>(
                &self,
                device: &mut D,
                handle: &$handle,
            ) -> Result<Vec<FsEntry>, $error> {
                $list(self.$volume(), self.dir_entries(handle)?, device)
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
                &mut self,
                device: &mut D,
                handle: &$handle,
                offset: u64,
                data: &[u8],
                time: $time,
            ) -> Result<usize, $error> {
                <$writer>::write(self, device, handle, offset, data, time)
            }

            fn set_size<D: Read + Write + Seek>(
                &mut self,
                device: &mut D,
                handle: &$handle,
                size: u64,
                time: $time,
            ) -> Result<(), $error> {
                <$writer>::set_size(self, device, handle, size, time)
            }

            fn create_file<D: Read + Write + Seek>(
                &mut self,
                device: &mut D,
                path: &str,
                time: $time,
            ) -> Result<$handle, $error> {
                <$writer>::create_file(self, device, path, time)
            }

            fn create_directory<D: Read + Write + Seek>(
                &mut self,
                device: &mut D,
                path: &str,
                time: $time,
            ) -> Result<(), $error> {
                <$writer>::create_directory(self, device, path, time)
            }

            fn remove_file<D: Read + Write + Seek>(
                &mut self,
                device: &mut D,
                path: &str,
            ) -> Result<(), $error> {
                <$writer>::remove_file(self, device, path)
            }

            fn remove_directory<D: Read + Write + Seek>(
                &mut self,
                device: &mut D,
                path: &str,
            ) -> Result<(), $error> {
                <$writer>::remove_directory(self, device, path)
            }

            fn rename<D: Read + Write + Seek>(
                &mut self,
                device: &mut D,
                from: &str,
                to: &str,
                replace: bool,
            ) -> Result<(), $error> {
                <$writer>::rename(self, device, from, to, replace)
            }

            fn set_metadata<D: Read + Write + Seek>(
                &mut self,
                device: &mut D,
                path: &str,
                change: &MetadataChange,
            ) -> Result<(), $error> {
                let mut update = $change {
                    created: change.created.and_then($convert),
                    modified: change.modified.and_then($convert),
                    accessed: change.accessed.and_then($convert),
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

/// A volume that can change its source.
///
/// Reads through a path use the [`FormatFilesystem`] inside. Reads and writes
/// through an open handle use the writer of the parser, which finds the file of
/// a handle also after a move or a removal.
///
/// The drop ends the changes: it frees the space of removed files that were
/// still open, and marks the volume as clean.
///
/// A program uses it through the name for its format, such as
/// `WritableFatFilesystem`.
pub struct WritableVolume<F: WritableFormat> {
    volume: FormatFilesystem<F>,
    writer: Lock<F::Writer>,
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

    /// Open a volume with the clock and the locks of `options`.
    ///
    /// # Errors
    ///
    /// See [`new`](Self::new).
    pub fn with_options(device: F::Device, options: &FilesystemOpenOptions) -> FsResult<Self> {
        let mut volume = F::open(device)?;
        let writer = F::Writer::new(&mut ReadCursor::new(volume.format.device())).at("/")?;
        if writer.was_dirty() {
            volume.add_notice(&try_format(format_args!(
                "The last program did not close this {} volume. It can have errors, so check it.",
                F::NAME
            ))?)?;
        }
        Ok(Self {
            volume,
            writer: Lock::new(options.locks(), LockRank::Metadata, writer)
                .map_err(io::Error::from)?,
            clock: options.clock(),
        })
    }

    /// Run a change of the object at `path`.
    fn change<R>(
        &self,
        path: &str,
        operation: impl FnOnce(&mut F::Writer, &mut ReadCursor<'_, F::Device>) -> Result<R, F::Error>,
    ) -> FsResult<R> {
        let mut device = ReadCursor::new(self.volume.format.device());
        operation(&mut *self.writer.lock(), &mut device).at(path)
    }

    /// The position of one read in the source.
    fn device(&self) -> ReadCursor<'_, F::Device> {
        ReadCursor::new(self.volume.format.device())
    }

    /// The present time. A computer with a wrong clock gets the start of 1980.
    fn now(&self) -> <F::Writer as VolumeWriter>::Time {
        F::Writer::time(self.clock.now()).unwrap_or(F::Writer::START)
    }

    fn handle(file: &OpenedFile) -> FsResult<&<F::Writer as VolumeWriter>::Handle> {
        file.context()
    }
}

impl<F: WritableFormat> Drop for WritableVolume<F> {
    fn drop(&mut self) {
        let mut device = ReadCursor::new(self.volume.format.device());
        if let Err(error) = self.writer.get_mut().finish(&mut device) {
            warn!(format = F::NAME, %error, "could not close a volume; it needs a check");
        }
    }
}

impl<F: WritableFormat> TargetFilesystem for WritableVolume<F> {
    fn writer(&self) -> Option<&dyn WritableFilesystem> {
        Some(self)
    }

    fn open(&self, path: &str) -> FsResult<OpenedTarget> {
        let metadata = self.volume.metadata(path)?;
        let handle = self
            .writer
            .share()
            .open(&mut self.device(), relative_path(path))
            .at(path)?;
        Ok(if metadata.is_dir {
            OpenedTarget::directory(path, metadata, handle)?
        } else {
            OpenedTarget::file(path, metadata, handle)?
        })
    }

    fn read_open_file(&self, file: &OpenedFile, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        let handle = Self::handle(file)?;
        self.writer
            .share()
            .read(&mut self.device(), handle, offset, buffer)
            .at(file.path())
    }

    fn load_open_directory(&self, directory: &OpenedDirectory) -> FsResult<Vec<FsEntry>> {
        let handle = directory.context()?;
        self.writer
            .share()
            .list(&mut self.device(), handle)
            .at(directory.path())
    }

    fn read(&self, path: &str) -> FsResult<Vec<u8>> {
        self.volume.read(path)
    }

    fn read_at(&self, path: &str, offset: u64, buffer: &mut [u8]) -> FsResult<usize> {
        self.volume.read_at(path, offset, buffer)
    }

    fn try_exists(&self, path: &str) -> FsResult<bool> {
        self.volume.try_exists(path)
    }

    fn try_is_dir(&self, path: &str) -> FsResult<bool> {
        self.volume.try_is_dir(path)
    }

    fn try_is_file(&self, path: &str) -> FsResult<bool> {
        self.volume.try_is_file(path)
    }

    fn metadata(&self, path: &str) -> FsResult<FsMetadata> {
        self.volume.metadata(path)
    }

    fn read_dir(&self, path: &str) -> FsResult<Vec<FsEntry>> {
        self.volume.read_dir(path)
    }

    fn total_size(&self) -> Option<u64> {
        self.volume.total_size()
    }

    fn free_space(&self) -> Option<u64> {
        Some(self.writer.share().free_space())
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

    fn create_file(&self, path: &str) -> FsResult<OpenedFile> {
        let now = self.now();
        let handle = self.change(path, |writer, device| writer.create_file(device, path, now))?;
        Ok(OpenedFile::new(path, self.volume.metadata(path)?, handle)?)
    }

    fn write_open_file(&self, file: &OpenedFile, offset: u64, data: &[u8]) -> FsResult<usize> {
        let now = self.now();
        let handle = Self::handle(file)?;
        self.change(file.path(), |writer, device| {
            writer.write(device, handle, offset, data, now)
        })
    }

    fn sync_open_file(&self, file: &OpenedFile) -> FsResult<()> {
        Self::handle(file)?;
        self.change(file.path(), |writer, device| writer.flush(device))
    }

    fn set_file_size(&self, path: &str, size: u64) -> FsResult<()> {
        let file = self.open_writable(path)?;
        self.set_open_file_size(&file, size)
    }

    fn set_open_file_size(&self, file: &OpenedFile, size: u64) -> FsResult<()> {
        let now = self.now();
        let handle = Self::handle(file)?;
        self.change(file.path(), |writer, device| {
            writer.set_size(device, handle, size, now)
        })
    }

    fn set_metadata(&self, path: &str, change: &MetadataChange) -> FsResult<()> {
        self.change(path, |writer, device| {
            writer.set_metadata(device, path, change)
        })
    }

    fn create_directory(&self, path: &str) -> FsResult<()> {
        let now = self.now();
        self.change(path, |writer, device| {
            writer.create_directory(device, path, now)
        })
    }

    fn remove_file(&self, path: &str) -> FsResult<()> {
        self.change(path, |writer, device| writer.remove_file(device, path))
    }

    fn remove_directory(&self, path: &str) -> FsResult<()> {
        self.change(path, |writer, device| writer.remove_directory(device, path))
    }

    fn rename(&self, from: &str, to: &str, replace: bool) -> FsResult<()> {
        self.change(from, |writer, device| {
            writer.rename(device, from, to, replace)
        })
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
    if let Some(backup) = boot_backup::find_if_primary_damaged(&device, family)? {
        return Err(FsError::format(backup.as_error()));
    }
    let volume = WritableVolume::<F>::with_options(device, options)?;
    Ok(try_box(volume)?)
}
