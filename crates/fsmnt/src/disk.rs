//! Drives, images, partitions and volumes as objects.
//!
//! This is the short way into the library. The functions of the crate root,
//! such as [`open_image_with_options`], take more options for damaged media.

mod system;
mod volume;

use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;
use std::{fmt, io};

use fsmnt_device::{
    DetectedBootSector, DeviceMember, DeviceReader, DeviceSetError, DeviceWriter,
    HostDriveEnumerator as _, HostDriveError, HostDriveId, HostDriveInfo, HostVolumeResolver as _,
    LogicalVolume, LogicalVolumeId, PartitionReader, PhysicalExtent, SectorReader, SourceMemberId,
    SourceSelection,
};
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions};
use fsmnt_image::{ImageOpenError, ImageReader, ImageWriter};
use fsmnt_vfs::FsError;

use crate::{
    DriveLayoutError, DriveLayoutOptions, HostDrives, ImageOpenOptions, LayoutPartition,
    OpenDeviceError, OpenImageError, PartitionOpenOptions, drive_layout, image_layout,
    open_device_partition_with_options, open_image_with_options,
};

pub use system::SystemVolume;
pub use volume::Volume;

/// Why a [`Disk`] or a [`Volume`] could not be used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DiskError {
    /// The system does not give access to a drive, or does not know it.
    #[error(transparent)]
    Drive(#[from] HostDriveError),
    /// The partition table of a drive could not be read.
    #[error(transparent)]
    Layout(#[from] DriveLayoutError),
    /// The image could not be read, or it has no filesystem there.
    #[error(transparent)]
    Image(#[from] OpenImageError),
    /// The image file could not be opened.
    #[error(transparent)]
    Container(#[from] ImageOpenError),
    /// Access to the bytes of a drive or an image failed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The disk has no partition with this index.
    #[error("{disk} has no partition {index}")]
    NoPartition {
        /// The drive or the image.
        disk: String,
        /// The index that the caller asked for.
        index: usize,
    },
    /// No partition of an accessible drive holds the path.
    #[error("no drive that this process can read holds {path:?}")]
    NoVolume {
        /// The path that the caller asked for.
        path: PathBuf,
    },
    /// The library does not write to a drive, only to an image.
    #[error("fsmnt does not write to {disk}")]
    ReadOnlyDrive {
        /// The drive.
        disk: String,
    },
    /// The members of a volume do not fit together.
    #[error(transparent)]
    Members(#[from] DeviceSetError),
    /// No driver could open the filesystem.
    #[error(transparent)]
    Filesystem(#[from] FsError),
    /// The filesystem of a drive could not be opened.
    #[error(transparent)]
    Device(#[from] OpenDeviceError),
}

impl DiskError {
    /// Returns whether the process has no right to read a drive or a file.
    ///
    /// A program can then ask for more rights, or for `fsmnt-proxy-server`.
    #[must_use]
    pub fn is_access_denied(&self) -> bool {
        is_access_denied(self)
    }
}

fn is_access_denied(error: &(dyn Error + 'static)) -> bool {
    // The source of a transparent error is the source of the error in it, so a
    // walk along the sources alone does not see that one.
    match error.downcast_ref() {
        Some(DiskError::Drive(inner)) => return is_access_denied(inner),
        Some(DiskError::Layout(inner)) => return is_access_denied(inner),
        Some(DiskError::Io(inner)) => return is_access_denied(inner),
        Some(DiskError::Filesystem(inner)) => return is_access_denied(inner),
        _ => {}
    }
    if let Some(DriveLayoutError::Drive(inner)) = error.downcast_ref() {
        return is_access_denied(inner);
    }
    matches!(error.downcast_ref(), Some(HostDriveError::AccessDenied))
        || matches!(error.downcast_ref(), Some(FsError::PermissionDenied(_)))
        || error
            .downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
        || error.source().is_some_and(is_access_denied)
}

/// Where the bytes of a disk are.
#[derive(Clone, Debug)]
enum Source {
    Drive(HostDriveId),
    Image(PathBuf),
}

/// A physical drive, or an image of one in a raw, EWF, VHD or VHDX file.
///
/// Both work in the same way, so a program for images is also a program for
/// drives.
///
/// ```rust,no_run
/// use fsmnt::Disk;
///
/// for partition in Disk::image("disk.vhdx").partitions()? {
///     let layout = partition.layout();
///     println!("{} {:?} {}", partition.index(), layout.detected, layout.size_bytes);
/// }
///
/// let mut volume = Disk::drive("0").open_partition(2)?;
/// let bytes = volume.read("Windows/win.ini")?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct Disk {
    source: Source,
    drivers: Option<Arc<DriverRegistry>>,
}

impl fmt::Debug for Disk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Disk")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for Disk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            Source::Drive(id) => write!(f, "drive {id}"),
            Source::Image(path) => write!(f, "{}", path.display()),
        }
    }
}

impl Disk {
    /// Lists the physical drives of this computer, also the ones that this
    /// process must not read.
    ///
    /// # Errors
    ///
    /// Returns an error if the system does not list its drives.
    pub fn drives() -> Result<Vec<HostDriveInfo>, DiskError> {
        Ok(HostDrives::enumerate_drives()?)
    }

    /// Names a drive by the identifier from [`drives`](Self::drives), such as
    /// `0`, `sda` or `disk2`. Nothing is opened yet.
    #[must_use]
    pub fn drive(id: impl Into<HostDriveId>) -> Self {
        Self {
            source: Source::Drive(id.into()),
            drivers: None,
        }
    }

    /// Names an image by its path. Nothing is opened yet.
    #[must_use]
    pub fn image(path: impl Into<PathBuf>) -> Self {
        Self {
            source: Source::Image(path.into()),
            drivers: None,
        }
    }

    /// Opens filesystems with these drivers instead of the
    /// [default ones](crate::drivers::default_registry).
    ///
    /// Use it to add a driver, or the credentials of a `BitLocker` volume.
    #[must_use]
    pub fn with_drivers(mut self, drivers: impl Into<Arc<DriverRegistry>>) -> Self {
        self.drivers = Some(drivers.into());
        self
    }

    /// Returns the partitions. A disk without a partition table has one, which
    /// is the whole disk.
    ///
    /// # Errors
    ///
    /// Returns an error if the disk cannot be read.
    pub fn partitions(&self) -> Result<Vec<Partition>, DiskError> {
        let (sector_size, partitions) = match &self.source {
            Source::Drive(id) => {
                let layout = drive_layout::<HostDrives>(id, DriveLayoutOptions::new())?;
                (layout.sector_size, layout.partitions)
            }
            Source::Image(path) => {
                let layout = image_layout(path)?;
                (layout.sector_size, layout.partitions)
            }
        };
        Ok(partitions
            .into_iter()
            .enumerate()
            .map(|(index, layout)| Partition {
                disk: self.clone(),
                index,
                sector_size,
                layout,
            })
            .collect())
    }

    /// Opens the filesystem of one partition.
    ///
    /// # Errors
    ///
    /// Returns an error if the partition does not exist, or if no driver can
    /// open its filesystem.
    pub fn open_partition(&self, index: usize) -> Result<Volume, DiskError> {
        self.open_volume(index, SourceSelection::Auto)
    }

    fn open_volume(&self, index: usize, view: SourceSelection) -> Result<Volume, DiskError> {
        let drivers = &self.registry();
        match &self.source {
            Source::Drive(id) => {
                let options = PartitionOpenOptions::new().with_source(view);
                Ok(
                    open_device_partition_with_options::<HostDrives>(id, index, drivers, options)?
                        .into(),
                )
            }
            Source::Image(path) => {
                // An image that is one filesystem has no table to look into.
                let options = match self.partitions()?.get(index) {
                    Some(partition) if partition.layout.ordinal.is_some() => {
                        ImageOpenOptions::new().with_partition(index)
                    }
                    Some(_) => ImageOpenOptions::new(),
                    None => return Err(self.no_partition(index)),
                };
                Ok(open_image_with_options(path, drivers, options)?.into())
            }
        }
    }

    fn registry(&self) -> Arc<DriverRegistry> {
        self.drivers
            .clone()
            .unwrap_or_else(|| Arc::new(crate::drivers::default_registry()))
    }

    /// Opens all bytes of the disk for reading. An image is decoded.
    ///
    /// # Errors
    ///
    /// Returns an error if the disk cannot be opened, or if the system does not
    /// tell the length of a drive.
    pub fn reader(&self) -> Result<Box<dyn DeviceReader>, DiskError> {
        match &self.source {
            Source::Drive(id) => {
                let info = HostDrives::get_drive_info(id)?;
                let length = info.size_bytes.ok_or_else(|| {
                    io::Error::other(format!("the length of {self} is not known"))
                })?;
                let sector_size = info
                    .sector_size
                    .unwrap_or(crate::layout::DEFAULT_SECTOR_SIZE);
                let drive = HostDrives::open_drive(id)?;
                Ok(Box::new(SectorReader::new(drive, length, sector_size)?))
            }
            Source::Image(path) => Ok(Box::new(ImageReader::open(path)?)),
        }
    }

    /// Opens all bytes of an image for reading and for changes. See
    /// [`ImageWriter`] for the formats, and for new images.
    ///
    /// # Errors
    ///
    /// Returns [`DiskError::ReadOnlyDrive`] for a drive, and another error if
    /// the image cannot be written.
    pub fn writer(&self) -> Result<Box<dyn DeviceWriter>, DiskError> {
        match &self.source {
            Source::Drive(_) => Err(DiskError::ReadOnlyDrive {
                disk: self.to_string(),
            }),
            Source::Image(path) => Ok(Box::new(ImageWriter::open(path)?)),
        }
    }

    fn no_partition(&self, index: usize) -> DiskError {
        DiskError::NoPartition {
            disk: self.to_string(),
            index,
        }
    }
}

/// One partition of a [`Disk`].
#[derive(Clone, Debug)]
pub struct Partition {
    disk: Disk,
    index: usize,
    sector_size: u32,
    layout: LayoutPartition,
}

impl Partition {
    /// Returns the disk that has the partition.
    #[must_use]
    pub const fn disk(&self) -> &Disk {
        &self.disk
    }

    /// Returns the index for [`Disk::open_partition`].
    #[must_use]
    pub const fn index(&self) -> usize {
        self.index
    }

    /// Returns the size of a logical sector, in bytes.
    #[must_use]
    pub const fn sector_size(&self) -> u32 {
        self.sector_size
    }

    /// Returns the place, the size, the type and the name.
    #[must_use]
    pub const fn layout(&self) -> &LayoutPartition {
        &self.layout
    }

    /// Returns the volumes that the system shows for a partition of a drive.
    /// There is more than one for some formats, and none for an image.
    ///
    /// # Errors
    ///
    /// Returns an error if the system does not list its volumes.
    pub fn system_volumes(&self) -> Result<Vec<LogicalVolume>, DiskError> {
        match &self.disk.source {
            Source::Drive(id) => {
                let extent =
                    PhysicalExtent::new(id.clone(), self.layout.offset, self.layout.size_bytes);
                Ok(HostDrives::logical_volumes(&extent)?)
            }
            Source::Image(_) => Ok(Vec::new()),
        }
    }

    /// Opens the filesystem.
    ///
    /// On a drive, this reads the volume that the system shows. An encrypted
    /// volume that the system has unlocked thus needs no key.
    ///
    /// # Errors
    ///
    /// Returns an error if no driver can open the filesystem, or if the system
    /// shows more than one volume: use
    /// [`open_system_volume`](Self::open_system_volume) then.
    pub fn open(&self) -> Result<Volume, DiskError> {
        self.disk.open_partition(self.index)
    }

    /// Opens the filesystem through one of the
    /// [`system_volumes`](Self::system_volumes).
    ///
    /// # Errors
    ///
    /// Returns an error if the volume does not belong to the partition, or if
    /// no driver can open its filesystem.
    pub fn open_system_volume(&self, id: &LogicalVolumeId) -> Result<Volume, DiskError> {
        self.disk
            .open_volume(self.index, SourceSelection::Logical(id.clone()))
    }

    /// Opens the bytes of the partition for reading, as they are on the disk.
    /// An encrypted partition stays encrypted.
    ///
    /// # Errors
    ///
    /// Returns an error if the disk cannot be opened.
    pub fn reader(&self) -> Result<Box<dyn DeviceReader>, DiskError> {
        Ok(Box::new(PartitionReader::new(
            self.disk.reader()?,
            self.layout.offset,
            self.layout.available_bytes(),
        )))
    }

    /// Opens the bytes of the partition for reading and for changes. It cannot
    /// write outside the partition.
    ///
    /// # Errors
    ///
    /// Returns an error if the disk is a drive, or if the image cannot be
    /// written.
    pub fn writer(&self) -> Result<Box<dyn DeviceWriter>, DiskError> {
        Ok(Box::new(PartitionReader::new(
            self.disk.writer()?,
            self.layout.offset,
            self.layout.available_bytes(),
        )))
    }

    /// Opens the filesystem for changes, through
    /// [`FilesystemDriver::open_writable`](crate::device::FilesystemDriver::open_writable).
    ///
    /// The drivers of this crate only read, so this is for a driver that the
    /// program adds with [`Disk::with_drivers`].
    ///
    /// # Errors
    ///
    /// Returns an error if the image cannot be written, or if no driver can
    /// write the filesystem.
    pub fn open_writable(&self) -> Result<Volume, DiskError> {
        let detected = self.layout.detected.unwrap_or(DetectedBootSector::Unknown);
        let filesystem = self.disk.registry().open_writable(
            self.writer()?,
            detected,
            &FilesystemOpenOptions::new(),
        )?;
        Ok(Volume::opened(
            filesystem,
            detected,
            self.layout.available_bytes(),
        ))
    }

    /// Opens the partition as one member of a volume on several disks.
    fn member(&self) -> Result<DeviceMember, DiskError> {
        let sector = u64::from(self.sector_size);
        let length = self.layout.available_bytes() / sector * sector;
        let identity = match &self.disk.source {
            Source::Drive(id) => SourceMemberId::Physical(PhysicalExtent::new(
                id.clone(),
                self.layout.offset,
                length,
            )),
            Source::Image(path) => {
                SourceMemberId::Synthetic(format!("{}@{}", path.display(), self.layout.offset))
            }
        };
        let reader = PartitionReader::new(self.disk.reader()?, self.layout.offset, length);
        Ok(DeviceMember::new(
            identity,
            Box::new(reader),
            length,
            self.sector_size,
        )?)
    }
}

#[cfg(test)]
mod tests;
