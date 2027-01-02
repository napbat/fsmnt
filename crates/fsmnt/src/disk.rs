//! Drives, images, partitions and volumes as objects.
//!
//! This is the short way into the library. The functions of the crate root,
//! such as [`open_image_with_options`], take more options for damaged media.

mod error;
mod managed;
mod partition;
mod system;
mod volume;

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use fsmnt_device::{
    DeviceMember, HostDriveEnumerator as _, HostDriveId, HostDriveInfo, ReadAt, SectorReader,
    SourceMemberId, SourceSelection, WriteAt,
};
use fsmnt_driver_api::DriverRegistry;
use fsmnt_image::{ImageReader, ImageWriter};

use crate::{
    DriveLayoutOptions, HostDrives, ImageOpenOptions, PartitionOpenOptions, drive_layout,
    image_layout, open_device_partition_with_options, open_image_with_options,
};

pub use error::{DiskError, SelectVolumeError};
pub use managed::{ManagedVolume, ManagedVolumes};
pub use partition::Partition;
pub use system::SystemVolume;
pub use volume::Volume;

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
    pub fn reader(&self) -> Result<Box<dyn ReadAt>, DiskError> {
        match &self.source {
            Source::Drive(id) => {
                let info = HostDrives::get_drive_info(id)?;
                let length = info.size_bytes.ok_or_else(|| DiskError::UnknownLength {
                    disk: self.to_string(),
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
    /// [`ImageWriter`] for the formats, and for new images. Changes of a differencing
    /// image go only to its top file.
    ///
    /// Call `flush` to make the changes durable. The drop closes the image cleanly, but it
    /// cannot tell about an error.
    ///
    /// # Errors
    ///
    /// Returns [`DiskError::ReadOnlyDrive`] for a drive, and another error if
    /// the image cannot be written.
    pub fn writer(&self) -> Result<Box<dyn WriteAt>, DiskError> {
        match &self.source {
            Source::Drive(_) => Err(DiskError::ReadOnlyDrive {
                disk: self.to_string(),
            }),
            Source::Image(path) => Ok(Box::new(ImageWriter::open(path)?)),
        }
    }

    /// Returns the size of a logical sector in bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the disk cannot be read.
    pub fn sector_size(&self) -> Result<u32, DiskError> {
        let sector_size = match &self.source {
            Source::Drive(id) => HostDrives::get_drive_info(id)?.sector_size,
            Source::Image(path) => Some(image_layout(path)?.sector_size),
        };
        Ok(sector_size.unwrap_or(crate::layout::DEFAULT_SECTOR_SIZE))
    }

    /// Opens the whole disk as one member of a volume on several disks.
    fn member(&self) -> Result<DeviceMember, DiskError> {
        let reader = self.reader()?;
        let length = reader.size()?;
        let identity = SourceMemberId::Synthetic(self.to_string());
        let sector_size = self.sector_size()?;
        Ok(DeviceMember::new(identity, reader, length, sector_size)?)
    }

    fn no_partition(&self, index: usize) -> DiskError {
        DiskError::NoPartition {
            disk: self.to_string(),
            index,
        }
    }
}

#[cfg(test)]
mod tests;
