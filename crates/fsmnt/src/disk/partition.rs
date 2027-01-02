//! One partition of a disk.

use fsmnt_device::{
    DetectedBootSector, DeviceMember, HostVolumeResolver as _, LogicalVolume, LogicalVolumeId,
    PartitionReader, PhysicalExtent, ReadAt, SourceMemberId, SourceSelection, WriteAt,
};
use fsmnt_driver_api::FilesystemOpenOptions;

use super::{Disk, DiskError, Source, Volume};
use crate::{HostDrives, LayoutPartition};

/// One partition of a [`Disk`].
#[derive(Clone, Debug)]
pub struct Partition {
    pub(super) disk: Disk,
    pub(super) index: usize,
    pub(super) sector_size: u32,
    pub(super) layout: LayoutPartition,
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

    /// Returns whether a driver of the [disk](Disk::with_drivers) is for the content of the
    /// partition.
    ///
    /// It can still need a key. A `BitLocker` partition needs its driver, which is not one of
    /// the default drivers. But [`open`](Self::open) reads a partition of a drive without it
    /// if the system has unlocked the volume.
    #[must_use]
    pub fn has_driver(&self) -> bool {
        let detected = self.layout.detected;
        detected.is_some_and(|detected| self.disk.registry().supports(detected))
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
    pub fn reader(&self) -> Result<Box<dyn ReadAt>, DiskError> {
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
    pub fn writer(&self) -> Result<Box<dyn WriteAt>, DiskError> {
        Ok(Box::new(PartitionReader::new(
            self.disk.writer()?,
            self.layout.offset,
            self.layout.available_bytes(),
        )))
    }

    /// Opens the filesystem for changes, through
    /// [`FilesystemDriver::open_writable`](crate::driver::FilesystemDriver::open_writable).
    ///
    /// Not each driver can write. Drop the volume when the changes are complete,
    /// because some formats mark the filesystem as clean then.
    ///
    /// # Errors
    ///
    /// Returns an error if the image cannot be written, or if no driver can
    /// write the filesystem.
    pub fn open_writable(&self) -> Result<Volume, DiskError> {
        self.open_writable_with_options(&FilesystemOpenOptions::new())
    }

    /// Opens the filesystem for changes with filesystem options, for example for
    /// [a repair](FilesystemOpenOptions::with_repair) before the first change.
    ///
    /// # Errors
    ///
    /// See [`open_writable`](Self::open_writable). Also returns an error if the driver
    /// does not support the options.
    pub fn open_writable_with_options(
        &self,
        options: &FilesystemOpenOptions,
    ) -> Result<Volume, DiskError> {
        let detected = self.layout.detected.unwrap_or(DetectedBootSector::Unknown);
        let filesystem = self
            .disk
            .registry()
            .open_writable(self.writer()?, detected, options)?;
        Ok(Volume::opened(
            filesystem,
            detected,
            self.layout.available_bytes(),
        ))
    }

    /// Opens the partition as one member of a volume on several disks.
    pub(super) fn member(&self) -> Result<DeviceMember, DiskError> {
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
