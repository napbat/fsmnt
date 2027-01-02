use std::fmt;
use std::io::{self, SeekFrom};
use std::ops::{Deref, DerefMut};
use std::path::Path;

use fsmnt_device::{
    DetectedBootSector, DeviceMember, DeviceReader, DeviceSet, SourceMemberId,
    detect_boot_sector_within,
};
use fsmnt_driver_api::{DriverRegistry, FilesystemOpenOptions};
use fsmnt_vfs::TargetFilesystem;

use super::{DiskError, Partition, SystemVolume};
use crate::{OpenedImage, OpenedPartition};

/// An open filesystem.
///
/// It gives access to all functions of [`TargetFilesystem`], for example
/// [`read`](TargetFilesystem::read), [`read_dir`](TargetFilesystem::read_dir)
/// and [`tree`](TargetFilesystem::tree):
///
/// ```rust,no_run
/// use fsmnt::Volume;
///
/// let tree = Volume::containing("C:\\")?.tree()?;
/// let largest = tree.entries().max_by_key(|entry| entry.metadata().allocated);
/// if let Some(file) = largest {
///     println!("{} {:?}", file.path(), file.metadata().allocated);
/// }
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct Volume {
    filesystem: Box<dyn TargetFilesystem>,
    format: Option<DetectedBootSector>,
    size_bytes: Option<u64>,
}

impl fmt::Debug for Volume {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Volume")
            .field("format", &self.format)
            .field("size_bytes", &self.size_bytes)
            .finish_non_exhaustive()
    }
}

impl Volume {
    /// Opens the volume of this computer that holds `path`, such as `C:\` or
    /// `/home`. It reads the volume itself and not through the system.
    ///
    /// # Errors
    ///
    /// Returns an error if this process must not read the drive, if the volume
    /// is not on a physical drive, or if no driver can open its filesystem.
    pub fn containing(path: impl AsRef<Path>) -> Result<Self, DiskError> {
        SystemVolume::containing(path)?.open()
    }

    /// Opens a filesystem that is on several partitions, such as Btrfs with
    /// more than one device. The partitions can be on different drives and
    /// images. The first one tells the format.
    ///
    /// The drivers are the ones of the first partition.
    ///
    /// # Errors
    ///
    /// Returns an error if `members` is empty, if a partition is in it two
    /// times, or if no driver can open the filesystem.
    pub fn from_members(members: &[Partition]) -> Result<Self, DiskError> {
        let Some((first, others)) = members.split_first() else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        };
        let mut devices = DeviceSet::new(first.member()?);
        for member in others {
            devices.push(member.member()?)?;
        }
        Self::from_devices(
            devices,
            &first.disk().registry(),
            &FilesystemOpenOptions::new(),
        )
    }

    /// Opens the filesystem in any bytes, for example in an
    /// [`AssembledVolume`](crate::device::AssembledVolume) of a RAID, or in a
    /// source that only this program knows.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes cannot be read, or if no driver can open
    /// the filesystem.
    pub fn from_reader(
        reader: impl DeviceReader + 'static,
        drivers: &DriverRegistry,
    ) -> Result<Self, DiskError> {
        Self::from_reader_with_options(reader, drivers, &FilesystemOpenOptions::new())
    }

    /// Does the same as [`from_reader`](Self::from_reader), with options for the
    /// driver.
    ///
    /// # Errors
    ///
    /// Returns an error if the bytes cannot be read, if the driver does not
    /// have an option, or if no driver can open the filesystem.
    pub fn from_reader_with_options(
        mut reader: impl DeviceReader + 'static,
        drivers: &DriverRegistry,
        options: &FilesystemOpenOptions,
    ) -> Result<Self, DiskError> {
        let length = reader.seek(SeekFrom::End(0))?;
        reader.seek(SeekFrom::Start(0))?;
        let member = DeviceMember::new(
            SourceMemberId::Synthetic("reader".to_string()),
            Box::new(reader),
            length,
            crate::layout::DEFAULT_SECTOR_SIZE,
        )?;
        Self::from_devices(DeviceSet::new(member), drivers, options)
    }

    fn from_devices(mut devices: DeviceSet, drivers: &DriverRegistry) -> Result<Self, DiskError> {
        let is_single = devices.len() == 1;
        let primary = devices.primary_mut();
        let length = primary.length();
        let detected = detect_boot_sector_within(primary.reader_mut(), 0, length)?;
        primary.reader_mut().seek(SeekFrom::Start(0))?;
        let opened = drivers.open_devices_with_options_resolved(
            devices,
            detected,
            &FilesystemOpenOptions::new(),
        )?;
        Ok(Self {
            size_bytes: if is_single {
                Some(length)
            } else {
                opened.filesystem.total_size()
            },
            filesystem: opened.filesystem,
            format: Some(opened.detected),
        })
    }

    pub(super) fn opened(
        filesystem: Box<dyn TargetFilesystem>,
        format: DetectedBootSector,
        size_bytes: u64,
    ) -> Self {
        Self {
            filesystem,
            format: Some(format),
            size_bytes: Some(size_bytes),
        }
    }

    /// Makes a volume from a filesystem of the program itself, or from a
    /// [`DirFilesystem`](crate::DirFilesystem).
    #[must_use]
    pub fn new(filesystem: impl TargetFilesystem + 'static) -> Self {
        Self {
            size_bytes: filesystem.total_size(),
            filesystem: Box::new(filesystem),
            format: None,
        }
    }

    /// Returns the format of the filesystem. It is `None` for a volume from
    /// [`new`](Self::new).
    #[must_use]
    pub const fn format(&self) -> Option<DetectedBootSector> {
        self.format
    }

    /// Returns the length of the volume in bytes, if it is known.
    #[must_use]
    pub const fn size_bytes(&self) -> Option<u64> {
        self.size_bytes
    }

    /// Returns the filesystem alone.
    #[must_use]
    pub fn into_filesystem(self) -> Box<dyn TargetFilesystem> {
        self.filesystem
    }

    /// Mounts the volume, and waits until somebody unmounts it. See
    /// [`mount`](crate::mount).
    ///
    /// # Errors
    ///
    /// Returns an error if the system does not mount the volume.
    #[cfg(feature = "mount")]
    pub fn mount(
        self,
        mountpoint: &str,
        config: &crate::MountConfig,
        on_mount: impl FnOnce(),
    ) -> Result<(), crate::MountError> {
        crate::mount(self.filesystem, mountpoint, config, on_mount)
    }
}

impl Deref for Volume {
    type Target = dyn TargetFilesystem;

    fn deref(&self) -> &Self::Target {
        self.filesystem.as_ref()
    }
}

impl DerefMut for Volume {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.filesystem.as_mut()
    }
}

impl From<OpenedImage> for Volume {
    fn from(opened: OpenedImage) -> Self {
        Self {
            filesystem: opened.filesystem,
            format: Some(opened.detected),
            size_bytes: Some(opened.size_bytes),
        }
    }
}

impl From<OpenedPartition> for Volume {
    fn from(opened: OpenedPartition) -> Self {
        Self {
            filesystem: opened.filesystem,
            format: Some(opened.detected),
            size_bytes: (opened.size_bytes > 0).then_some(opened.size_bytes),
        }
    }
}
