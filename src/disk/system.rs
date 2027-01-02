use std::path::{Path, PathBuf};

use fsmnt_device::{HostDriveError, HostDriveId, LogicalVolume};

use super::{Disk, DiskError, Partition, Volume};

/// A volume as the system shows it, such as `C:` or `/home`.
///
/// The system can put a volume together from more than one partition, for
/// example with Storage Spaces, LVM or a RAID. It is then still one volume.
#[derive(Clone, Debug)]
pub struct SystemVolume {
    /// A partition that holds a part of the volume.
    partition: Partition,
    volume: LogicalVolume,
}

impl SystemVolume {
    /// Lists the volumes on the physical drives that this process can read.
    /// Each volume is in the list one time.
    ///
    /// # Errors
    ///
    /// Returns an error if the system does not list its drives, or if this
    /// process must not read any of them.
    pub fn list() -> Result<Vec<Self>, DiskError> {
        let mut volumes: Vec<Self> = Vec::new();
        let mut is_denied = false;
        let drives = Disk::drives()?;
        for info in &drives {
            if !info.accessible {
                is_denied = true;
                continue;
            }
            // One damaged drive must not hide the volumes of the others.
            for partition in Disk::drive(info.id.clone())
                .partitions()
                .into_iter()
                .flatten()
            {
                for volume in partition.system_volumes().into_iter().flatten() {
                    if volumes.iter().all(|known| known.volume.id() != volume.id()) {
                        volumes.push(Self {
                            partition: partition.clone(),
                            volume,
                        });
                    }
                }
            }
        }
        if volumes.is_empty() && is_denied {
            return Err(HostDriveError::AccessDenied.into());
        }
        Ok(volumes)
    }

    /// Finds the volume that holds `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if the volumes cannot be listed, or if none of them
    /// holds the path.
    pub fn containing(path: impl AsRef<Path>) -> Result<Self, DiskError> {
        let path = std::path::absolute(path)?;
        let volumes = Self::list()?;
        // A volume can be mounted below another one, so the longest mount point
        // is the right one.
        volumes
            .into_iter()
            .filter_map(|volume| Some((volume.depth_over(&path)?, volume)))
            .max_by_key(|(depth, _)| *depth)
            .map(|(_, volume)| volume)
            .ok_or(DiskError::NoVolume { path })
    }

    /// The number of names in the longest mount point above `path`.
    fn depth_over(&self, path: &Path) -> Option<usize> {
        self.volume
            .mount_points()
            .iter()
            .filter(|point| path.starts_with(point))
            .map(|point| point.components().count())
            .max()
    }

    /// Returns where the system shows the volume. It can be nowhere.
    #[must_use]
    pub fn mount_points(&self) -> &[PathBuf] {
        self.volume.mount_points()
    }

    /// Returns the length of the volume in bytes, if the system tells.
    #[must_use]
    pub const fn size_bytes(&self) -> Option<u64> {
        self.volume.length()
    }

    /// Returns the drives that hold the volume.
    #[must_use]
    pub fn drives(&self) -> Vec<&HostDriveId> {
        let mut drives: Vec<_> = self
            .volume
            .backing_extents()
            .iter()
            .map(fsmnt_device::PhysicalExtent::drive)
            .collect();
        drives.dedup();
        drives
    }

    /// Returns the description from the system.
    #[must_use]
    pub const fn volume(&self) -> &LogicalVolume {
        &self.volume
    }

    /// Opens the filesystem. It reads the blocks of the volume and not the
    /// files that the system shows.
    ///
    /// # Errors
    ///
    /// Returns an error if no driver can open the filesystem.
    pub fn open(&self) -> Result<Volume, DiskError> {
        self.partition.open_system_volume(self.volume.id())
    }
}
