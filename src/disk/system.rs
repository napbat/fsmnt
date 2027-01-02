use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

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
    /// Each volume is in the list one time. [`Disk::drives`] tells which drives
    /// it cannot read.
    ///
    /// # Errors
    ///
    /// Returns an error if the system does not list its drives, or if this
    /// process must not read any of them.
    pub fn list() -> Result<Vec<Self>, DiskError> {
        let (volumes, is_denied) = Self::list_readable()?;
        if volumes.is_empty() && is_denied {
            return Err(HostDriveError::AccessDenied.into());
        }
        Ok(volumes)
    }

    /// Also returns whether there is a drive that this process must not read.
    fn list_readable() -> Result<(Vec<Self>, bool), DiskError> {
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
        Ok((volumes, is_denied))
    }

    /// Finds the volume that holds `path`.
    ///
    /// It does not follow a symbolic link in the path. Use
    /// [`canonicalize`](Path::canonicalize) before for that.
    ///
    /// # Errors
    ///
    /// Returns an error if the volumes cannot be listed, or if none of them
    /// holds the path. If the path can be on a drive that this process must not
    /// read, [`DiskError::is_access_denied`] is true for the error.
    pub fn containing(path: impl AsRef<Path>) -> Result<Self, DiskError> {
        let path = plain_path(path.as_ref())?;
        let (volumes, is_denied) = Self::list_readable()?;
        // A volume can be mounted below another one, so the longest mount point
        // is the right one.
        volumes
            .into_iter()
            .filter_map(|volume| {
                let depth = volume.mount_point_above(&path)?.components().count();
                Some((depth, volume))
            })
            .max_by_key(|(depth, _)| *depth)
            .map(|(_, volume)| volume)
            .ok_or(if is_denied {
                HostDriveError::AccessDenied.into()
            } else {
                DiskError::NoVolume { path }
            })
    }

    /// Returns the longest mount point that holds `path`, which is a complete
    /// path.
    fn mount_point_above(&self, path: &Path) -> Option<&Path> {
        self.mount_points()
            .iter()
            .filter(|point| path.starts_with(point))
            .max_by_key(|point| point.components().count())
            .map(PathBuf::as_path)
    }

    /// Splits `path` into the mount point of the volume and the path below it.
    /// The second one is for [`FsTree::find`](crate::FsTree::find) and for the
    /// functions of [`TargetFilesystem`](crate::TargetFilesystem).
    ///
    /// It is `None` if the volume does not hold the path, or if a name in it is
    /// not Unicode.
    #[must_use]
    pub fn split_path(&self, path: impl AsRef<Path>) -> Option<(&Path, String)> {
        let path = plain_path(path.as_ref()).ok()?;
        let mount_point = self.mount_point_above(&path)?;
        let below = path.strip_prefix(mount_point).ok()?;
        let names: Option<Vec<&str>> = below.iter().map(|name| name.to_str()).collect();
        Some((mount_point, names?.join("/")))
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

/// Makes a path complete, in the form of the mount points. Windows also has the
/// form `\\?\C:\`, for example from [`canonicalize`](Path::canonicalize).
pub(super) fn plain_path(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Ok(path);
    };
    let Prefix::VerbatimDisk(letter) = prefix.kind() else {
        return Ok(path);
    };
    let mut plain = PathBuf::from(format!("{}:\\", char::from(letter)));
    plain.extend(components.filter(|component| *component != Component::RootDir));
    Ok(plain)
}
