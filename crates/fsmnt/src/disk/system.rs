use std::ffi::{OsStr, OsString};
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

use fsmnt_device::{HostDriveError, HostDriveId, LogicalVolume};
use tracing::warn;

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
    /// it must not read, and a warning names a drive that gives an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the system does not list its drives, or if no drive
    /// could be read.
    pub fn list() -> Result<Vec<Self>, DiskError> {
        let found = Found::on_all_drives()?;
        if found.volumes.is_empty() {
            if let Some((_, error)) = found.unread.into_iter().next() {
                return Err(error);
            }
            if found.is_denied {
                return Err(HostDriveError::AccessDenied.into());
            }
        }
        Ok(found.volumes)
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
        let found = Found::on_all_drives()?;
        // A volume can be mounted below another one, so the longest mount point
        // is the right one.
        found
            .volumes
            .into_iter()
            .filter_map(|volume| {
                let depth = volume.mount_point_above(&path)?.components().count();
                Some((depth, volume))
            })
            .max_by_key(|(depth, _)| *depth)
            .map(|(_, volume)| volume)
            .ok_or(if found.is_denied {
                HostDriveError::AccessDenied.into()
            } else {
                let unread = found.unread.into_iter().map(|(drive, _)| drive);
                DiskError::NoVolume {
                    path,
                    unread: unread.collect(),
                }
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

/// What a look at all drives gave.
#[derive(Debug, Default)]
struct Found {
    volumes: Vec<SystemVolume>,
    /// Whether there is a drive that this process must not read.
    is_denied: bool,
    /// The drives whose partitions could not be read, and why.
    unread: Vec<(HostDriveId, DiskError)>,
}

impl Found {
    fn on_all_drives() -> Result<Self, DiskError> {
        let mut found = Self::default();
        for info in Disk::drives()? {
            if !info.accessible {
                found.is_denied = true;
                continue;
            }
            // One damaged drive must not hide the volumes of the others.
            match Disk::drive(info.id.clone()).partitions() {
                Ok(partitions) => partitions.iter().for_each(|each| found.add(each)),
                Err(error) => {
                    warn!(drive = %info.id, %error, "skipped a drive");
                    found.unread.push((info.id, error));
                }
            }
        }
        Ok(found)
    }

    fn add(&mut self, partition: &Partition) {
        for volume in partition.system_volumes().into_iter().flatten() {
            if self
                .volumes
                .iter()
                .all(|known| known.volume.id() != volume.id())
            {
                self.volumes.push(SystemVolume {
                    partition: partition.clone(),
                    volume,
                });
            }
        }
    }
}

/// Makes a path complete, in the form of the mount points. Windows also has the
/// forms `\\?\C:\` and `\\?\UNC\server\share\`, for example from [`canonicalize`](Path::canonicalize).
pub(super) fn plain_path(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Ok(path);
    };
    let mut plain = match prefix.kind() {
        Prefix::VerbatimDisk(letter) => PathBuf::from(format!("{}:\\", char::from(letter))),
        Prefix::VerbatimUNC(server, share) => {
            let mut root = OsString::from(r"\\");
            root.extend([server, OsStr::new("\\"), share, OsStr::new("\\")]);
            PathBuf::from(root)
        }
        _ => return Ok(path),
    };
    plain.extend(components.filter(|component| *component != Component::RootDir));
    Ok(plain)
}
