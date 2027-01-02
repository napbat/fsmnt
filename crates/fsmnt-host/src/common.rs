//! What the code for each system shares.

use std::fs::File;
use std::io;

use fsmnt_device::{
    HostDriveBusType, HostDriveError, HostDriveInfo, HostDriveResult, LogicalVolume, PhysicalExtent,
};
use fsmnt_hostfile::HostFile;
use fsmnt_proxy::open_with_proxy_fallback;
use tracing::debug;

#[cfg(target_os = "linux")]
use crate::linux::device_length;
#[cfg(target_os = "macos")]
use crate::macos::device_length;
#[cfg(windows)]
use crate::windows::device_length;

/// What a user must do to read a drive that the system protects.
const ACCESS_DENIED: &str = if cfg!(windows) {
    "Access denied (start fsmnt-proxy-server as Administrator)"
} else {
    "Access denied (start fsmnt-proxy-server as root)"
};

/// The drives and the logical volumes of this computer.
///
/// It implements [`HostDriveEnumerator`](fsmnt_device::HostDriveEnumerator) and
/// [`HostVolumeResolver`](fsmnt_device::HostVolumeResolver). The identifier of a
/// drive depends on the system:
///
/// - Linux: the name of the block device, such as `"sda"` or `"nvme0n1"`.
/// - macOS: the BSD name, such as `"disk0"`.
/// - Windows: the number of the `PhysicalDrive`, such as `"0"`.
#[derive(Clone, Copy, Debug, Default)]
pub struct HostDrives;

#[cfg(unix)]
impl HostDrives {
    /// Open a physical drive for **read-only** raw access by path
    /// (e.g., `"/dev/sda"` or `"/dev/disk0"`).
    ///
    /// Uses `O_RDONLY | O_NONBLOCK`, so that the kernel starts no automount and
    /// no check of the medium. If a direct open is denied, it tries the default
    /// `fsmnt-proxy-server`.
    ///
    /// # Errors
    ///
    /// Returns [`HostDriveError::AccessDenied`] if the caller lacks
    /// permission to open the device, [`HostDriveError::NotFound`] if the
    /// device node does not exist, or [`HostDriveError::Io`] for any other
    /// I/O failure.
    pub fn open_drive_path(path: &str) -> HostDriveResult<HostFile> {
        open_device(path)
    }
}

/// Opens a device **read-only**: first directly, and with the default
/// `fsmnt-proxy-server` if the system denies that.
pub(crate) fn open_device(path: &str) -> HostDriveResult<HostFile> {
    let handle = open_with_proxy_fallback(path).map_err(|error| match error.kind() {
        io::ErrorKind::PermissionDenied => HostDriveError::AccessDenied,
        io::ErrorKind::NotFound => HostDriveError::NotFound(path.to_string()),
        _ => HostDriveError::Io(error),
    })?;
    let device = HostFile::from(File::from(handle));
    let length = device_length(&device).unwrap_or(u64::MAX);
    Ok(device.with_length(length))
}

/// Opens the block view that the system has of a volume.
pub(crate) fn open_volume(volume: &LogicalVolume) -> HostDriveResult<HostFile> {
    open_device(&volume.device_path().to_string_lossy())
}

/// What a system tells about the hardware of a drive.
#[derive(Debug, Default)]
pub(crate) struct DriveProperties {
    pub(crate) model: Option<String>,
    pub(crate) serial_number: Option<String>,
    pub(crate) bus_type: Option<HostDriveBusType>,
    /// Whether the medium is removable, as of a card reader.
    pub(crate) removable_medium: Option<bool>,
}

impl DriveProperties {
    pub(crate) fn add_to(self, info: &mut HostDriveInfo) {
        info.model = self.model;
        info.serial_number = self.serial_number;
        info.bus_type = self.bus_type;
        // The systems say "no" for a USB disk, because its medium stays in it. But
        // the whole drive is removable.
        let is_usb = self.bus_type == Some(HostDriveBusType::Usb);
        info.removable = Some(is_usb || self.removable_medium.unwrap_or(false));
    }
}

/// Records that a drive is there but cannot be read.
pub(crate) fn set_access_error(info: &mut HostDriveInfo, error: &HostDriveError) {
    info.accessible = false;
    info.access_error = Some(match error {
        HostDriveError::AccessDenied => ACCESS_DENIED.to_string(),
        error => error.to_string(),
    });
}

pub(crate) fn log_drives(drives: &[HostDriveInfo]) {
    debug!(count = drives.len(), "enumerated physical drives");
    for drive in drives {
        debug!(
            drive = %drive.id,
            size_bytes = ?drive.size_bytes,
            accessible = drive.accessible,
            "physical drive"
        );
    }
}

pub(crate) fn log_volumes(extent: &PhysicalExtent, volumes: &[LogicalVolume]) {
    debug!(
        drive = %extent.drive(),
        offset = extent.offset(),
        count = volumes.len(),
        "logical-volume candidates for extent"
    );
    for volume in volumes {
        debug!(
            volume = %volume.id(),
            mount_points = ?volume.mount_points(),
            "logical-volume candidate"
        );
    }
}

/// Adds the sizes that a system reported to a volume.
pub(crate) fn with_sizes(
    mut volume: LogicalVolume,
    length: Option<u64>,
    sector_size: Option<u32>,
) -> LogicalVolume {
    if let Some(length) = length {
        volume = volume.with_length(length);
    }
    if let Some(sector_size) = sector_size {
        volume = volume.with_sector_size(sector_size);
    }
    volume
}

#[cfg(test)]
mod tests {
    use fsmnt_device::{HostDriveEnumerator, HostDriveId, HostVolumeResolver};

    use super::*;

    /// Each system must have both parts of the interface.
    const _: fn() -> HostDriveResult<Vec<HostDriveInfo>> =
        <HostDrives as HostDriveEnumerator>::enumerate_drives;
    const _: fn(&PhysicalExtent) -> HostDriveResult<Vec<LogicalVolume>> =
        <HostDrives as HostVolumeResolver>::logical_volumes;

    #[test]
    fn a_usb_disk_is_removable() {
        for (bus_type, removable_medium, expected) in [
            (Some(HostDriveBusType::Usb), Some(false), true),
            (Some(HostDriveBusType::Sata), Some(false), false),
            (Some(HostDriveBusType::Sd), Some(true), true),
            (None, None, false),
        ] {
            let mut info = HostDriveInfo::new(HostDriveId::new("0"), "drive".into());
            DriveProperties {
                bus_type,
                removable_medium,
                ..DriveProperties::default()
            }
            .add_to(&mut info);
            assert_eq!(info.removable, Some(expected), "{bus_type:?}");
        }
    }

    #[test]
    fn a_missing_device_is_not_found() {
        let directory = std::env::temp_dir().join("fsmnt-host-no-such-device");
        let result = open_device(&directory.to_string_lossy());
        assert!(
            matches!(result, Err(HostDriveError::NotFound(_))),
            "{result:?}"
        );
    }
}
