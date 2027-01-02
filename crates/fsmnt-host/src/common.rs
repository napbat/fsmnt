//! What the code for each system shares.

use std::fs::File;
use std::io;

use fsmnt_device::{
    HostDriveBusType, HostDriveError, HostDriveInfo, HostDriveResult, LogicalVolume,
    PhysicalExtent, ReadAt as _, SectorError, SectorReader,
};
use fsmnt_hostfile::HostFile;
use fsmnt_proxy::open_with_proxy_fallback;
use tracing::debug;

#[cfg(target_os = "linux")]
use crate::linux::{device_length, request_rules};
#[cfg(target_os = "macos")]
use crate::macos::{device_length, request_rules};
#[cfg(windows)]
use crate::windows::{device_length, request_rules};

/// A drive or a volume, open for reading. It reads any bytes, although the system
/// can refuse a request that is not for whole sectors.
pub type HostDevice = SectorReader<HostFile>;

/// What the system demands of each request to a device.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RequestRules {
    /// The offset and the length are a multiple of it.
    pub(crate) sector_size: u32,
    /// The address of the buffer is a multiple of it.
    pub(crate) alignment: usize,
}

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
    pub fn open_drive_path(path: &str) -> HostDriveResult<HostDevice> {
        open_reader(path)
    }
}

/// Opens a device for questions to the system. [`open_reader`] is for its content.
///
/// The access is **read-only**: first directly, and with the default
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

/// Opens a device to read its content.
pub(crate) fn open_reader(path: &str) -> HostDriveResult<HostDevice> {
    let device = open_device(path)?;
    let rules = request_rules(&device);
    any_bytes(device, rules).map_err(|error| HostDriveError::Io(error.into()))
}

/// Makes requests for any bytes possible.
fn any_bytes(device: HostFile, rules: RequestRules) -> Result<HostDevice, SectorError> {
    let length = match device.size() {
        Ok(u64::MAX) | Err(_) => u64::MAX,
        // The system cannot read a part of a sector at the end.
        Ok(length) => length - length % u64::from(rules.sector_size),
    };
    SectorReader::new(device, length, rules.sector_size)?.with_alignment(rules.alignment)
}

/// Opens the block view that the system has of a volume.
pub(crate) fn open_volume(volume: &LogicalVolume) -> HostDriveResult<HostDevice> {
    open_reader(&volume.device_path().to_string_lossy())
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

    /// Windows treats a file without its cache as it treats a raw drive: it refuses
    /// a part of a sector, and a buffer that is not aligned.
    #[cfg(windows)]
    #[test]
    fn a_device_with_strict_requests_reads_any_bytes() {
        use std::os::windows::fs::OpenOptionsExt as _;

        use windows::Win32::Storage::FileSystem::{FILE_FLAG_NO_BUFFERING, FILE_FLAG_OVERLAPPED};

        const SECTOR: usize = 4096;
        let path = std::env::temp_dir().join(format!("fsmnt-host-{}", std::process::id()));
        let content: Vec<u8> = (0..=250).cycle().take(4 * SECTOR).collect();
        std::fs::write(&path, &content).expect("write the file");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags((FILE_FLAG_NO_BUFFERING | FILE_FLAG_OVERLAPPED).0)
            .open(&path)
            .expect("open the file");
        let file = HostFile::from(file);
        assert!(file.read_at(0, &mut [0; 8]).is_err(), "not a strict file");

        let rules = RequestRules {
            sector_size: 4096,
            alignment: request_rules(&file).alignment,
        };
        let device = any_bytes(file, rules).expect("the rules are valid");
        for shift in 0..8 {
            for (offset, length) in [(0, 8), (512, 92), (1, SECTOR), (4095, 2 * SECTOR + 3)] {
                let mut memory = vec![0; shift + length];
                let position = u64::try_from(offset).expect("a small offset");
                let output = &mut memory[shift..];
                device.read_exact_at(position, output).expect("read");
                assert_eq!(output, &content[offset..offset + length]);
            }
        }
        drop(device);
        std::fs::remove_file(&path).expect("remove the file");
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
