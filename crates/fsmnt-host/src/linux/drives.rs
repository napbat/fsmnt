//! Linux physical drive enumeration and raw access.
//!
//! Enumerates physical drives (block devices) via sysfs (`/sys/block`) and
//! opens the corresponding `/dev` nodes for **read-only** raw access,
//! implementing [`HostDriveEnumerator`] for Linux.
//!
//! Devices are opened with `O_RDONLY | O_NONBLOCK` to prevent kernel
//! side-effects.  Opening raw block devices typically requires root
//! privileges (or membership in the `disk` group); drives that cannot be
//! opened are reported by enumeration with `accessible = false` rather
//! than being omitted.

use std::fs;
use std::path::{Path, PathBuf};

use fsmnt_device::{
    HostDriveBusType, HostDriveEnumerator, HostDriveError, HostDriveId, HostDriveInfo,
    HostDriveResult,
};
use fsmnt_hostfile::HostFile;

use super::{device_length, sysfs};
use crate::common::{DriveProperties, log_drives, open_device, open_reader, set_access_error};
use crate::{HostDevice, HostDrives};

impl HostDriveEnumerator for HostDrives {
    type Reader = HostDevice;

    fn enumerate_drives() -> HostDriveResult<Vec<HostDriveInfo>> {
        let block_dir = Path::new("/sys/block");
        if !block_dir.exists() {
            return Ok(Vec::new());
        }
        let drives: Vec<_> = fs::read_dir(block_dir)?
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| is_physical_disk_name(name))
            .filter_map(|name| Self::get_drive_info(&HostDriveId::new(name)).ok())
            .collect();
        log_drives(&drives);
        Ok(drives)
    }

    fn get_drive_info(id: &HostDriveId) -> HostDriveResult<HostDriveInfo> {
        let name = id.as_str();
        let dev_path = format!("/dev/{name}");
        let sys_path = Path::new("/sys/block").join(name);
        if !sys_path.exists() {
            return Err(HostDriveError::NotFound(name.to_string()));
        }

        let mut info = HostDriveInfo::new(id.clone(), PathBuf::from(&dev_path));
        info.size_bytes = sysfs::length(&sys_path);
        info.sector_size = sysfs::logical_sector_size(&sys_path);
        // Some types of devices have the second attribute instead of the first.
        let first = |names: [&str; 2]| {
            let mut paths = names.iter().map(|name| sys_path.join(name));
            paths.find_map(|path| sysfs::read(&path))
        };
        DriveProperties {
            model: first(["device/model", "device/name"]),
            serial_number: first(["device/serial", "device/wwid"]),
            bus_type: detect_bus_type(name, &sys_path),
            removable_medium: sysfs::read(&sys_path.join("removable"))
                .and_then(|text| parse_removable(&text)),
        }
        .add_to(&mut info);

        // If sysfs did not provide a size, the opened device can have it.
        match open_device(&dev_path) {
            Ok(device) => {
                info.accessible = true;
                if matches!(info.size_bytes, None | Some(0))
                    && let Some(length) = device_length(&device)
                {
                    info.size_bytes = Some(length);
                }
            }
            Err(error) => set_access_error(&mut info, &error),
        }
        Ok(info)
    }

    fn open_drive(id: &HostDriveId) -> HostDriveResult<Self::Reader> {
        open_reader(&format!("/dev/{id}"))
    }
}

/// Whether a `/sys/block` entry name looks like a real physical disk.
///
/// Accepts `sd*`, `hd*`, `nvme*`, `vd*`, and `xvd*`.  Virtual and
/// non-disk devices (`loop*`, `ram*`, `dm-*`, `sr*`, `fd*`, …) do not
/// match any of these prefixes and are implicitly excluded.
fn is_physical_disk_name(name: &str) -> bool {
    name.starts_with("sd")
        || name.starts_with("hd")
        || name.starts_with("nvme")
        || name.starts_with("vd")
        || name.starts_with("xvd")
}

/// Parse `/sys/block/<dev>/removable` content (`"0"` or `"1"`).
fn parse_removable(content: &str) -> Option<bool> {
    match content {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

/// Detect the bus type from the device name and sysfs.
///
/// Note: this is heuristic-based and may return `None` for some devices,
/// particularly virtualized environments like WSL2 where the sysfs
/// symlinks don't contain identifiable transport information.  The model
/// name (e.g., "Virtual Disk") may be more reliable for identifying
/// virtual drives.
fn detect_bus_type(name: &str, sys_path: &Path) -> Option<HostDriveBusType> {
    // NVMe devices.
    if name.starts_with("nvme") {
        return Some(HostDriveBusType::Nvme);
    }

    // MMC/SD devices: distinguish via the sysfs device type.
    if name.starts_with("mmcblk") {
        return Some(
            match sysfs::read(&sys_path.join("device/type")).as_deref() {
                Some("SD") => HostDriveBusType::Sd,
                _ => HostDriveBusType::Mmc,
            },
        );
    }

    // Virtio and Xen virtual devices.
    if name.starts_with("vd") || name.starts_with("xvd") {
        return Some(HostDriveBusType::Virtual);
    }

    // For sd*/hd* devices, inspect the device symlink to determine the
    // transport.
    if name.starts_with("sd") || name.starts_with("hd") {
        if let Ok(link_target) = fs::read_link(sys_path.join("device"))
            && let Some(bus) = bus_type_from_device_link(&link_target.to_string_lossy())
        {
            return Some(bus);
        }

        // Legacy hd* devices are typically ATA/IDE.
        if name.starts_with("hd") {
            return Some(HostDriveBusType::Ata);
        }
    }

    None
}

/// Infer the bus type from the target of the `/sys/block/<dev>/device`
/// symlink.
fn bus_type_from_device_link(link: &str) -> Option<HostDriveBusType> {
    if link.contains("/usb") {
        return Some(HostDriveBusType::Usb);
    }
    if link.contains("/ata") || link.contains("/sata") {
        return Some(HostDriveBusType::Sata);
    }
    if link.contains("/scsi") {
        return Some(HostDriveBusType::Scsi);
    }
    if link.contains("/sas") {
        return Some(HostDriveBusType::Sas);
    }
    if link.contains("/iscsi") {
        return Some(HostDriveBusType::Iscsi);
    }
    if link.contains("/virtual") || link.contains("MSFT") {
        return Some(HostDriveBusType::Virtual);
    }
    None
}

#[cfg(test)]
mod tests {
    use fsmnt_device::HostDriveBusType;

    use super::{bus_type_from_device_link, is_physical_disk_name, parse_removable};

    #[test]
    fn physical_disk_name_filter() {
        for name in ["sda", "sdb", "hda", "nvme0n1", "vda", "xvda"] {
            assert!(is_physical_disk_name(name), "{name} should match");
        }
        for name in ["loop0", "ram0", "dm-0", "sr0", "fd0", "mmcblk0", "zram0"] {
            assert!(!is_physical_disk_name(name), "{name} should not match");
        }
    }

    #[test]
    fn removable_parsing() {
        assert_eq!(parse_removable("1"), Some(true));
        assert_eq!(parse_removable("0"), Some(false));
        assert_eq!(parse_removable("2"), None);
        assert_eq!(parse_removable(""), None);
    }

    #[test]
    fn device_link_bus_detection() {
        assert_eq!(
            bus_type_from_device_link("../../devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0"),
            Some(HostDriveBusType::Usb)
        );
        assert_eq!(
            bus_type_from_device_link(
                "../../devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0"
            ),
            Some(HostDriveBusType::Sata)
        );
        assert_eq!(
            bus_type_from_device_link("../../devices/pci0000:00/0000:00:10.0/scsi_host/host0"),
            Some(HostDriveBusType::Scsi)
        );
        assert_eq!(
            bus_type_from_device_link("../../devices/platform/none"),
            None
        );
    }
}
