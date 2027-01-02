//! macOS physical drive enumeration and raw access.
//!
//! Provides functionality to enumerate physical drives (whole disks) and
//! open them for raw **read-only** access, suitable for use with the
//! `fsmnt` filesystem parsers.
//!
//! This module implements the [`HostDriveEnumerator`] trait from
//! `fsmnt-device` for macOS-specific drive enumeration.
//!
//! Drive geometry (size, block size) is obtained via `ioctl` on the block
//! device (`DKIOCGETBLOCKSIZE`, `DKIOCGETBLOCKCOUNT`).  Device properties
//! (model, serial number, bus type, removable flag) are obtained via the
//! `IOKit` framework (see [`crate::macos::iokit`]).
//!
//! Opens are attempted directly first. On permission failure they fall back
//! to the default `fsmnt-proxy-server`, which passes back a read-only file
//! descriptor.

use std::fs;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use fsmnt_device::{
    HostDriveEnumerator, HostDriveError, HostDriveId, HostDriveInfo, HostDriveResult,
};
use fsmnt_hostfile::HostFile;

use crate::common::{RequestRules, log_drives, open_device, open_reader, set_access_error};
use crate::macos::iokit;
use crate::{HostDevice, HostDrives};

// ---------------------------------------------------------------------------
// ioctl request codes from <sys/disk.h>
// ---------------------------------------------------------------------------
// _IOR('d', 24, uint32_t) → direction=IOC_OUT(0x40), size=4, group='d'(0x64), nr=24(0x18)
// Encoding: (IOC_OUT << 29) | (size << 16) | (group << 8) | nr
const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
// _IOR('d', 25, uint64_t) → direction=IOC_OUT(0x40), size=8, group='d'(0x64), nr=25(0x19)
const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;

impl HostDrives {
    /// Open a raw volume (partition slice) for **read-only** access.
    ///
    /// Accepts a BSD slice name such as `"disk0s1"` or `"disk0s2"` and opens
    /// the corresponding **raw character device** (`/dev/rdisk0s1`).  The raw
    /// device bypasses the macOS buffer cache, which is preferred for
    /// forensic reads.
    ///
    /// If the raw device is not available (e.g. on some virtualised setups),
    /// falls back to the block device (`/dev/disk0s1`).
    ///
    /// # Errors
    ///
    /// Returns [`HostDriveError::NotFound`] if `slice` is not a valid
    /// partition slice name or the device does not exist,
    /// [`HostDriveError::AccessDenied`] if permission is denied, or
    /// [`HostDriveError::Io`] for other I/O failures.
    pub fn open_raw_volume(slice: &str) -> HostDriveResult<HostDevice> {
        let name = slice
            .strip_prefix("/dev/r")
            .or_else(|| slice.strip_prefix("/dev/"))
            .unwrap_or(slice);

        if !is_partition_slice(name) {
            return Err(HostDriveError::NotFound(format!(
                "not a valid partition slice: {name}"
            )));
        }

        // Prefer the raw character device.
        let raw_path = format!("/dev/r{name}");
        if Path::new(&raw_path).exists() {
            return open_reader(&raw_path);
        }

        let block_path = format!("/dev/{name}");
        open_reader(&block_path)
    }
}

impl HostDriveEnumerator for HostDrives {
    type Reader = HostDevice;

    fn enumerate_drives() -> HostDriveResult<Vec<HostDriveInfo>> {
        let mut drives = Vec::new();

        let dev_entries = fs::read_dir("/dev").map_err(HostDriveError::Io)?;

        for entry in dev_entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_whole_disk(&name) {
                continue;
            }

            // Only include real physical devices — skip synthesized APFS
            // volumes, disk images, and other virtual devices.
            if !iokit::disk_properties(&name).is_some_and(|p| p.is_physical) {
                continue;
            }

            let id = HostDriveId::new(name.as_str());
            if let Ok(info) = Self::get_drive_info(&id) {
                drives.push(info);
            }
        }

        drives.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));

        log_drives(&drives);
        Ok(drives)
    }

    fn get_drive_info(id: &HostDriveId) -> HostDriveResult<HostDriveInfo> {
        let name = id.as_str();
        let path = PathBuf::from(format!("/dev/{name}"));

        if !path.exists() {
            return Err(HostDriveError::NotFound(name.to_string()));
        }

        let mut info = HostDriveInfo::new(id.clone(), path);

        // Probe the device directly (read-only, `O_NONBLOCK`), then use
        // ioctls on the raw fd to get sector size + block count.
        // seek(End(0)) returns 0 on macOS block devices — ioctls are the
        // only reliable way.
        match open_device(&info.path.to_string_lossy()) {
            Ok(device) => {
                info.accessible = true;
                info.sector_size = ioctl_get_block_size(device.file().as_raw_fd());
                info.size_bytes = device_length(&device);
            }
            Err(error) => set_access_error(&mut info, &error),
        }

        // Query IOKit for hardware metadata (model, serial, bus type).
        if let Some(disk) = iokit::disk_properties(name) {
            disk.drive.add_to(&mut info);
        }

        Ok(info)
    }

    fn open_drive(id: &HostDriveId) -> HostDriveResult<Self::Reader> {
        open_reader(&format!("/dev/{}", id.as_str()))
    }
}

// ---------------------------------------------------------------------------
// Device-name classification
// ---------------------------------------------------------------------------

/// Returns `true` if the device name is a whole disk (e.g. "disk0").
fn is_whole_disk(name: &str) -> bool {
    if let Some(suffix) = name.strip_prefix("disk") {
        !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit())
    } else {
        false
    }
}

/// Returns `true` if the device name is a partition slice (e.g. "disk0s1").
fn is_partition_slice(name: &str) -> bool {
    let Some(after_disk) = name.strip_prefix("disk") else {
        return false;
    };
    let Some(s_pos) = after_disk.find('s') else {
        return false;
    };
    let disk_num = &after_disk[..s_pos];
    let slice_num = &after_disk[s_pos + 1..];
    !disk_num.is_empty()
        && disk_num.chars().all(|c| c.is_ascii_digit())
        && !slice_num.is_empty()
        && slice_num.chars().all(|c| c.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// ioctl helpers
// ---------------------------------------------------------------------------

/// A raw device (`/dev/rdisk0`) takes only whole blocks, at each address.
pub(crate) fn request_rules(device: &HostFile) -> RequestRules {
    let sector_size = ioctl_get_block_size(device.file().as_raw_fd())
        .filter(|size| size.is_power_of_two())
        // Only something that is no disk does not answer.
        .unwrap_or(1);
    RequestRules {
        sector_size,
        alignment: 1,
    }
}

/// Returns the length of a block device in bytes.
pub(crate) fn device_length(device: &HostFile) -> Option<u64> {
    let fd = device.file().as_raw_fd();
    ioctl_get_block_count(fd)?.checked_mul(u64::from(ioctl_get_block_size(fd)?))
}

/// Query the block (sector) size of a device via `DKIOCGETBLOCKSIZE`.
#[expect(
    unsafe_code,
    reason = "std has no API for the `DKIOCGETBLOCKSIZE` ioctl"
)]
fn ioctl_get_block_size(fd: i32) -> Option<u32> {
    let mut block_size: u32 = 0;
    // SAFETY: `fd` is a valid open file descriptor and `DKIOCGETBLOCKSIZE`
    // writes a `uint32_t` through the provided pointer.
    let ret = unsafe { libc::ioctl(fd, DKIOCGETBLOCKSIZE, &raw mut block_size) };
    if ret == 0 && block_size > 0 {
        Some(block_size)
    } else {
        None
    }
}

/// Query the block count of a device via `DKIOCGETBLOCKCOUNT`.
#[expect(
    unsafe_code,
    reason = "std has no API for the `DKIOCGETBLOCKCOUNT` ioctl"
)]
fn ioctl_get_block_count(fd: i32) -> Option<u64> {
    let mut block_count: u64 = 0;
    // SAFETY: `fd` is a valid open file descriptor and `DKIOCGETBLOCKCOUNT`
    // writes a `uint64_t` through the provided pointer.
    let ret = unsafe { libc::ioctl(fd, DKIOCGETBLOCKCOUNT, &raw mut block_count) };
    if ret == 0 { Some(block_count) } else { None }
}

#[cfg(test)]
mod tests {
    use super::{is_partition_slice, is_whole_disk};

    #[test]
    fn is_whole_disk_accepts_disk_with_digits() {
        assert!(is_whole_disk("disk0"));
        assert!(is_whole_disk("disk1"));
        assert!(is_whole_disk("disk12"));
    }

    #[test]
    fn is_whole_disk_rejects_partitions_and_junk() {
        assert!(!is_whole_disk("disk0s1"));
        assert!(!is_whole_disk("disk0s2"));
        assert!(!is_whole_disk("disk"));
        assert!(!is_whole_disk("rdisk0"));
        assert!(!is_whole_disk("sda"));
        assert!(!is_whole_disk(""));
    }

    #[test]
    fn is_partition_slice_accepts_valid_slices() {
        assert!(is_partition_slice("disk0s1"));
        assert!(is_partition_slice("disk0s2"));
        assert!(is_partition_slice("disk2s3"));
        assert!(is_partition_slice("disk12s10"));
    }

    #[test]
    fn is_partition_slice_rejects_whole_disks_and_junk() {
        assert!(!is_partition_slice("disk0"));
        assert!(!is_partition_slice("disk1"));
        assert!(!is_partition_slice("disk"));
        assert!(!is_partition_slice("disks1"));
        assert!(!is_partition_slice("disk0s"));
        assert!(!is_partition_slice("rdisk0s1"));
        assert!(!is_partition_slice("sda1"));
        assert!(!is_partition_slice(""));
    }
}
