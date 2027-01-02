//! Windows physical-drive enumeration and raw read-only access.
//!
//! Enumerates physical drives (`\\.\PhysicalDrive<N>`) by probing device
//! paths, queries their size, sector size, and identity via
//! `DeviceIoControl`, and opens them for raw read-only access suitable for
//! partition-table and filesystem parsing.
//!
//! This module implements the
//! [`HostDriveEnumerator`](fsmnt_device::HostDriveEnumerator) trait for
//! Windows.

use std::path::PathBuf;

use fsmnt_device::{
    HostDriveBusType, HostDriveEnumerator, HostDriveError, HostDriveId, HostDriveInfo,
    HostDriveResult, HostVolumeResolver, LogicalVolume, LogicalVolumeId, PhysicalExtent,
};
use fsmnt_hostfile::HostFile;
use windows::Win32::System::Ioctl::{
    IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_PROPERTY_QUERY,
    StorageDeviceProperty,
};

use super::{ioctl, volumes};
use crate::common::{
    DriveProperties, log_drives, log_volumes, open_device, open_reader, open_volume,
    set_access_error, with_sizes,
};
use crate::{HostDevice, HostDrives};

/// Maximum number of physical drives to probe during enumeration.
const MAX_PHYSICAL_DRIVES: u32 = 16;

/// Size of the output buffer for `IOCTL_STORAGE_QUERY_PROPERTY`.
const PROPERTY_BUFFER_LEN: usize = 1024;

/// Byte offset of `RemovableMedia` within `STORAGE_DEVICE_DESCRIPTOR`.
const SDD_REMOVABLE_MEDIA: usize = 10;
/// Byte offset of `VendorIdOffset` within `STORAGE_DEVICE_DESCRIPTOR`.
const SDD_VENDOR_ID_OFFSET: usize = 12;
/// Byte offset of `ProductIdOffset` within `STORAGE_DEVICE_DESCRIPTOR`.
const SDD_PRODUCT_ID_OFFSET: usize = 16;
/// Byte offset of `SerialNumberOffset` within `STORAGE_DEVICE_DESCRIPTOR`.
const SDD_SERIAL_NUMBER_OFFSET: usize = 24;
/// Byte offset of `BusType` within `STORAGE_DEVICE_DESCRIPTOR`.
const SDD_BUS_TYPE: usize = 28;

impl HostDrives {
    /// Open a raw volume by drive letter for **read-only** access
    /// (e.g. `"C"` or `"C:"`).
    ///
    /// This is a Windows-specific convenience method not part of the
    /// trait.  Reading through the mounted volume (rather than the raw
    /// physical drive) yields OS-decrypted data for volumes such as
    /// unlocked `BitLocker` partitions.
    ///
    /// # Errors
    ///
    /// Returns an error if `letter` is not a single ASCII drive letter,
    /// the volume does not exist, or it cannot be opened (e.g.
    /// insufficient privileges and no privileged proxy is available).
    pub fn open_raw_volume(letter: &str) -> HostDriveResult<HostDevice> {
        let letter = letter
            .trim_end_matches([':', '\\', '/'])
            .chars()
            .next()
            .ok_or_else(|| HostDriveError::NotFound(letter.to_string()))?;

        if !letter.is_ascii_alphabetic() {
            return Err(HostDriveError::NotFound(letter.to_string()));
        }

        let letter = letter.to_ascii_uppercase();
        let path = format!("\\\\.\\{letter}:");
        open_reader(&path)
    }
}

impl HostDriveEnumerator for HostDrives {
    type Reader = HostDevice;

    fn enumerate_drives() -> HostDriveResult<Vec<HostDriveInfo>> {
        let mut drives = Vec::new();

        for i in 0..MAX_PHYSICAL_DRIVES {
            let id = HostDriveId::new(i.to_string());
            match query_drive_info(&id) {
                Ok(info) => drives.push(info),
                Err(HostDriveError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }

        log_drives(&drives);
        Ok(drives)
    }

    fn get_drive_info(id: &HostDriveId) -> HostDriveResult<HostDriveInfo> {
        query_drive_info(id)
    }

    fn open_drive(id: &HostDriveId) -> HostDriveResult<Self::Reader> {
        let path = physical_drive_path(id)?;
        open_reader(&path)
    }
}

impl HostVolumeResolver for HostDrives {
    type VolumeReader = HostDevice;

    fn logical_volumes(extent: &PhysicalExtent) -> HostDriveResult<Vec<LogicalVolume>> {
        let volumes: Vec<_> = volumes::find_volumes_for_extent(extent)
            .into_iter()
            .map(|volume| {
                let device_path = volume.volume_guid_path.trim_end_matches('\\');
                let logical = LogicalVolume::new(
                    LogicalVolumeId::new(&volume.volume_guid_path),
                    PathBuf::from(device_path),
                    volume.extents,
                )
                .with_mount_points(volume.mount_points.into_iter().map(PathBuf::from).collect());
                with_sizes(logical, volume.length, volume.sector_size)
            })
            .collect();
        log_volumes(extent, &volumes);
        Ok(volumes)
    }

    fn open_logical_volume(volume: &LogicalVolume) -> HostDriveResult<Self::VolumeReader> {
        open_volume(volume)
    }
}

/// Resolve a drive ID to its `\\.\PhysicalDrive<N>` device path.
fn physical_drive_path(id: &HostDriveId) -> HostDriveResult<String> {
    let index: u32 = id
        .as_str()
        .parse()
        .map_err(|_| HostDriveError::NotFound(id.to_string()))?;

    Ok(format!("\\\\.\\PhysicalDrive{index}"))
}

/// Query drive info for one physical drive, reporting inaccessible drives
/// as `Ok` with `accessible = false` rather than as errors.
fn query_drive_info(id: &HostDriveId) -> HostDriveResult<HostDriveInfo> {
    let path = physical_drive_path(id)?;
    let mut info = HostDriveInfo::new(id.clone(), PathBuf::from(&path));
    match open_device(&path) {
        Ok(drive) => {
            info = info.with_access(ioctl::length(&drive).unwrap_or(0));
            info.sector_size = ioctl::sector_size(&drive);
            if let Some(properties) = drive_properties(&drive) {
                properties.add_to(&mut info);
            }
        }
        Err(error @ HostDriveError::NotFound(_)) => return Err(error),
        Err(error) => set_access_error(&mut info, &error),
    }
    Ok(info)
}

/// Asks a drive for its identity.
fn drive_properties(drive: &HostFile) -> Option<DriveProperties> {
    // The input is a `STORAGE_PROPERTY_QUERY`. All of its fields are zero.
    const {
        assert!(StorageDeviceProperty.0 == 0 && PropertyStandardQuery.0 == 0);
    }
    let input = [0; size_of::<STORAGE_PROPERTY_QUERY>()];
    let mut output = [0; PROPERTY_BUFFER_LEN];
    let descriptor = ioctl::query(drive, IOCTL_STORAGE_QUERY_PROPERTY, &input, &mut output)?;
    parse_descriptor(descriptor)
}

/// Reads the fields of a `STORAGE_DEVICE_DESCRIPTOR`.
fn parse_descriptor(descriptor: &[u8]) -> Option<DriveProperties> {
    let text = |field| {
        let offset = ioctl::read_u32_le(descriptor, field)?;
        string_at_offset(descriptor, offset)
    };
    let model: Vec<_> = [SDD_VENDOR_ID_OFFSET, SDD_PRODUCT_ID_OFFSET]
        .into_iter()
        .filter_map(text)
        .collect();
    Some(DriveProperties {
        model: (!model.is_empty()).then(|| model.join(" ")),
        serial_number: text(SDD_SERIAL_NUMBER_OFFSET),
        bus_type: bus_type_from_raw(ioctl::read_u32_le(descriptor, SDD_BUS_TYPE)?),
        removable_medium: Some(*descriptor.get(SDD_REMOVABLE_MEDIA)? != 0),
    })
}

/// Map a raw `STORAGE_BUS_TYPE` value to [`HostDriveBusType`].
fn bus_type_from_raw(raw: u32) -> Option<HostDriveBusType> {
    match raw {
        0 => Some(HostDriveBusType::Unknown),
        1 => Some(HostDriveBusType::Scsi),
        2 => Some(HostDriveBusType::Atapi),
        3 => Some(HostDriveBusType::Ata),
        4 => Some(HostDriveBusType::Ieee1394),
        5 => Some(HostDriveBusType::Ssa),
        6 => Some(HostDriveBusType::FibreChannel),
        7 => Some(HostDriveBusType::Usb),
        8 => Some(HostDriveBusType::Raid),
        9 => Some(HostDriveBusType::Iscsi),
        10 => Some(HostDriveBusType::Sas),
        11 => Some(HostDriveBusType::Sata),
        12 => Some(HostDriveBusType::Sd),
        13 => Some(HostDriveBusType::Mmc),
        14 => Some(HostDriveBusType::Virtual),
        15 => Some(HostDriveBusType::FileBackedVirtual),
        16 => Some(HostDriveBusType::Spaces),
        17 => Some(HostDriveBusType::Nvme),
        18 => Some(HostDriveBusType::Scm),
        19 => Some(HostDriveBusType::Ufs),
        _ => None,
    }
}

/// Extract a descriptor string at a `STORAGE_DEVICE_DESCRIPTOR` field
/// offset.  An offset of `0` means "not present".
fn string_at_offset(buffer: &[u8], offset: u32) -> Option<String> {
    if offset == 0 {
        return None;
    }
    extract_string(buffer, usize::try_from(offset).ok()?)
}

/// Extract a NUL-terminated, whitespace-trimmed string from `buffer` at
/// `offset`.  Returns `None` for out-of-range offsets, non-UTF-8 data, and
/// empty strings.
fn extract_string(buffer: &[u8], offset: usize) -> Option<String> {
    let slice = buffer.get(offset..)?;
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    let text = std::str::from_utf8(&slice[..end]).ok()?;

    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        bus_type_from_raw, extract_string, parse_descriptor, physical_drive_path, string_at_offset,
    };
    use fsmnt_device::{HostDriveBusType, HostDriveError, HostDriveId};

    #[test]
    fn physical_drive_path_formats_index() {
        let path = physical_drive_path(&HostDriveId::new("0")).unwrap();
        assert_eq!(path, "\\\\.\\PhysicalDrive0");

        let path = physical_drive_path(&HostDriveId::new("12")).unwrap();
        assert_eq!(path, "\\\\.\\PhysicalDrive12");
    }

    #[test]
    fn physical_drive_path_rejects_non_numeric_ids() {
        let result = physical_drive_path(&HostDriveId::new("sda"));
        assert!(matches!(result, Err(HostDriveError::NotFound(_))));
    }

    #[test]
    fn bus_type_mapping_known_values() {
        assert_eq!(bus_type_from_raw(7), Some(HostDriveBusType::Usb));
        assert_eq!(bus_type_from_raw(11), Some(HostDriveBusType::Sata));
        assert_eq!(bus_type_from_raw(17), Some(HostDriveBusType::Nvme));
        assert_eq!(bus_type_from_raw(0), Some(HostDriveBusType::Unknown));
    }

    #[test]
    fn bus_type_mapping_unknown_value() {
        assert_eq!(bus_type_from_raw(999), None);
    }

    #[test]
    fn extract_string_stops_at_nul_and_trims() {
        let buf = b"  WDC WD10EZEX \0garbage";
        assert_eq!(extract_string(buf, 0).as_deref(), Some("WDC WD10EZEX"));
    }

    #[test]
    fn extract_string_rejects_empty_and_out_of_range() {
        assert!(extract_string(b"   \0", 0).is_none());
        assert!(extract_string(b"abc", 99).is_none());
    }

    #[test]
    fn string_at_offset_zero_means_absent() {
        assert!(string_at_offset(b"abc\0", 0).is_none());
    }

    #[test]
    fn a_descriptor_gives_the_identity_of_the_drive() {
        let mut descriptor = [0; 64];
        descriptor[10] = 1;
        descriptor[12..16].copy_from_slice(&40_u32.to_le_bytes());
        descriptor[16..20].copy_from_slice(&44_u32.to_le_bytes());
        descriptor[28..32].copy_from_slice(&11_u32.to_le_bytes());
        descriptor[40..48].copy_from_slice(b"WD\0\0Blue");
        let properties = parse_descriptor(&descriptor).expect("a whole descriptor");
        assert_eq!(properties.model.as_deref(), Some("WD Blue"));
        assert_eq!(properties.serial_number, None);
        assert_eq!(properties.bus_type, Some(HostDriveBusType::Sata));
        assert_eq!(properties.removable_medium, Some(true));
        assert!(parse_descriptor(&descriptor[..30]).is_none());
    }
}
