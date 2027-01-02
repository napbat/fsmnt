//! The names of drives and the errors of the code that opens them.

use alloc::string::String;
use core::fmt;

use fsmnt_parser_core::io;
use thiserror::Error;

/// Error type for host drive operations.
#[derive(Debug, Error)]
pub enum HostDriveError {
    /// Drive not found.
    #[error("Drive not found: {0}")]
    NotFound(String),

    /// I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// Access denied.
    #[error("Access denied (start fsmnt-proxy-server with elevated privileges)")]
    AccessDenied,

    /// Parse error.
    #[error("Parse error: {0}")]
    Parse(String),

    /// Platform not supported.
    #[error("Platform not supported")]
    UnsupportedPlatform,
}

/// Result type for host drive operations.
pub type HostDriveResult<T> = Result<T, HostDriveError>;

/// Platform-agnostic drive identifier.
///
/// On Windows: `"0"`, `"1"`, … (`PhysicalDrive` index).
/// On Linux: `"sda"`, `"nvme0n1"`, ….
/// On macOS: `"disk0"`, `"disk2"`, ….
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HostDriveId(pub String);

impl HostDriveId {
    /// Create a new drive ID from a string.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Get the ID as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<T: Into<String>> From<T> for HostDriveId {
    fn from(id: T) -> Self {
        Self::new(id)
    }
}

impl fmt::Display for HostDriveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Bus type for a physical drive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDriveBusType {
    /// Unknown bus type.
    Unknown,
    /// SCSI.
    Scsi,
    /// ATAPI (IDE/PATA).
    Atapi,
    /// ATA (IDE/PATA).
    Ata,
    /// IEEE 1394 (`FireWire`).
    Ieee1394,
    /// SSA.
    Ssa,
    /// Fibre Channel.
    FibreChannel,
    /// USB.
    Usb,
    /// RAID.
    Raid,
    /// iSCSI.
    Iscsi,
    /// Serial Attached SCSI.
    Sas,
    /// SATA.
    Sata,
    /// SD card.
    Sd,
    /// MMC.
    Mmc,
    /// Virtual.
    Virtual,
    /// File-backed virtual.
    FileBackedVirtual,
    /// Storage Spaces.
    Spaces,
    /// `NVMe`.
    Nvme,
    /// SCM (Storage Class Memory).
    Scm,
    /// UFS (Universal Flash Storage).
    Ufs,
}

impl fmt::Display for HostDriveBusType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "Unknown",
            Self::Scsi => "SCSI",
            Self::Atapi => "ATAPI",
            Self::Ata => "ATA",
            Self::Ieee1394 => "IEEE 1394",
            Self::Ssa => "SSA",
            Self::FibreChannel => "Fibre Channel",
            Self::Usb => "USB",
            Self::Raid => "RAID",
            Self::Iscsi => "iSCSI",
            Self::Sas => "SAS",
            Self::Sata => "SATA",
            Self::Sd => "SD",
            Self::Mmc => "MMC",
            Self::Virtual => "Virtual",
            Self::FileBackedVirtual => "File-backed Virtual",
            Self::Spaces => "Storage Spaces",
            Self::Nvme => "NVMe",
            Self::Scm => "SCM",
            Self::Ufs => "UFS",
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn host_drive_id_display() {
        let id = HostDriveId::new("sda");
        assert_eq!(id.to_string(), "sda");
        assert_eq!(id.as_str(), "sda");
    }

    #[test]
    fn host_drive_id_equality() {
        let a = HostDriveId::new("nvme0n1");
        let b = HostDriveId::new("nvme0n1");
        assert_eq!(a, b);
    }

    #[test]
    fn host_drive_error_display() {
        let err = HostDriveError::NotFound("sdc".into());
        assert!(err.to_string().contains("sdc"));

        let err = HostDriveError::AccessDenied;
        assert!(err.to_string().contains("elevated"));
    }

    #[test]
    fn host_drive_bus_type_display() {
        assert_eq!(HostDriveBusType::Nvme.to_string(), "NVMe");
        assert_eq!(HostDriveBusType::Sata.to_string(), "SATA");
        assert_eq!(HostDriveBusType::Usb.to_string(), "USB");
        assert_eq!(HostDriveBusType::Unknown.to_string(), "Unknown");
    }
}
