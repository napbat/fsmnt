//! Why a filesystem on a drive could not be opened.

use std::io;

use fsmnt_device::{
    DetectedBootSector, DeviceSetError, HostDriveError, HostDriveId, LogicalVolumeId, SectorError,
    VolumeSelectionError,
};
use fsmnt_vfs::FsError;

use crate::{DEFAULT_STRIDE, DriveLayoutError};

/// Why a filesystem on a drive could not be opened.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OpenDeviceError {
    /// The system does not give access to the drive, or does not know it.
    #[error(transparent)]
    Drive(#[from] HostDriveError),
    /// The partitions of the drive could not be listed.
    #[error(transparent)]
    Layout(#[from] DriveLayoutError),
    /// The bytes of the drive could not be read.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// The sectors of the drive do not fit the length of the partition.
    #[error(transparent)]
    Sectors(#[from] SectorError),
    /// No logical volume of the system fits the partition.
    #[error(transparent)]
    Volume(#[from] VolumeSelectionError),
    /// The members of the filesystem do not fit together.
    #[error(transparent)]
    Members(#[from] DeviceSetError),
    /// No driver could open the filesystem.
    #[error(transparent)]
    Filesystem(#[from] FsError),
    /// The partition table has no such partition.
    #[error("partition {partition} not found on drive {drive}")]
    PartitionNotFound {
        /// The drive.
        drive: HostDriveId,
        /// The ordinal that the caller asked for.
        partition: usize,
    },
    /// The scan found fewer filesystems than the ordinal needs.
    #[error(
        "partition {partition} not found on drive {drive}: the scan found {available} filesystem(s); list them with `fsmnt partitions {drive} --scan{}`",
        stride_flag(*stride)
    )]
    ScannedPartitionNotFound {
        /// The drive.
        drive: HostDriveId,
        /// The ordinal that the caller asked for.
        partition: usize,
        /// The number of filesystems that the scan found.
        available: usize,
        /// The distance between two places that the scan looked at.
        stride: u64,
    },
    /// A logical volume was combined with a byte offset.
    #[error(
        "a byte offset has no logical volume; use --raw or a partition ordinal instead of --volume {volume}"
    )]
    OffsetInLogicalVolume {
        /// The volume that the caller asked for.
        volume: LogicalVolumeId,
    },
    /// A logical volume was combined with an ordinal of a scan.
    #[error(
        "a scanned offset has no logical volume; the scan finds filesystems where they sit on the drive, not the volumes the operating system publishes, so drop --volume {volume} or drop --scan"
    )]
    ScanInLogicalVolume {
        /// The volume that the caller asked for.
        volume: LogicalVolumeId,
    },
    /// The byte offset is not on the drive.
    #[error("offset {offset} is at or past the end of drive {drive} ({size_bytes} bytes)")]
    OffsetOutOfRange {
        /// The drive.
        drive: HostDriveId,
        /// The offset that the caller asked for.
        offset: u64,
        /// The size of the drive.
        size_bytes: u64,
    },
    /// The byte offset holds a partition table, not a filesystem.
    #[error(
        "drive {drive} contains a partition table at offset {offset} ({detected:?}); select a partition with `--partition N` (see `fsmnt partitions {drive}`)"
    )]
    PartitionTable {
        /// The drive.
        drive: HostDriveId,
        /// The offset that the caller asked for.
        offset: u64,
        /// The type of the table.
        detected: DetectedBootSector,
    },
    /// A filesystem that begins before the drive was given a place on it.
    ///
    /// Only one of the two can be true, and a guess would put every
    /// structure at the wrong offset.
    #[error(
        "the drive was declared to begin {head_absent} bytes into its filesystem, which puts the filesystem's start before the device; {location} names a location on the drive instead, and the two cannot both be where the filesystem is"
    )]
    HeadAbsentConflictsWithLocation {
        /// Bytes of the filesystem before the drive.
        head_absent: u64,
        /// The other way in which the caller said where the filesystem is.
        location: &'static str,
    },
}

/// The `--stride` a hint has to repeat, or nothing when it is the default.
fn stride_flag(stride: u64) -> String {
    if stride == DEFAULT_STRIDE {
        String::new()
    } else {
        format!(" --stride {stride}")
    }
}
