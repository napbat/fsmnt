use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::HostDriveId;

/// A byte range located on one physical drive.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct PhysicalExtent {
    drive: HostDriveId,
    offset: u64,
    length: u64,
}

impl PhysicalExtent {
    /// Describe `length` bytes beginning at `offset` on `drive`.
    #[must_use]
    pub fn new(drive: HostDriveId, offset: u64, length: u64) -> Self {
        Self {
            drive,
            offset,
            length,
        }
    }

    /// Physical drive containing this extent.
    #[must_use]
    pub const fn drive(&self) -> &HostDriveId {
        &self.drive
    }

    /// Byte offset from the beginning of the physical drive.
    #[must_use]
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    /// Extent length in bytes.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.length
    }

    /// Exclusive end offset, or `None` if the range overflows `u64`.
    #[must_use]
    pub const fn end(&self) -> Option<u64> {
        self.offset.checked_add(self.length)
    }

    /// Whether another extent begins at the same byte on the same drive.
    ///
    /// Operating systems sometimes report a logical extent slightly shorter
    /// than its containing partition, so source resolution must not require
    /// the reported lengths to be identical.
    #[must_use]
    pub fn has_same_start(&self, other: &Self) -> bool {
        self.drive == other.drive && self.offset == other.offset
    }
}

/// A physical drive and partition-table ordinal supplied by a caller.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartitionAddress {
    drive: HostDriveId,
    partition: usize,
}

impl PartitionAddress {
    /// Select `partition` on `drive`.
    #[must_use]
    pub fn new(drive: HostDriveId, partition: usize) -> Self {
        Self { drive, partition }
    }

    /// Selected physical drive.
    #[must_use]
    pub const fn drive(&self) -> &HostDriveId {
        &self.drive
    }

    /// Zero-based ordinal over non-empty partition entries.
    #[must_use]
    pub const fn partition(&self) -> usize {
        self.partition
    }
}

/// Stable, platform-defined identifier for an operating-system logical volume.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct LogicalVolumeId(String);

impl LogicalVolumeId {
    /// Wrap a platform identifier such as a Windows volume GUID, Linux
    /// device-mapper UUID, or macOS BSD media name.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Identifier text supplied by the platform resolver.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LogicalVolumeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// How a partition's filesystem source should be selected.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum SourceSelection {
    /// Select a unique readable operating-system logical volume.
    #[default]
    Auto,
    /// Select one logical volume by its platform identifier.
    Logical(LogicalVolumeId),
    /// Bypass operating-system logical volumes and open physical partitions.
    Raw {
        /// Additional raw partition members supplied explicitly.
        ///
        /// Filesystem drivers may discover other referenced members
        /// automatically across enumerated host drives.
        additional_partitions: Vec<PartitionAddress>,
    },
}
