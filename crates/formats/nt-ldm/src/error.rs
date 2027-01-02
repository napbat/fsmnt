use fsmnt_parser_core::block_map::BlockMapError;
use fsmnt_parser_core::io::{self, ErrorKind};
use fsmnt_parser_core::io_error_kind;
use fsmnt_parser_core::memory::OutOfMemory;

/// The result of an operation of this crate.
pub type Result<T, E = LdmError> = core::result::Result<T, E>;

/// A structure of the LDM metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Structure {
    /// The private header (`PRIVHEAD`).
    PrivateHeader,
    /// The table of contents (`TOCBLOCK`).
    Contents,
    /// The database (`VMDB`) and its slots (`VBLK`).
    Database,
    /// The record of a volume.
    Volume,
    /// The record of a component, which is one copy of a volume.
    Component,
    /// The record of a partition.
    Partition,
    /// The record of a disk.
    Disk,
    /// The record of the disk group.
    DiskGroup,
}

impl core::fmt::Display for Structure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::PrivateHeader => "private header",
            Self::Contents => "table of contents",
            Self::Database => "database",
            Self::Volume => "volume record",
            Self::Component => "component record",
            Self::Partition => "partition record",
            Self::Disk => "disk record",
            Self::DiskGroup => "disk group record",
        })
    }
}

/// Why the LDM metadata of a disk or a group is not usable.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LdmError {
    /// The sector size is not a power of two from 512 to 65536.
    #[error("{0} bytes is not a sector size")]
    SectorSize(u32),

    /// No copy of a structure is at the places where it must be.
    #[error("the LDM {0} is missing")]
    Missing(Structure),

    /// The checksum of a structure does not match its bytes.
    #[error("the LDM {0} has a wrong checksum")]
    Checksum(Structure),

    /// A structure has a value that cannot be correct.
    #[error("the LDM {structure} is damaged: {reason}")]
    Malformed {
        /// The structure.
        structure: Structure,
        /// The problem.
        reason: &'static str,
    },

    /// This crate does not know the version of a structure.
    #[error("the LDM {structure} has the unknown version {major}.{minor}")]
    Version {
        /// The structure.
        structure: Structure,
        /// The major version.
        major: u16,
        /// The minor version.
        minor: u16,
    },

    /// This crate does not know the update status of the database.
    #[error("the LDM database has the unknown update status {0}")]
    Status(u16),

    /// This crate does not know the revision of a record.
    #[error("the LDM {structure} has the unknown revision {revision}")]
    Revision {
        /// The type of the record.
        structure: Structure,
        /// The revision.
        revision: u8,
    },

    /// The database has more or fewer records than its header tells.
    #[error(
        "the LDM database has {found} records of the type \"{structure}\" instead of {expected}"
    )]
    RecordCount {
        /// The type of the records.
        structure: Structure,
        /// The number in the header of the database.
        expected: u32,
        /// The number of records that are there.
        found: usize,
    },

    /// The members do not belong to the same disk group.
    #[error("the disks belong to different disk groups")]
    MixedGroups,

    /// Each member says that its database is out of date or offline.
    #[error("no disk of the group has a current LDM database")]
    NoCurrentDatabase,

    /// The layout of a volume is valid, but this crate cannot map it.
    #[error("the layout of the volume is not supported: {0}")]
    Layout(&'static str),

    /// The partitions of a volume do not make a map.
    #[error(transparent)]
    BlockMap(#[from] BlockMapError),

    /// A read failed.
    #[error(transparent)]
    Io(io::Error),

    /// The system has no memory for the metadata.
    #[error("out of memory")]
    OutOfMemory(#[from] OutOfMemory),
}

impl From<io::Error> for LdmError {
    fn from(error: io::Error) -> Self {
        if io_error_kind(&error) == ErrorKind::OutOfMemory {
            Self::OutOfMemory(OutOfMemory)
        } else {
            Self::Io(error)
        }
    }
}

/// Makes the error for an impossible value.
pub(crate) const fn malformed(structure: Structure, reason: &'static str) -> LdmError {
    LdmError::Malformed { structure, reason }
}
