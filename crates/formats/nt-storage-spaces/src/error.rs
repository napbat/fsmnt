use fsmnt_parser_core::block_map::BlockMapError;
use fsmnt_parser_core::io::{self, ErrorKind};
use fsmnt_parser_core::io_error_kind;
use fsmnt_parser_core::memory::OutOfMemory;

/// The result of an operation of this crate.
pub type Result<T, E = SpacesError> = core::result::Result<T, E>;

/// A structure of the metadata of a storage pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Structure {
    /// The header of a physical disk (`SPACEDB`).
    DiskHeader,
    /// The database of the pool (`SDBC`) and its blocks (`SDBB`).
    PoolDatabase,
    /// The database of one virtual disk, which has the states of its columns.
    StateDatabase,
    /// The record of the pool.
    Pool,
    /// The record of a physical disk.
    Disk,
    /// The record of a virtual disk, or of a hidden one.
    Space,
    /// The record of an extent, which is an allocation on a physical disk.
    Extent,
    /// The record of a storage tier.
    Tier,
    /// The record of the state of a column.
    Column,
    /// The record of the disks that hold a database.
    Holders,
    /// The table of the stripes with valid data (`SPVDT`) and its log.
    ValidData,
    /// The write-back cache (`SPCACHE`) and its log.
    Cache,
    /// The table of the regions where copies can be different (`SPACEDRT`).
    DirtyRegions,
}

impl core::fmt::Display for Structure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::DiskHeader => "disk header",
            Self::PoolDatabase => "pool database",
            Self::StateDatabase => "state database",
            Self::Pool => "pool record",
            Self::Disk => "disk record",
            Self::Space => "virtual disk record",
            Self::Extent => "extent record",
            Self::Tier => "tier record",
            Self::Column => "column record",
            Self::Holders => "database holders record",
            Self::ValidData => "valid data table",
            Self::Cache => "write-back cache",
            Self::DirtyRegions => "table of the dirty regions",
        })
    }
}

/// A valid feature of Storage Spaces that this crate does not read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Feature {
    /// A pool partition in an MBR.
    MbrPartition,
    /// Two parity columns. Their code is not the one of a RAID 6.
    DoubleParity,
    /// Parity whose unit of failure is larger than a disk, such as an enclosure.
    EnclosureParity,
    /// A mirror of mirrors over two units of failure.
    NestedMirror,
    /// Parity without a table of the stripes with valid data.
    ParityWithoutValidData,
    /// A hidden journal, which can hold newer data.
    Journal,
    /// A write cache whose hidden disk has an unknown place.
    UnknownCache,
    /// A read cache.
    ReadCache,
    /// A virtual disk that Windows copies from another one.
    Snapshot,
    /// A hidden disk of a virtual disk, with this unknown usage.
    HiddenDisk(u8),
    /// An extent with these unknown flags.
    ExtentFlags(u16),
    /// A tier with more or less than one range.
    TierRanges,
}

impl core::fmt::Display for Feature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::MbrPartition => "a pool partition in an MBR",
            Self::DoubleParity => "dual parity",
            Self::EnclosureParity => "parity over enclosures",
            Self::NestedMirror => "a nested mirror",
            Self::ParityWithoutValidData => "parity without a table of the valid stripes",
            Self::Journal => "a journal, which can hold newer data",
            Self::UnknownCache => "a write cache in an unknown place, which can hold newer data",
            Self::ReadCache => "a read cache",
            Self::Snapshot => "a copy of another virtual disk",
            Self::HiddenDisk(usage) => return write!(f, "a hidden disk with the usage {usage}"),
            Self::ExtentFlags(flags) => return write!(f, "an extent with the flags {flags:#x}"),
            Self::TierRanges => "a tier that does not have one range",
        })
    }
}

/// Why the metadata of a disk, a pool or a virtual disk is not usable.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SpacesError {
    /// The sector size is not a power of two from 512 to 65536.
    #[error("{0} bytes is not a sector size")]
    SectorSize(u32),

    /// A structure is not at the place where it must be.
    #[error("the {0} is missing")]
    Missing(Structure),

    /// The checksum of a structure does not match its bytes.
    #[error("the {0} has a wrong checksum")]
    Checksum(Structure),

    /// A structure has a value that cannot be correct.
    #[error("the {structure} is damaged: {reason}")]
    Malformed {
        /// The structure.
        structure: Structure,
        /// The problem.
        reason: &'static str,
    },

    /// This crate does not know the version of a structure.
    #[error("the {structure} has the unknown version {version}")]
    Version {
        /// The structure.
        structure: Structure,
        /// The version.
        version: u32,
    },

    /// The metadata is valid, but this crate cannot read what it describes.
    #[error("the virtual disk has {0}; this is not supported")]
    Unsupported(Feature),

    /// A structure is larger than the limit of this crate.
    #[error("the {0} is too large")]
    TooLarge(Structure),

    /// The disks do not belong to the same pool.
    #[error("the disks belong to different pools")]
    MixedPools,

    /// Two sources say that they are the same physical disk.
    #[error("two sources are the same disk of the pool")]
    DuplicateDisk,

    /// No disk has a good copy of the newest database.
    #[error("no disk has a good copy of the newest {0}")]
    NoCurrentDatabase(Structure),

    /// So few copies of the database are there that a newer one can exist. Windows
    /// does not start such a pool.
    #[error("only {found} of {total} copies of the {structure} are there; a newer one can exist")]
    TooFewCopies {
        /// The database.
        structure: Structure,
        /// The number of copies that are there and that are good.
        found: usize,
        /// The number of copies that exist.
        total: usize,
    },

    /// Two copies of the pool database have the same sequence, but not the same
    /// records.
    #[error("the copies of the pool database do not agree")]
    DatabasesDiffer,

    /// The extents of a virtual disk do not make a map.
    #[error(transparent)]
    BlockMap(#[from] BlockMapError),

    /// A read failed.
    #[error(transparent)]
    Io(io::Error),

    /// The system has no memory for the metadata.
    #[error("out of memory")]
    OutOfMemory(#[from] OutOfMemory),
}

impl From<io::Error> for SpacesError {
    fn from(error: io::Error) -> Self {
        if io_error_kind(&error) == ErrorKind::OutOfMemory {
            Self::OutOfMemory(OutOfMemory)
        } else {
            Self::Io(error)
        }
    }
}

/// Makes the error for an impossible value.
pub(crate) const fn malformed(structure: Structure, reason: &'static str) -> SpacesError {
    SpacesError::Malformed { structure, reason }
}

/// Keeps an error of one copy of a structure, so that the caller can use another
/// copy. Without memory, another copy does not help.
pub(crate) fn of_copy<T>(result: Result<T>) -> Result<Result<T>> {
    match result {
        Err(error @ SpacesError::OutOfMemory(_)) => Err(error),
        result => Ok(result),
    }
}
