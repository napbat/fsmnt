//! The errors of the parser.

use fsmnt_parser_core::block_map::BlockMapError;
use fsmnt_parser_core::error::{ErrorKind, ParserError, io_error_kind};
use fsmnt_parser_core::io;
use fsmnt_parser_core::memory::OutOfMemory;
use thiserror::Error;

/// The result of an operation of this crate.
pub type Result<T, E = MdError> = core::result::Result<T, E>;

/// Why the metadata of an array cannot be used.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MdError {
    /// A read of the member failed.
    #[error("cannot read the md member: {0}")]
    Io(#[source] io::Error),

    /// The caller gave a sector size that no disk has.
    #[error("{0} is not the size of a sector")]
    SectorSize(u32),

    /// The checksum of a superblock is wrong.
    #[error(
        "the md superblock at byte {offset} has the checksum {stored:#010x}, but its bytes give {actual:#010x}"
    )]
    Checksum {
        /// The offset of the superblock on the member.
        offset: u64,
        /// The checksum in the superblock.
        stored: u32,
        /// The checksum of its bytes.
        actual: u32,
    },

    /// A field of a superblock has an impossible value.
    #[error("the md superblock at byte {offset} has an impossible value: {field}")]
    Field {
        /// The offset of the superblock on the member.
        offset: u64,
        /// The name of the field.
        field: &'static str,
    },

    /// The members belong to more than one array.
    #[error("the members belong to different md arrays")]
    MixedGroups,

    /// A member is missing, and only its superblock records how large it is.
    #[error("member {0} of the md array is missing, so the place of the data is not known")]
    UnknownSize(u32),

    /// The array is valid, but this crate cannot describe it.
    #[error(transparent)]
    Unsupported(#[from] Unsupported),

    /// The geometry of the array does not make a volume.
    #[error("the md array does not make a volume")]
    Map(#[from] BlockMapError),

    /// The system has no memory for the metadata.
    #[error("out of memory")]
    OutOfMemory(#[from] OutOfMemory),
}

/// A property of an array that this crate cannot describe.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[non_exhaustive]
pub enum Unsupported {
    /// The level has no map, such as `multipath`.
    #[error("the md level {0} is not supported")]
    Level(i32),

    /// The level is known, but not this layout of it. An example is the *far*
    /// or the *offset* layout of RAID 10.
    #[error("the layout {layout:#x} of md level {level} is not supported")]
    Layout {
        /// The number of the level.
        level: i32,
        /// The layout in the superblock.
        layout: u32,
    },

    /// A RAID 0 with members of different sizes does not record its layout.
    /// Old kernels used two layouts, so the place of the data is not known. The
    /// kernel also refuses such an array.
    #[error("the RAID 0 has members of different sizes, but does not record its layout")]
    UnrecordedLayout,

    /// The array is in the middle of a change of its geometry.
    #[error("a reshape of the md array is not complete")]
    Reshape,

    /// The superblock uses features that this crate does not know.
    #[error("the md superblock uses unknown features ({0:#x})")]
    Features(u32),
}

impl From<io::Error> for MdError {
    fn from(error: io::Error) -> Self {
        if io_error_kind(&error) == ErrorKind::OutOfMemory {
            Self::OutOfMemory(OutOfMemory)
        } else {
            Self::Io(error)
        }
    }
}

impl ParserError for MdError {
    fn io_kind(&self) -> Option<ErrorKind> {
        match self {
            Self::Io(error) => Some(io_error_kind(error)),
            Self::OutOfMemory(_) => Some(ErrorKind::OutOfMemory),
            _ => None,
        }
    }

    fn byte_offset(&self) -> Option<u64> {
        match self {
            Self::Checksum { offset, .. } | Self::Field { offset, .. } => Some(*offset),
            _ => None,
        }
    }
}
