//! The errors of the crate.

use fsmnt_parser_core::io_error_kind;
use fsmnt_parser_core::memory::OutOfMemory;

use crate::io::{self, ErrorKind};

/// The result of an operation of this crate.
pub type Result<T, E = LvmError> = core::result::Result<T, E>;

/// Why the metadata of a member or a group cannot be used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LvmError {
    /// The label of the physical volume is damaged.
    #[error("the LVM label is damaged: {0}")]
    Label(LabelFault),
    /// The header of a metadata area is damaged.
    #[error("the LVM metadata area at byte {offset} is damaged: {fault}")]
    Area {
        /// The offset of the area on the member.
        offset: u64,
        /// What is wrong.
        fault: AreaFault,
    },
    /// The metadata text has a valid checksum, but it makes no sense.
    #[error("the LVM metadata text is not valid")]
    Text(#[from] TextError),
    /// The metadata refers to bytes after the end of the member.
    #[error("the LVM metadata at byte {offset} is after the end of the disk")]
    OutOfBounds {
        /// The offset on the member.
        offset: u64,
    },
    /// The members do not belong to one volume group.
    #[error("the disks belong to more than one LVM volume group")]
    MixedGroups,
    /// The reader failed.
    #[error(transparent)]
    Io(io::Error),
    /// The system has no memory for the metadata.
    #[error("out of memory")]
    OutOfMemory(#[from] OutOfMemory),
}

impl From<io::Error> for LvmError {
    fn from(error: io::Error) -> Self {
        if io_error_kind(&error) == ErrorKind::OutOfMemory {
            Self::OutOfMemory(OutOfMemory)
        } else {
            Self::Io(error)
        }
    }
}

/// What is wrong with a label.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum LabelFault {
    /// The checksum does not match.
    #[error("the checksum does not match")]
    Checksum,
    /// The label states another sector than the one that it is in.
    #[error("it states another sector")]
    Sector,
    /// The header of the physical volume does not fit the sector.
    #[error("the header does not fit the sector")]
    Layout,
    /// The identifier of the physical volume has characters that LVM does not use.
    #[error("the identifier is not valid")]
    Uuid,
}

/// What is wrong with a metadata area.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum AreaFault {
    /// The magic number is not there.
    #[error("the magic number is missing")]
    Magic,
    /// The checksum of the header does not match.
    #[error("the checksum of the header does not match")]
    HeaderChecksum,
    /// The version is unknown.
    #[error("the version is unknown")]
    Version,
    /// The header states another offset than its own, or an impossible size.
    #[error("the offset or the size is not valid")]
    Geometry,
    /// The text is not in the area.
    #[error("the text is outside the area")]
    TextLocation,
    /// The text is longer than this crate reads.
    #[error("the text is too long")]
    TextSize,
    /// The checksum of the text does not match.
    #[error("the checksum of the text does not match")]
    TextChecksum,
}

/// Where the metadata text is not valid, and why.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("line {line}: {fault}")]
pub struct TextError {
    /// The line, from 1. It is 0 if the fault has no line.
    pub line: u32,
    /// What is wrong.
    pub fault: TextFault,
}

/// What is wrong with the metadata text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum TextFault {
    /// A name, a value or a sign is missing.
    #[error("a name, a value or a sign is missing")]
    Syntax,
    /// A string has no end.
    #[error("a string has no end")]
    OpenString,
    /// A number does not fit 64 bits.
    #[error("a number is too large")]
    Number,
    /// The sections are nested too deep.
    #[error("the sections are nested too deep")]
    Depth,
    /// The text has too many values.
    #[error("there are too many values")]
    Values,
    /// The text has no volume group, or a version that is not 1.
    #[error("there is no volume group of a known version")]
    NoGroup,
    /// This field is missing, or its value is not valid.
    #[error("the field '{0}' is missing or not valid")]
    Field(&'static str),
}
