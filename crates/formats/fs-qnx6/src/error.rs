//! QNX6 parser errors.

use alloc::collections::TryReserveError;

use fsmnt_parser_core::memory::OutOfMemory;
use fsmnt_parser_core::sync::LockError;
use thiserror::Error;

use crate::SuperblockCopy;
use crate::io;
use fsmnt_parser_core::error::{self as parser_error, ParserError};

/// Result type returned by the QNX6 parser.
pub type Result<T, E = Qnx6Error> = core::result::Result<T, E>;

/// A malformed QNX6 structure, unsupported geometry, or reader failure.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Qnx6Error {
    /// Neither superblock copy was readable and structurally valid.
    #[error("neither QNX6 superblock copy is valid")]
    NoValidSuperblock,

    /// A superblock did not carry the QNX6 magic in either byte order.
    #[error("invalid QNX6 superblock magic")]
    InvalidMagic,

    /// A superblock's stored CRC does not cover its bytes 8 through 511.
    #[error("QNX6 superblock checksum mismatch: stored {stored:#010x}, calculated {actual:#010x}")]
    ChecksumMismatch {
        /// Checksum recorded by the superblock.
        stored: u32,
        /// Checksum calculated from the covered bytes.
        actual: u32,
    },

    /// The filesystem block size is not one of QNX6's supported sizes.
    #[error("invalid QNX6 block size {0}; expected 512, 1024, 2048, or 4096")]
    InvalidBlockSize(u32),

    /// A free-space or inode count exceeds its corresponding total.
    #[error("invalid QNX6 superblock counts: {0}")]
    InvalidCounts(&'static str),

    /// A metadata or file tree uses more indirection than the format allows.
    #[error("QNX6 {tree} tree has {levels} levels; maximum is 5")]
    InvalidTreeDepth {
        /// Tree whose root carried the invalid value.
        tree: &'static str,
        /// Indirection level recorded on disk.
        levels: u8,
    },

    /// Both checksummed copies stand up but disagree on immutable geometry.
    #[error("QNX6 superblock copies disagree on immutable volume geometry")]
    ConflictingSuperblocks,

    /// An inode belongs to a snapshot copy that this volume could not open.
    #[error("QNX6 {0:?} snapshot is unavailable")]
    SnapshotUnavailable(SuperblockCopy),

    /// Checked arithmetic rejected a corrupt on-disk value.
    #[error("QNX6 offset or length overflow while calculating {0}")]
    Overflow(&'static str),

    /// An inode number is zero or exceeds the superblock's inode count.
    #[error("QNX6 inode {inode} is outside the valid range 1..={maximum}")]
    InvalidInodeNumber {
        /// Requested inode number.
        inode: u32,
        /// Maximum inode number declared by the filesystem.
        maximum: u32,
    },

    /// A block pointer names a block beyond the filesystem's data area.
    #[error("QNX6 block pointer {block} is outside the {maximum}-block filesystem")]
    InvalidBlockPointer {
        /// Invalid filesystem block number.
        block: u32,
        /// Total number of filesystem blocks.
        maximum: u32,
    },

    /// A logical block cannot be represented by a tree's pointer depth.
    #[error("QNX6 logical block {block} exceeds a {levels}-level tree's capacity")]
    TreeCapacityExceeded {
        /// Logical block index requested from the file.
        block: u64,
        /// Indirection level recorded by the tree root.
        levels: u8,
    },

    /// A metadata file is shorter than the superblock count requires.
    #[error("QNX6 {tree} metadata file is too short for byte range {offset}..{end}")]
    MetadataTooShort {
        /// Metadata tree being read.
        tree: &'static str,
        /// First requested byte.
        offset: u64,
        /// Exclusive requested end.
        end: u64,
    },

    /// The root inode is not a directory.
    #[error("QNX6 root inode is not a directory")]
    RootNotDirectory,

    /// A requested directory operation targeted a non-directory inode.
    #[error("QNX6 inode {0} is not a directory")]
    NotADirectory(u32),

    /// A requested file operation targeted a directory.
    #[error("QNX6 inode {0} is a directory")]
    NotAFile(u32),

    /// A directory contains a partial or malformed fixed-size record.
    #[error("invalid QNX6 directory record at byte {offset}: {reason}")]
    InvalidDirectoryEntry {
        /// Byte offset within the directory file.
        offset: u64,
        /// Structural rule that the entry violated.
        reason: &'static str,
    },

    /// A directory states more bytes than the filesystem holds.
    #[error("QNX6 directory inode {inode} states {size} bytes; the filesystem holds {maximum}")]
    InvalidDirectorySize {
        /// Directory inode number.
        inode: u32,
        /// Size recorded in the inode.
        size: u64,
        /// Size of the filesystem data area in bytes.
        maximum: u64,
    },

    /// A long-filename block declares more bytes than the format permits.
    #[error("invalid QNX6 long filename length {length} at block index {index}")]
    InvalidLongName {
        /// Index in the long-filename metadata file.
        index: u32,
        /// Name length recorded in the block.
        length: u16,
    },

    /// A path component was not present in its parent directory.
    #[error("QNX6 entry not found")]
    NotFound,

    /// A file or directory is too large to represent in this process.
    #[error("QNX6 object length {0} cannot be allocated in this process")]
    ObjectTooLarge(u64),

    /// The writer does not support this volume, or a change of it is not safe.
    #[error("the QNX6 volume cannot be changed: {reason}")]
    NotWritable {
        /// What is wrong.
        reason: &'static str,
    },

    /// One superblock is damaged, so the newest snapshot can be lost.
    #[error("the QNX6 {0:?} superblock is damaged; repair it before a change")]
    DamagedSuperblock(SuperblockCopy),

    /// A block of an object is free in the allocation bitmap.
    #[error("QNX6 block {0} is in use, but the bitmap has it as free")]
    DamagedBitmap(u32),

    /// The name exists already.
    #[error("QNX6 entry already exists")]
    AlreadyExists,

    /// The directory has entries.
    #[error("QNX6 directory is not empty")]
    DirectoryNotEmpty,

    /// A name is empty, too long, or has bytes that QNX does not permit.
    #[error("invalid QNX6 name")]
    InvalidName,

    /// The target of a symbolic link is empty or too long.
    #[error("invalid target of a QNX6 symbolic link")]
    InvalidLinkTarget,

    /// A directory cannot move into itself.
    #[error("a QNX6 directory cannot move into itself")]
    MoveIntoItself,

    /// QNX needs this inode, so nobody can remove or move it.
    #[error("QNX6 inode {0} belongs to the system")]
    SystemInode(u32),

    /// The object has as many names as its link counter can hold.
    #[error("QNX6 inode {0} has too many links")]
    TooManyLinks(u32),

    /// The volume has no free block.
    #[error("the QNX6 volume is full")]
    DiskFull,

    /// The volume has no free inode.
    #[error("the QNX6 volume has no free inode")]
    NoFreeInode,

    /// A file cannot have this size.
    #[error("the QNX6 file is too large")]
    FileTooLarge,

    /// The handle belongs to another volume.
    #[error("unknown QNX6 handle")]
    UnknownHandle,

    /// The system gives no lock.
    #[error("no lock for the QNX6 volume: {0}")]
    Lock(LockError),

    /// Reserving memory for parser output failed.
    #[error("could not allocate memory for QNX6 parser output")]
    AllocationFailed,

    /// The underlying source could not be read or sought.
    #[error("QNX6 I/O error: {0:?}")]
    Io(io::Error),
}

impl From<OutOfMemory> for Qnx6Error {
    fn from(_: OutOfMemory) -> Self {
        Self::AllocationFailed
    }
}

impl From<TryReserveError> for Qnx6Error {
    fn from(_: TryReserveError) -> Self {
        Self::AllocationFailed
    }
}

impl From<LockError> for Qnx6Error {
    fn from(error: LockError) -> Self {
        match error {
            LockError::OutOfMemory => Self::AllocationFailed,
            LockError::NoSource => Self::Lock(error),
        }
    }
}

impl From<io::Error> for Qnx6Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl ParserError for Qnx6Error {
    fn io_kind(&self) -> Option<parser_error::ErrorKind> {
        let Self::Io(error) = self else {
            return None;
        };
        Some(parser_error::io_error_kind(error))
    }

    fn byte_offset(&self) -> Option<u64> {
        match self {
            Self::InvalidDirectoryEntry { offset, .. } => Some(*offset),
            _ => None,
        }
    }
}
