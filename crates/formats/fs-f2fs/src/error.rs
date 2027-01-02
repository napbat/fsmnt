//! Errors of the parser.

use alloc::collections::TryReserveError;
use alloc::string::String;

use fsmnt_parser_core::error::{self as parser_error, ParserError};
use fsmnt_parser_core::memory::OutOfMemory;
use thiserror::Error;

use crate::io;

/// Result type of the F2FS parser.
pub type Result<T, E = F2fsError> = core::result::Result<T, E>;

/// Why a compressed cluster has no valid content.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum DecompressionFault {
    /// The cluster has no block, or its data ends too early.
    #[error("the compressed data is not complete")]
    Truncated,
    /// The data does not follow the format of its algorithm.
    #[error("the compressed data is malformed")]
    Malformed,
    /// The checksum of the compressed data is wrong.
    #[error("the checksum of the compressed data is wrong")]
    Checksum,
    /// The data has more or fewer bytes than a cluster.
    #[error("the decompressed data has {actual} bytes instead of {expected}")]
    Length {
        /// The size of a cluster of the file.
        expected: usize,
        /// The bytes that the decoder wrote.
        actual: usize,
    },
}

/// A damaged structure, an unsupported feature, or an error of the source.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum F2fsError {
    /// The source could not be read.
    #[error("F2FS I/O error: {0:?}")]
    Io(io::Error),

    /// The system has no memory for an allocation.
    #[error("out of memory")]
    OutOfMemory,

    /// Neither superblock has the magic number of F2FS.
    #[error("the source has no F2FS superblock")]
    InvalidMagic,

    /// A superblock has the magic number, but a value in it is not possible.
    #[error("invalid F2FS superblock: {0}")]
    InvalidSuperblock(&'static str),

    /// Neither checkpoint pack is valid.
    #[error("no valid F2FS checkpoint: {0}")]
    NoValidCheckpoint(&'static str),

    /// The volume uses a device that the caller did not give.
    #[error("device {index} of the F2FS volume is missing")]
    MissingDevice {
        /// The position in the device list of the superblock.
        index: usize,
    },

    /// A block address is not in the main area of the volume.
    #[error("F2FS block address {block:#x} is outside the main area")]
    InvalidBlockAddress {
        /// The address in blocks.
        block: u32,
    },

    /// A node number is too large, or the volume has no such node.
    #[error("F2FS node {node} does not exist")]
    NoSuchNode {
        /// The node number.
        node: u32,
    },

    /// A node block belongs to another node or another inode.
    #[error("F2FS block {block:#x} is not the expected block of node {node}")]
    InconsistentNode {
        /// The node number that the caller wants.
        node: u32,
        /// The address of the block.
        block: u32,
    },

    /// The checksum of an inode is wrong.
    #[error("F2FS inode {inode}: checksum {stored:#010x} instead of {actual:#010x}")]
    InodeChecksum {
        /// The inode number.
        inode: u32,
        /// The checksum in the inode.
        stored: u32,
        /// The checksum of its bytes.
        actual: u32,
    },

    /// An inode has a value that is not possible.
    #[error("invalid F2FS inode {inode}: {reason}")]
    InvalidInode {
        /// The inode number.
        inode: u32,
        /// The rule that the inode violates.
        reason: &'static str,
    },

    /// A directory block has an entry that is not possible.
    #[error("invalid entry in F2FS directory {directory}: {reason}")]
    InvalidDirectoryEntry {
        /// The inode number of the directory.
        directory: u32,
        /// The rule that the entry violates.
        reason: &'static str,
    },

    /// The extended attributes of an inode are damaged.
    #[error("invalid extended attributes of F2FS inode {inode}: {reason}")]
    InvalidXattr {
        /// The inode number.
        inode: u32,
        /// The rule that the attributes violate.
        reason: &'static str,
    },

    /// The operation needs a directory.
    #[error("F2FS inode {0} is not a directory")]
    NotADirectory(u32),

    /// The operation needs a file with data.
    #[error("F2FS inode {0} has no data")]
    NotAFile(u32),

    /// The directory has no such name.
    #[error("F2FS entry not found")]
    NotFound,

    /// A cluster of a compressed file is damaged.
    #[error("cluster {cluster} of F2FS inode {inode}: {fault}")]
    Decompression {
        /// The inode number.
        inode: u32,
        /// The number of the cluster in the file.
        cluster: u64,
        /// What is wrong.
        fault: DecompressionFault,
    },

    /// A cluster needs the feature `zstd` of this crate.
    #[error("the F2FS parser was built without the feature `zstd`")]
    ZstdDisabled,

    /// An object is too large for the memory of this process.
    #[error("an F2FS object of {0} bytes does not fit in memory")]
    ObjectTooLarge(u64),

    /// The caller stopped the operation.
    #[error("the operation was cancelled")]
    Cancelled,

    /// The content is encrypted, and the inode has no valid policy for it.
    #[error("F2FS inode {inode} is encrypted: {reason}")]
    Encrypted {
        /// The inode number.
        inode: u32,
        /// Why it cannot be decrypted.
        reason: &'static str,
    },

    /// No registered master key matches the policy of an inode.
    #[error("F2FS inode {inode}: missing fscrypt master key (policy {policy_kind}, ref {key_ref})")]
    MissingFscryptKey {
        /// The inode number.
        inode: u32,
        /// The version of the policy.
        policy_kind: String,
        /// The descriptor or the identifier of the key in hexadecimal digits.
        key_ref: String,
    },

    /// A wrapped key could not be unwrapped.
    #[error("fscrypt key unwrap failed (policy {policy_kind}, ref {key_ref}): {reason}")]
    FscryptKeyUnwrapFailed {
        /// The version of the policy.
        policy_kind: String,
        /// The identifier of the key in hexadecimal digits.
        key_ref: String,
        /// The message of the unwrapper.
        reason: String,
    },

    /// The policy of an inode uses a mode that the parser does not support.
    #[error(
        "F2FS inode {inode}: unsupported fscrypt mode (contents={contents}, filenames={filenames}, flags={flags:#04x})"
    )]
    UnsupportedFscryptMode {
        /// The inode number.
        inode: u32,
        /// The mode for the content.
        contents: u8,
        /// The mode for the names.
        filenames: u8,
        /// The flags of the policy.
        flags: u8,
    },
}

impl F2fsError {
    /// Whether the error says something about the volume, and not about this
    /// process.
    pub(crate) const fn is_damage(&self) -> bool {
        !matches!(self, Self::OutOfMemory | Self::Cancelled)
    }
}

impl From<OutOfMemory> for F2fsError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

impl From<TryReserveError> for F2fsError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

impl From<io::Error> for F2fsError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<linux_fscrypt::FscryptError> for F2fsError {
    fn from(error: linux_fscrypt::FscryptError) -> Self {
        use linux_fscrypt::FscryptError as Error;
        match error {
            Error::InvalidPolicy { inode, reason } => Self::Encrypted { inode, reason },
            Error::MissingKey {
                inode,
                policy_kind,
                key_ref,
            } => Self::MissingFscryptKey {
                inode,
                policy_kind,
                key_ref,
            },
            Error::KeyUnwrapFailed {
                policy_kind,
                key_ref,
                reason,
                ..
            } => Self::FscryptKeyUnwrapFailed {
                policy_kind,
                key_ref,
                reason,
            },
            Error::UnsupportedMode {
                inode,
                contents,
                filenames,
                flags,
            } => Self::UnsupportedFscryptMode {
                inode,
                contents,
                filenames,
                flags,
            },
            Error::OutOfMemory(_) => Self::OutOfMemory,
        }
    }
}

impl ParserError for F2fsError {
    fn io_kind(&self) -> Option<parser_error::ErrorKind> {
        match self {
            Self::Io(error) => Some(parser_error::io_error_kind(error)),
            Self::OutOfMemory => Some(parser_error::ErrorKind::OutOfMemory),
            _ => None,
        }
    }

    fn byte_offset(&self) -> Option<u64> {
        None
    }
}
