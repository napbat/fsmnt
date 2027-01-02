use fsmnt_parser_core::error::{self as fse, ParserError};
use fsmnt_parser_core::memory::OutOfMemory;
use fsmnt_parser_core::sync::LockError;
use thiserror::Error;

use crate::io;

/// Central result type of fs-fat.
pub type Result<T, E = FatError> = core::result::Result<T, E>;

/// Central error type of fs-fat.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FatError {
    /// The volume does not end its boot sector with the FAT signature.
    #[error("Invalid boot signature: expected 0xAA55, found {actual:#06x}")]
    InvalidBootSignature {
        /// Signature value read from the boot sector.
        actual: u16,
    },

    /// The input is a `BitLocker` container rather than a directly readable FAT volume.
    #[error(
        "The volume is BitLocker-encrypted (OEM ID: {oem_id:?}). Decrypt the volume before parsing as FAT."
    )]
    BitLockerEncrypted {
        /// OEM identifier that marks the `BitLocker` container.
        oem_id: [u8; 8],
    },

    /// The BIOS parameter block specifies an unsupported sector size.
    #[error("Invalid bytes per sector: {actual} (must be 512, 1024, 2048, or 4096)")]
    InvalidBytesPerSector {
        /// Unsupported sector size from the parameter block.
        actual: u16,
    },

    /// The BIOS parameter block specifies an invalid cluster geometry.
    #[error("Invalid sectors per cluster: {actual} (must be a power of 2)")]
    InvalidSectorsPerCluster {
        /// Invalid sectors-per-cluster value from the parameter block.
        actual: u8,
    },

    /// The extended boot-sector structure could not be decoded.
    #[error("Failed to parse boot sector structure")]
    BootSectorParseFailed,

    /// The BIOS parameter block could not be decoded.
    #[error("Failed to parse BPB (BIOS Parameter Block)")]
    BpbParseFailed,

    /// Boot-sector geometry overflowed while deriving volume offsets.
    #[error("BPB fields cause arithmetic overflow")]
    BpbOverflow,

    /// The cluster count and boot-sector layout identify conflicting FAT variants.
    #[error(
        "Invalid FAT type: cluster count {cluster_count} does not match expected FAT32 structure"
    )]
    InvalidFatType {
        /// Number of data clusters derived from the boot sector.
        cluster_count: u32,
    },

    /// A FAT32 volume declares a fixed FAT12/16 root-entry table.
    #[error("Invalid root entry count: {actual} (must be 0 for FAT32)")]
    InvalidRootEntryCount {
        /// Invalid root-entry count from the parameter block.
        actual: u16,
    },

    /// The BIOS parameter block declares an invalid count of allocation tables.
    #[error("Invalid number of FATs: {actual} (typically 1 or 2)")]
    InvalidNumFats {
        /// Invalid allocation-table count from the parameter block.
        actual: u8,
    },

    /// The BIOS parameter block does not reserve any boot sectors.
    #[error("Invalid reserved sector count: {actual}")]
    InvalidReservedSectors {
        /// Invalid reserved-sector count from the parameter block.
        actual: u16,
    },

    /// The declared volume has no sectors available for file data.
    #[error("Invalid total sectors: filesystem appears to have no data area")]
    InvalidTotalSectors,

    /// A cluster number lies outside the volume's data-cluster range.
    #[error("Invalid cluster number: {cluster}")]
    InvalidCluster {
        /// Out-of-range cluster number.
        cluster: u32,
    },

    /// A cluster chain references a cluster marked unusable by the FAT.
    #[error("Cluster {cluster} is marked as bad")]
    BadCluster {
        /// Cluster number carrying the bad-cluster marker.
        cluster: u32,
    },

    /// Traversal exceeded the maximum possible length of a valid cluster chain.
    #[error("Cluster chain loop detected (exceeded maximum of {max_clusters} clusters)")]
    ClusterChainLoop {
        /// Maximum number of data clusters in the volume.
        max_clusters: u32,
    },

    /// An operation that requires a directory received a regular file.
    #[error("Not a directory")]
    NotADirectory,

    /// An operation that requires a regular file received a directory.
    #[error("Is a directory")]
    IsADirectory,

    /// No directory entry matched the requested path.
    #[error("File or directory not found")]
    NotFound,

    /// A directory record could not be decoded at its on-disk location.
    #[error("Malformed directory entry at byte offset {byte_offset:#x}")]
    MalformedDirEntry {
        /// Absolute byte offset of the malformed record.
        byte_offset: u64,
    },

    /// A timestamp could not be represented by FAT's 1980–2107 date range.
    #[error("Invalid time value")]
    InvalidTime,

    /// No cluster is free for new data.
    #[error("The volume is full")]
    DiskFull,

    /// A directory cannot hold more entries.
    ///
    /// The root directory of FAT12 and FAT16 has a fixed size, and another
    /// directory has at most 65,536 slots.
    #[error("The directory is full")]
    DirectoryFull,

    /// A file cannot have 4 GiB or more.
    #[error("The file would be larger than 4 GiB")]
    FileTooLarge,

    /// The name to create exists already.
    #[error("File or directory exists already")]
    AlreadyExists,

    /// The directory to remove or replace has entries.
    #[error("The directory is not empty")]
    DirectoryNotEmpty,

    /// FAT cannot store the name, or the path names the root directory.
    #[error("Invalid file name")]
    InvalidName,

    /// A directory cannot move into itself.
    #[error("A directory cannot move into itself")]
    MoveIntoItself,

    /// The handle belongs to another volume, or the volume was closed.
    #[error("The file handle does not belong to this volume")]
    UnknownHandle,

    /// The layout of the volume does not permit changes.
    #[error("The volume cannot be changed: {reason}")]
    NotWritable {
        /// What is wrong with the layout.
        reason: &'static str,
    },

    /// The caller stopped the search for deleted files.
    #[error("cancelled")]
    Cancelled,

    /// The system has no memory for an allocation.
    #[error("out of memory")]
    OutOfMemory,

    /// Access to the underlying volume failed.
    #[error("I/O error: {0:?}")]
    Io(io::Error),
}

impl From<OutOfMemory> for FatError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

impl From<LockError> for FatError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::OutOfMemory => Self::OutOfMemory,
            LockError::NoSource => Self::Io(error.into()),
        }
    }
}

impl From<io::Error> for FatError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl ParserError for FatError {
    fn io_kind(&self) -> Option<fse::ErrorKind> {
        let Self::Io(e) = self else {
            return None;
        };
        Some(fse::io_error_kind(e))
    }

    fn byte_offset(&self) -> Option<u64> {
        match self {
            Self::MalformedDirEntry { byte_offset } => Some(*byte_offset),
            _ => None,
        }
    }
}

impl From<FatError> for io::Error {
    fn from(error: FatError) -> Self {
        match error {
            FatError::Io(e) => e,
            FatError::OutOfMemory => OutOfMemory.into(),
            #[cfg(feature = "std")]
            other => std::io::Error::other(other),
            #[cfg(not(feature = "std"))]
            _ => io::ErrorKind::Other.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_io_error() {
        let io_err: io::Error = io::ErrorKind::InvalidInput.into();
        let fat_err: FatError = io_err.into();
        match fat_err {
            FatError::Io(e) => assert_eq!(fse::io_error_kind(&e), io::ErrorKind::InvalidInput),
            _ => panic!("Expected FatError::Io variant"),
        }
    }

    #[test]
    fn into_io_error_unwraps_io_variant() {
        let original: io::Error = io::ErrorKind::InvalidData.into();
        let fat_err = FatError::Io(original);
        let converted: io::Error = fat_err.into();
        assert_eq!(fse::io_error_kind(&converted), io::ErrorKind::InvalidData);
    }

    #[test]
    fn into_io_error_wraps_non_io_variant() {
        let fat_err = FatError::NotFound;
        let converted: io::Error = fat_err.into();
        assert_eq!(fse::io_error_kind(&converted), io::ErrorKind::Other);
    }

    #[test]
    fn fs_error_io_kind_interrupted() {
        let err = FatError::Io(io::ErrorKind::Interrupted.into());
        assert_eq!(
            ParserError::io_kind(&err),
            Some(fse::ErrorKind::Interrupted),
        );
    }

    #[test]
    fn fs_error_io_kind_unexpected_eof() {
        let err = FatError::Io(io::ErrorKind::UnexpectedEof.into());
        assert_eq!(
            ParserError::io_kind(&err),
            Some(fse::ErrorKind::UnexpectedEof),
        );
    }

    #[test]
    fn fs_error_non_io_has_no_io_kind() {
        let err = FatError::NotFound;
        assert_eq!(ParserError::io_kind(&err), None);
    }

    #[test]
    fn fs_error_byte_offset_none_for_non_positional() {
        let err = FatError::InvalidCluster { cluster: 42 };
        assert_eq!(ParserError::byte_offset(&err), None);
    }

    #[test]
    fn fs_error_byte_offset_some_for_malformed_dir_entry() {
        let err = FatError::MalformedDirEntry {
            byte_offset: 0x2400,
        };
        assert_eq!(ParserError::byte_offset(&err), Some(0x2400));
    }
}
