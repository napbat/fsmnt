//! Conversions between the errors of this crate and the ones of others.

use alloc::collections::TryReserveError;

use fsmnt_parser_core::error::{self as fse, ParserError};
use fsmnt_parser_core::memory::OutOfMemory;
use fsmnt_parser_core::sync::LockError;

use super::NtfsError;
use crate::io;

impl From<io::Error> for NtfsError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<OutOfMemory> for NtfsError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

impl From<LockError> for NtfsError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::OutOfMemory => Self::OutOfMemory,
            LockError::NoSource => Self::NoLock,
        }
    }
}

impl From<TryReserveError> for NtfsError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

#[cfg(feature = "compression")]
impl From<nt_compression::Error> for NtfsError {
    fn from(error: nt_compression::Error) -> Self {
        match error {
            nt_compression::Error::OutOfMemory => Self::OutOfMemory,
            error => Self::DecompressionError(error),
        }
    }
}

impl From<fse::ErrorKind> for NtfsError {
    fn from(kind: fse::ErrorKind) -> Self {
        Self::Io(kind.into())
    }
}

impl ParserError for NtfsError {
    fn io_kind(&self) -> Option<fse::ErrorKind> {
        let Self::Io(e) = self else {
            return None;
        };
        Some(fse::io_error_kind(e))
    }

    fn byte_offset(&self) -> Option<u64> {
        match self {
            Self::AttributeNotFound { position, .. }
            | Self::AttributeOfDifferentType { position, .. }
            | Self::RecordTooSmall { position, .. }
            | Self::InvalidAttributeLength { position, .. }
            | Self::InvalidAttributeNameLength { position, .. }
            | Self::InvalidAttributeNameOffset { position, .. }
            | Self::InvalidByteCountInDataRunHeader { position, .. }
            | Self::InvalidClusterCountInDataRunHeader { position, .. }
            | Self::InvalidFileAllocatedSize { position, .. }
            | Self::InvalidFileSignature { position, .. }
            | Self::InvalidFileUsedSize { position, .. }
            | Self::InvalidIndexAllocatedSize { position, .. }
            | Self::InvalidIndexEntryDataRange { position, .. }
            | Self::InvalidIndexEntrySize { position, .. }
            | Self::InvalidIndexRootEntriesOffset { position, .. }
            | Self::InvalidIndexRootUsedSize { position, .. }
            | Self::InvalidIndexRootEntriesRange { position, .. }
            | Self::InvalidIndexSignature { position, .. }
            | Self::InvalidIndexUsedSize { position, .. }
            | Self::InvalidNonResidentValueDataRange { position, .. }
            | Self::InvalidResidentAttributeValueLength { position, .. }
            | Self::InvalidResidentAttributeValueOffset { position, .. }
            | Self::InvalidStructuredValueSize { position, .. }
            | Self::InvalidTwoByteSignature { position, .. }
            | Self::InvalidOemId { position, .. }
            | Self::BitLockerEncrypted { position, .. }
            | Self::InvalidUpdateSequenceCount { position, .. }
            | Self::InvalidUpdateSequenceNumberRange { position, .. }
            | Self::InvalidVcnInDataRunHeader { position, .. }
            | Self::MissingIndexAllocation { position }
            | Self::NotADirectory { position }
            | Self::UnexpectedAttributeListAttribute { position }
            | Self::UnexpectedNonResidentAttribute { position }
            | Self::UnexpectedResidentAttribute { position }
            | Self::UnsupportedAttributeType { position, .. }
            | Self::UnsupportedFileNamespace { position, .. }
            | Self::UpdateSequenceArrayExceedsRecordSize { position, .. }
            | Self::UpdateSequenceNumberMismatch { position, .. }
            | Self::VcnMismatchInIndexAllocation { position, .. }
            | Self::VcnOutOfBoundsInIndexAllocation { position, .. }
            | Self::InvalidUsnRecord { position, .. }
            | Self::InvalidSid { position, .. }
            | Self::InvalidSecurityDescriptor { position, .. }
            | Self::InvalidAcl { position, .. }
            | Self::InvalidQuotaEntry { position, .. }
            | Self::InvalidObjectIdIndexEntry { position, .. }
            | Self::InvalidReparsePointIndexEntry { position, .. }
            | Self::InvalidAce { position, .. }
            | Self::InvalidSdsEntry { position, .. }
            | Self::CircularAttributeList { position, .. }
            | Self::IndexBTreeTooDeep { position, .. }
            | Self::InvalidReparsePointData { position, .. }
            | Self::ReparseTagMismatch { position, .. }
            | Self::ReparseDataTooLarge { position, .. }
            | Self::InvalidLogFileRecord { position, .. }
            | Self::InvalidEfsMetadata { position, .. }
            | Self::InvalidTxfData { position, .. }
            | Self::UnsupportedLfsVersion { position, .. } => {
                position.value().map(core::num::NonZero::get)
            }
            Self::BufferTooSmall { .. }
            | Self::AlreadyExists
            | Self::CompressedFile
            | Self::Damaged { .. }
            | Self::DirectoryNotEmpty
            | Self::DiskFull
            | Self::EncryptedFile
            | Self::FileTooLarge
            | Self::Hibernated
            | Self::InvalidName
            | Self::IsADirectory
            | Self::LogNotClean
            | Self::MoveIntoItself
            | Self::NoLock
            | Self::NotFound
            | Self::NotWritable { .. }
            | Self::SystemFile
            | Self::TooManyLinks
            | Self::UnknownHandle
            | Self::UnsupportedVersion { .. }
            | Self::VolumeDirty
            | Self::WofFile
            | Self::Cancelled
            | Self::InvalidFileRecordNumber { .. }
            | Self::InvalidMftLcn
            | Self::InvalidMftMirrLcn
            | Self::InvalidRecordSizeInfo { .. }
            | Self::InvalidSectorsPerCluster { .. }
            | Self::InvalidTime
            | Self::InvalidUpcaseTableSize { .. }
            | Self::Io(..)
            | Self::LcnTooBig { .. }
            | Self::TotalSectorsTooBig { .. }
            | Self::UnsupportedClusterSize { .. }
            | Self::UnsupportedSectorSize { .. }
            | Self::ClusterOutOfRange { .. }
            | Self::OutOfMemory
            | Self::InvalidCompressionUnit
            | Self::InvalidWofData { .. }
            | Self::UnsupportedFeature { .. }
            | Self::CompressedAttributeNotSupported
            | Self::MftRecordParseFailed { .. }
            | Self::VcnTooBig { .. } => None,
            #[cfg(feature = "compression")]
            Self::DecompressionError(..) => None,
        }
    }
}

// To stay compatible with standardized interfaces (e.g. io::Read, io::Seek),
// we sometimes need to convert from NtfsError to io::Error.
impl From<NtfsError> for io::Error {
    fn from(error: NtfsError) -> Self {
        match error {
            NtfsError::Io(e) => e,
            // An error with a source would need memory again.
            NtfsError::OutOfMemory => OutOfMemory.into(),
            #[cfg(feature = "std")]
            other => std::io::Error::other(other),
            #[cfg(not(feature = "std"))]
            _ => io::ErrorKind::Other.into(),
        }
    }
}
