//! Why an image could not be opened or read.

#[cfg(feature = "std")]
use std::path::{Path, PathBuf};

use fsmnt_parser_core::io::{self, ErrorKind};
use fsmnt_parser_core::memory::OutOfMemory;
use fsmnt_parser_core::sync::LockError;

use crate::layer::CHAIN_LIMIT;
use crate::{ImageFormat, VhdError, VhdxError};

/// Why an image could not be opened, read or made.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ImageError {
    /// The bytes of the container could not be read or written.
    // Not transparent: a caller must see the I/O error as the source.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// The structures of a VHD are not valid.
    #[error("{0}")]
    Vhd(#[from] VhdError),
    /// The structures of a VHDX are not valid.
    #[error("{0}")]
    Vhdx(#[from] VhdxError),
    /// The segments of an EWF image are not valid.
    #[cfg(feature = "std")]
    #[error("{0}")]
    Ewf(#[from] ::ewf::EwfError),
    /// The format has more than one file, so a reader alone is not enough.
    #[error("an {0} image opens only by its path")]
    NeedsPath(ImageFormat),
    /// The crate does not write this format.
    #[error("{0} images can only be read")]
    ReadOnlyFormat(ImageFormat),
    /// The image is a differencing disk, and there is no parent for it.
    #[error("the image is a differencing disk and needs its parent")]
    ParentRequired,
    /// The parent is not the disk that the differencing disk was made from.
    #[error("the identifier or the size of the parent image does not match")]
    ParentMismatch,
    /// The parent file has another time than the one that the differencing disk states,
    /// so its content can be another one. Only a VHD states a time.
    #[error("the parent image changed after the differencing image was made")]
    ParentChanged,
    /// A new differencing image needs a parent that does not change.
    #[error("the parent of a new differencing image must be open only for reading")]
    OpenParentForReading,
    /// The image was opened without changes in mind.
    #[error("the image is open only for reading")]
    OpenedReadOnly,
    /// A new image cannot have these properties.
    #[error("a new {format} image cannot be made: {reason}")]
    InvalidOptions {
        /// The format of the new image.
        format: ImageFormat,
        /// The property that the format does not have.
        reason: &'static str,
    },
    /// The chain of parents is too long.
    #[error("the chain of parent images has more than {CHAIN_LIMIT} layers")]
    ParentChainTooDeep,
    /// An image is its own parent.
    #[cfg(feature = "std")]
    #[error("the chain of parent images comes back to {}", .0.display())]
    ParentCycle(PathBuf),
    /// No file that the image names is its parent.
    #[cfg(feature = "std")]
    #[error("{0}")]
    ParentNotFound(#[from] ParentSearchError),
    /// Another program changes the image.
    #[error("another program changes the image")]
    InUse,
    /// A writer without `std` needs the locks of the system.
    #[error("{0}")]
    Lock(#[source] LockError),
    /// The memory for a table of the image could not be allocated.
    #[error("out of memory")]
    OutOfMemory,
}

impl From<OutOfMemory> for ImageError {
    fn from(_: OutOfMemory) -> Self {
        Self::OutOfMemory
    }
}

impl From<LockError> for ImageError {
    fn from(error: LockError) -> Self {
        match error {
            LockError::OutOfMemory => Self::OutOfMemory,
            error @ LockError::NoSource => Self::Lock(error),
        }
    }
}

/// The [`ImageError`] stays in the I/O error, if it has a place for a cause.
impl From<ImageError> for io::Error {
    fn from(error: ImageError) -> Self {
        let kind = match error {
            ImageError::Io(error) => return error,
            ImageError::Vhd(VhdError::OutOfBounds) | ImageError::Vhdx(VhdxError::OutOfBounds) => {
                ErrorKind::UnexpectedEof
            }
            ImageError::OutOfMemory => ErrorKind::OutOfMemory,
            ImageError::OpenedReadOnly
            | ImageError::InvalidOptions { .. }
            | ImageError::Lock(_) => ErrorKind::InvalidInput,
            _ => ErrorKind::InvalidData,
        };
        kind.with_error(error)
    }
}

/// An image file that could not be opened or made.
#[cfg(feature = "std")]
#[derive(Debug, thiserror::Error)]
#[error("failed to open image {path:?}: {source}")]
pub struct ImageOpenError {
    path: PathBuf,
    source: ImageError,
}

#[cfg(feature = "std")]
impl ImageOpenError {
    pub(crate) fn new(path: impl Into<PathBuf>, source: impl Into<ImageError>) -> Self {
        Self {
            path: path.into(),
            source: source.into(),
        }
    }

    /// Path whose image container could not be opened.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Why the image could not be opened. [`source`](std::error::Error::source)
    /// gives the same error without its type.
    #[must_use]
    pub const fn reason(&self) -> &ImageError {
        &self.source
    }
}

/// The files that are not the parent of a differencing disk.
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct ParentSearchError {
    pub(crate) tried: Vec<ImageOpenError>,
}

#[cfg(feature = "std")]
impl ParentSearchError {
    /// Returns each file that the image names, and why it is not the parent. It
    /// is empty if the image names no file.
    #[must_use]
    pub fn tried(&self) -> &[ImageOpenError] {
        &self.tried
    }
}

#[cfg(feature = "std")]
impl std::fmt::Display for ParentSearchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.tried.is_empty() {
            return f.write_str("the image does not name its parent");
        }
        f.write_str("no parent image fits")?;
        for (index, error) in self.tried.iter().enumerate() {
            let separator = if index == 0 { ": " } else { "; " };
            write!(f, "{separator}{error}")?;
        }
        Ok(())
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ParentSearchError {
    /// The first file is the one that the image prefers.
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.tried.first().map(|error| error as _)
    }
}
