//! Finds the format of an image, and reads its media.

use alloc::boxed::Box;
use core::fmt;
#[cfg(feature = "std")]
use std::path::Path;

#[cfg(feature = "std")]
use fsmnt_hostfile::HostFile;
use fsmnt_parser_core::io::{self, ReadAt};
use tracing::debug;

use crate::{
    ImageContainer, ImageError, ImageFormat, PlainMedia, VhdLayer, VhdxLayer, VirtualDisk,
};
#[cfg(feature = "std")]
use crate::{ImageOpenError, chain, ewf::EwfImageReader, lock};

/// A decoded view of a supported disk-image container.
///
/// The media comes from the container on demand, so a large image needs little
/// memory. Many threads can read it at the same time. A program that needs a
/// position uses a [`ReadCursor`](fsmnt_parser_core::io::ReadCursor).
pub struct ImageReader {
    inner: Box<dyn ImageContainer>,
}

impl fmt::Debug for ImageReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageReader")
            .field("format", &self.format())
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl ImageReader {
    /// Opens an image that one reader holds: raw media, a VHD or a VHDX.
    ///
    /// Bytes without a signature are raw media. For a differencing disk, see
    /// [`VirtualDisk::with_parent`].
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::ParentRequired`] for a differencing disk, and
    /// [`ImageError::NeedsPath`] for EWF. Returns another error if the reader fails
    /// or the structures of the container are not valid.
    pub fn from_reader(reader: impl ReadAt + 'static) -> Result<Self, ImageError> {
        let inner: Box<dyn ImageContainer> = match ImageFormat::detect(&reader)? {
            ImageFormat::Raw => Box::new(PlainMedia::with_format(reader, ImageFormat::Raw)?),
            ImageFormat::Vhd => Box::new(VirtualDisk::new(VhdLayer::open(reader)?)?),
            ImageFormat::Vhdx => Box::new(VirtualDisk::new(VhdxLayer::open(reader)?)?),
            ImageFormat::Ewf => return Err(ImageError::NeedsPath(ImageFormat::Ewf)),
        };
        Ok(Self::detected(inner))
    }

    /// Open a raw file or a supported disk-image container.
    ///
    /// The signatures in the file tell the format. If there is none, the extension
    /// does, so a corrupt `.E01`, `.VHD`, `.VHDX`, `.AVHD` or `.AVHDX` file gives an
    /// error of its format and is not taken for raw media.
    ///
    /// This also opens what [`from_reader`](Self::from_reader) cannot: the segments
    /// of an EWF set, and the parents of a differencing VHD or VHDX, such as a
    /// checkpoint of Hyper-V.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be inspected, if another program
    /// changes the image through an [`ImageWriter`](crate::ImageWriter) and does
    /// not finish in some seconds, or if a declared container
    /// is invalid, an EWF segment or virtual-disk parent is missing, or required
    /// container metadata cannot be parsed.
    #[cfg(feature = "std")]
    #[tracing::instrument(skip_all, fields(path = %path.as_ref().display()))]
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ImageOpenError> {
        let path = path.as_ref();
        open_file(path)
            .map(Self::detected)
            .map_err(|error| ImageOpenError::new(path, error))
    }

    /// Wrap a selected container, recording which format won and how much
    /// decoded media it presents.
    fn detected(inner: Box<dyn ImageContainer>) -> Self {
        debug!(
            format = %inner.format(),
            size_bytes = ImageContainer::len(inner.as_ref()),
            "selected an image container format"
        );
        Self { inner }
    }

    /// Container format selected while opening the image.
    #[must_use]
    pub fn format(&self) -> ImageFormat {
        self.inner.format()
    }

    /// Length of the decoded logical media in bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.inner.len()
    }

    /// Whether the decoded logical media is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

#[cfg(feature = "std")]
fn open_file(path: &Path) -> Result<Box<dyn ImageContainer>, ImageError> {
    let file = HostFile::open(path)?;
    lock::wait_for_writer(file.file())?;
    Ok(match detect(path, &file)? {
        ImageFormat::Raw => Box::new(PlainMedia::with_format(file, ImageFormat::Raw)?),
        ImageFormat::Ewf => Box::new(EwfImageReader::open(path)?),
        ImageFormat::Vhd => Box::new(chain::open(path, file, VhdLayer::open)?),
        ImageFormat::Vhdx => Box::new(chain::open(path, file, VhdxLayer::open)?),
    })
}

/// Finds the format from the signatures in the file, and then from the extension.
#[cfg(feature = "std")]
pub(crate) fn detect(path: &Path, file: &HostFile) -> io::Result<ImageFormat> {
    Ok(match ImageFormat::detect(file)? {
        ImageFormat::Raw => path
            .extension()
            .and_then(|extension| extension.to_str())
            .and_then(ImageFormat::from_extension)
            .unwrap_or(ImageFormat::Raw),
        format => format,
    })
}

impl ReadAt for ImageReader {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

impl ImageContainer for ImageReader {
    fn format(&self) -> ImageFormat {
        self.inner.format()
    }

    fn len(&self) -> u64 {
        self.inner.len()
    }
}
