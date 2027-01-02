//! Images that hold the media byte for byte.

use fsmnt_device::PartitionReader;
use fsmnt_parser_core::io::{self, ReadAt, WriteAt};

use crate::vhd::{FOOTER_SIZE, VhdIdentity, fixed};
use crate::{ImageContainer, ImageError, ImageFormat};

/// The media of an image that holds it byte for byte from its start: a raw image
/// or a fixed VHD.
///
/// It reads, and it writes if `S` does. The length of the media never changes: a
/// write past the end writes zero bytes, and the footer of a VHD stays as it is.
#[derive(Debug)]
pub struct PlainMedia<S> {
    media: PartitionReader<S>,
    format: ImageFormat,
}

impl<S: ReadAt> PlainMedia<S> {
    /// Finds the format of `source`, and opens its media.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::ReadOnlyFormat`] if the format does not hold the
    /// media byte for byte, and [`VhdError::NotFixed`](crate::VhdError::NotFixed)
    /// for another type of VHD. Returns another error if the source cannot be read
    /// or its footer is not valid.
    pub fn open(source: S) -> Result<Self, ImageError> {
        let format = ImageFormat::detect(&source)?;
        Self::with_format(source, format)
    }

    /// Opens the media of `source` in a format that the caller knows.
    pub(crate) fn with_format(source: S, format: ImageFormat) -> Result<Self, ImageError> {
        let file_length = source.size()?;
        let length = match format {
            ImageFormat::Raw => file_length,
            ImageFormat::Vhd => fixed::disk_length(&source, file_length)?,
            ImageFormat::Ewf | ImageFormat::Vhdx => {
                return Err(ImageError::ReadOnlyFormat(format));
            }
        };
        Ok(Self {
            media: PartitionReader::new(source, 0, length),
            format,
        })
    }

    /// Returns the bytes of the whole image.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.media.into_inner()
    }
}

impl<S: WriteAt> PlainMedia<S> {
    /// Makes a fixed VHD with `length` bytes of media.
    ///
    /// This writes only the footer. So the first `length` bytes of `target` stay,
    /// and a raw image becomes a VHD without a copy.
    ///
    /// # Errors
    ///
    /// Returns [`VhdError::InvalidLength`](crate::VhdError::InvalidLength) if the
    /// length is not a multiple of 512 bytes up to 2 TiB, or an I/O error if the
    /// footer cannot be written.
    pub fn create_vhd(target: S, length: u64, identity: VhdIdentity) -> Result<Self, ImageError> {
        let footer: [u8; FOOTER_SIZE] = fixed::new_footer(length, identity)?;
        target.write_all_at(length, &footer)?;
        Ok(Self {
            media: PartitionReader::new(target, 0, length),
            format: ImageFormat::Vhd,
        })
    }
}

impl<S: ReadAt> ReadAt for PlainMedia<S> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.media.read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.len())
    }
}

impl<S: WriteAt> WriteAt for PlainMedia<S> {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        self.media.write_at(offset, data)
    }

    fn flush(&self) -> io::Result<()> {
        self.media.flush()
    }
}

impl<S: ReadAt> ImageContainer for PlainMedia<S> {
    fn format(&self) -> ImageFormat {
        self.format
    }

    fn len(&self) -> u64 {
        self.media.length()
    }
}
