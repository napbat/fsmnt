//! Raw images.

use fsmnt_device::PartitionReader;
use fsmnt_parser_core::io::{self, ReadAt, WriteAt};

use crate::{ImageContainer, ImageError, ImageFormat};

/// The media of a raw image, which holds it byte for byte.
///
/// It reads, and it writes if `S` does. The length of the media never changes: a
/// write past the end writes zero bytes.
#[derive(Debug)]
pub struct PlainMedia<S> {
    media: PartitionReader<S>,
}

impl<S: ReadAt> PlainMedia<S> {
    /// Opens all of `source` as the media.
    ///
    /// # Errors
    ///
    /// Returns an error if the source cannot tell its length.
    pub fn open(source: S) -> Result<Self, ImageError> {
        let length = source.size()?;
        Ok(Self {
            media: PartitionReader::new(source, 0, length),
        })
    }

    /// Returns the bytes of the whole image.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.media.into_inner()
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
        ImageFormat::Raw
    }

    fn len(&self) -> u64 {
        self.media.length()
    }
}
