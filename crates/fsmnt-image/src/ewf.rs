//! The decoded media of an Expert Witness Format segment set.

use std::path::Path;

use fsmnt_device::SeekSource;
use fsmnt_parser_core::io::{self, ReadAt};
use tracing::debug;

use crate::{ImageContainer, ImageError, ImageFormat};

/// The crate `ewf` reads with a position, so its requests wait for each other.
pub(crate) struct EwfImageReader {
    inner: SeekSource<::ewf::EwfReader>,
    length: u64,
}

impl EwfImageReader {
    pub(crate) fn open(path: &Path) -> Result<Self, ImageError> {
        let inner = ::ewf::EwfReader::open_lazy(path)?;
        let length = inner.total_size();
        // The remaining segments are discovered by the EWF reader, which
        // does not report how many it found, so the log names the segment
        // the set was entered through and the media it decodes to.
        debug!(
            first_segment = %path.display(),
            size_bytes = length,
            "opened an EWF segment set"
        );
        Ok(Self {
            inner: SeekSource::new(inner)?,
            length,
        })
    }
}

impl ReadAt for EwfImageReader {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.length)
    }
}

impl ImageContainer for EwfImageReader {
    fn format(&self) -> ImageFormat {
        ImageFormat::Ewf
    }

    fn len(&self) -> u64 {
        self.length
    }
}
