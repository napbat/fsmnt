//! Writes to the media in a disk image.

use std::fs::OpenOptions;
use std::io;
use std::path::Path;

mod sparse;

use fsmnt_hostfile::HostFile;
use fsmnt_parser_core::io::{ReadAt, WriteAt};

use crate::reader::detect;
use crate::vhd::{VhdIdentity, fixed};
use crate::{ImageContainer, ImageError, ImageFormat, ImageOpenError, PlainMedia, lock};

/// The media of a disk image, for reading and for changes.
///
/// It writes raw images and fixed VHD files. The length of the media never
/// changes: a write past the end writes zero bytes, and the footer of a VHD stays
/// as it is.
///
/// The writer locks the file, so an image has one writer at a time. Another
/// writer, and an [`ImageReader`](crate::ImageReader), wait some seconds for it.
///
/// ```rust,no_run
/// use fsmnt_image::{ImageFormat, ImageReader, ImageWriter};
/// use fsmnt_parser_core::io::ReadCursor;
///
/// // Convert an image of any format to a VHD.
/// let source = ImageReader::open("evidence.E01")?;
/// let copy = ImageWriter::create("copy.vhd", ImageFormat::Vhd, source.len())?;
/// std::io::copy(&mut ReadCursor::new(&source), &mut ReadCursor::new(&copy))?;
/// copy.finish()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct ImageWriter {
    image: PlainMedia<HostFile>,
}

impl ImageWriter {
    /// Opens an image that exists, and keeps its content.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be opened for writes, or if its
    /// format can only be read. That is EWF, VHDX, and a VHD that is dynamic or
    /// differencing.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ImageOpenError> {
        let path = path.as_ref();
        Self::open_file(path).map_err(|error| ImageOpenError::new(path, error))
    }

    fn open_file(path: &Path) -> Result<Self, ImageError> {
        let file = HostFile::open_with(OpenOptions::new().read(true).write(true), path)?;
        lock::for_changes(file.file())?;
        let format = detect(path, &file)?;
        Ok(Self {
            image: PlainMedia::with_format(file, format)?,
        })
    }

    /// Makes a new image with `length` bytes of zeros. It never replaces a file
    /// that exists. The parts of a raw image that nobody writes need no space, if
    /// the filesystem supports that.
    ///
    /// # Errors
    ///
    /// Returns an error if the file exists or cannot be made, if `format` can
    /// only be read, or if the length does not fit the format. The length of a
    /// VHD is a multiple of 512 bytes, up to 2 TiB.
    pub fn create(
        path: impl AsRef<Path>,
        format: ImageFormat,
        length: u64,
    ) -> Result<Self, ImageOpenError> {
        let path = path.as_ref();
        Self::create_file(path, format, length).map_err(|error| ImageOpenError::new(path, error))
    }

    fn create_file(path: &Path, format: ImageFormat, length: u64) -> Result<Self, ImageError> {
        // Check everything before there is a file.
        match format {
            ImageFormat::Raw => {}
            ImageFormat::Vhd => fixed::check_length(length)?,
            ImageFormat::Ewf | ImageFormat::Vhdx => {
                return Err(ImageError::ReadOnlyFormat(format));
            }
        }
        let file = HostFile::open_with(
            OpenOptions::new().read(true).write(true).create_new(true),
            path,
        )?;
        lock::for_changes(file.file())?;
        // Windows attaches no VHD that is a sparse file.
        if format == ImageFormat::Raw {
            sparse::allow_holes(&file);
        }
        file.file().set_len(length)?;
        let image = if format == ImageFormat::Vhd {
            PlainMedia::create_vhd(file, length, VhdIdentity::from_host())?
        } else {
            PlainMedia::with_format(file, format)?
        };
        Ok(Self { image })
    }

    /// Waits until the system has all changes on the disk.
    ///
    /// A drop also keeps the changes, but it cannot tell about an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the system could not store all changes.
    pub fn finish(self) -> io::Result<()> {
        self.image.into_inner().file().sync_all()
    }
}

impl ReadAt for ImageWriter {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.image.read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.image.size()
    }
}

impl WriteAt for ImageWriter {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        self.image.write_at(offset, data)
    }

    fn flush(&self) -> io::Result<()> {
        self.image.flush()
    }
}

impl ImageContainer for ImageWriter {
    fn format(&self) -> ImageFormat {
        self.image.format()
    }

    fn len(&self) -> u64 {
        self.image.len()
    }
}

#[cfg(test)]
mod tests;
