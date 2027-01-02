//! Writes to the media in a disk image.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

mod sparse;

use super::container::ImageContainer;
use super::error::ImageOpenError;
use super::format::ImageFormat;
use super::reader::detect;
use super::vhd::fixed;
use fsmnt_device::PartitionReader;

/// The media of a disk image, for reading and for changes.
///
/// It writes raw images and fixed VHD files. The length of the media never
/// changes: a write past the end gives [`io::ErrorKind::WriteZero`], and the
/// footer of a VHD stays as it is.
///
/// The writer locks the file, so an image has one writer at a time. On Windows,
/// the lock also keeps readers away.
///
/// ```rust,no_run
/// use fsmnt_image::{ImageFormat, ImageReader, ImageWriter};
///
/// // Convert an image of any format to a VHD.
/// let mut source = ImageReader::open("evidence.E01")?;
/// let mut copy = ImageWriter::create("copy.vhd", ImageFormat::Vhd, source.len())?;
/// std::io::copy(&mut source, &mut copy)?;
/// copy.finish()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ImageWriter {
    /// Both formats have the media at the start of the file.
    media: PartitionReader<File>,
    format: ImageFormat,
}

impl std::fmt::Debug for ImageWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageWriter")
            .field("format", &self.format)
            .field("media", &self.media)
            .finish()
    }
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

    fn open_file(path: &Path) -> io::Result<Self> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        lock(&file)?;
        let file_length = file.metadata()?.len();
        let format = detect(path, &mut file, file_length)?;
        let length = match format {
            ImageFormat::Raw => file_length,
            ImageFormat::Vhd => fixed::disk_length(&mut file, file_length)?,
            ImageFormat::Ewf | ImageFormat::Vhdx => return Err(read_only(format)),
        };
        Ok(Self {
            media: PartitionReader::new(file, 0, length),
            format,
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

    fn create_file(path: &Path, format: ImageFormat, length: u64) -> io::Result<Self> {
        // Check everything before there is a file.
        let footer = match format {
            ImageFormat::Raw => None,
            ImageFormat::Vhd => Some(fixed::new_footer(length)?),
            ImageFormat::Ewf | ImageFormat::Vhdx => return Err(read_only(format)),
        };
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        lock(&file)?;
        // Windows attaches no VHD that is a sparse file.
        if format == ImageFormat::Raw {
            sparse::allow_holes(&file);
        }
        file.set_len(length)?;
        if let Some(footer) = footer {
            file.seek(SeekFrom::Start(length))?;
            file.write_all(&footer)?;
        }
        Ok(Self {
            media: PartitionReader::new(file, 0, length),
            format,
        })
    }

    /// Waits until the system has all changes on the disk.
    ///
    /// A drop also keeps the changes, but it cannot tell about an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the system could not store all changes.
    pub fn finish(self) -> io::Result<()> {
        self.media.into_inner().sync_all()
    }
}

/// Keeps other writers away until the file closes. Two of them would destroy the
/// filesystem in the image.
fn lock(file: &File) -> io::Result<()> {
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(TryLockError::WouldBlock) => Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "another program uses the image",
        )),
        // Some network filesystems have no locks.
        Err(TryLockError::Error(error)) if error.kind() == io::ErrorKind::Unsupported => Ok(()),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

fn read_only(format: ImageFormat) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{format} images can only be read"),
    )
}

impl Read for ImageWriter {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.media.read(buffer)
    }
}

impl Write for ImageWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.media.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.media.flush()
    }
}

impl Seek for ImageWriter {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.media.seek(position)
    }
}

impl ImageContainer for ImageWriter {
    fn format(&self) -> ImageFormat {
        self.format
    }

    fn len(&self) -> u64 {
        self.media.size()
    }
}

#[cfg(test)]
mod tests;
