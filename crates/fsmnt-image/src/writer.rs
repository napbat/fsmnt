//! Writes to the media in a disk image.

use std::fs::OpenOptions;
use std::io;
use std::path::Path;

mod sparse;

use fsmnt_hostfile::HostFile;
use fsmnt_parser_core::io::{ReadAt, WriteAt};
use fsmnt_parser_core::sync::Locks;

use crate::reader::detect;
use crate::util::random_bytes;
use crate::vhd::footer::check_length;
use crate::{
    ImageContainer, ImageError, ImageFormat, ImageOpenError, NewVhd, NewVhdParent, NewVhdx,
    PlainMedia, VhdIdentity, VhdLayer, VhdxLayer, VirtualDisk, chain, lock,
};

/// The properties of a new image.
#[derive(Clone, Copy, Debug)]
pub struct NewImage {
    format: ImageFormat,
    length: u64,
    sector_size: u32,
    is_fixed: bool,
}

impl NewImage {
    /// An image with `length` bytes of zeros. A VHD or a VHDX grows with its content. The
    /// parts of a raw image that nobody writes need no space, if the filesystem supports
    /// that.
    #[must_use]
    pub const fn new(format: ImageFormat, length: u64) -> Self {
        Self {
            format,
            length,
            sector_size: 512,
            is_fixed: false,
        }
    }

    /// Takes all its space at once. Only a VHD has this choice.
    #[must_use]
    pub const fn fixed(mut self) -> Self {
        self.is_fixed = true;
        self
    }

    /// States the logical sector size of the disk, 512 or 4096. Only a VHDX has a place
    /// for it, and the partitions of a disk count in such sectors.
    #[must_use]
    pub const fn with_sector_size(mut self, sector_size: u32) -> Self {
        self.sector_size = sector_size;
        self
    }
}

/// The media of a disk image, for reading and for changes.
///
/// It writes raw images, VHD and VHDX files. The length of the media never changes: a
/// write past the end writes zero bytes. In a differencing image, a write goes only to
/// the top file.
///
/// The writer locks the file, so an image has one writer at a time. Another
/// writer, and an [`ImageReader`](crate::ImageReader), wait some seconds for it. Threads
/// can use one writer at the same time: see [`WritableLayer`](crate::WritableLayer).
///
/// ```rust,no_run
/// use fsmnt_image::{ImageFormat, ImageReader, ImageWriter, NewImage};
/// use fsmnt_parser_core::io::ReadCursor;
///
/// // Convert an image of any format to a VHDX that grows with its content.
/// let source = ImageReader::open("evidence.E01")?;
/// let copy = ImageWriter::create("copy.vhdx", &NewImage::new(ImageFormat::Vhdx, source.len()))?;
/// std::io::copy(&mut ReadCursor::new(&source), &mut ReadCursor::new(&copy))?;
/// copy.finish()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct ImageWriter {
    media: Media,
    is_closed: bool,
}

#[derive(Debug)]
enum Media {
    Raw(PlainMedia<HostFile>),
    Vhd(VirtualDisk<VhdLayer<HostFile>>),
    Vhdx(VirtualDisk<VhdxLayer<HostFile>>),
}

/// Runs the same code for each format.
macro_rules! with_media {
    ($writer:expr, $media:ident => $code:expr) => {
        match &$writer.media {
            Media::Raw($media) => $code,
            Media::Vhd($media) => $code,
            Media::Vhdx($media) => $code,
        }
    };
}

impl ImageWriter {
    /// Opens an image that exists, and keeps its content. For a differencing image, this
    /// also finds the parent files, which it only reads.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be opened for writes, if its structures are
    /// not valid, or if the format can only be read, which is EWF. Returns
    /// [`ImageError::ParentNotFound`] if no parent of a differencing image has the content
    /// that the image was made from.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ImageOpenError> {
        let path = path.as_ref();
        Self::open_file(path)
            .map(Self::new)
            .map_err(|error| ImageOpenError::new(path, error))
    }

    fn open_file(path: &Path) -> Result<Media, ImageError> {
        let file = HostFile::open_with(OpenOptions::new().read(true).write(true), path)?;
        lock::for_changes(file.file())?;
        Ok(match detect(path, &file)? {
            ImageFormat::Raw => Media::Raw(PlainMedia::open(file)?),
            ImageFormat::Vhd => {
                let layer = VhdLayer::open_for_changes(file, Locks::DEFAULT)?;
                Media::Vhd(chain::open(path, layer, VhdLayer::open)?)
            }
            ImageFormat::Vhdx => {
                let layer = VhdxLayer::open_for_changes(file, Locks::DEFAULT, random_bytes())?;
                Media::Vhdx(chain::open(path, layer, VhdxLayer::open)?)
            }
            format @ ImageFormat::Ewf => return Err(ImageError::ReadOnlyFormat(format)),
        })
    }

    /// Makes a new image. It never replaces a file that exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the file exists or cannot be made, if the format can only be
    /// read, or if the format cannot have the properties. The length of a VHD is a multiple
    /// of 512 bytes, up to 2 TiB. The length of a VHDX is a multiple of its sector size, up
    /// to 64 TiB.
    pub fn create(path: impl AsRef<Path>, new: &NewImage) -> Result<Self, ImageOpenError> {
        let path = path.as_ref();
        Self::create_file(path, new)
            .map(Self::new)
            .map_err(|error| ImageOpenError::new(path, error))
    }

    fn create_file(path: &Path, new: &NewImage) -> Result<Media, ImageError> {
        let (format, length) = (new.format, new.length);
        let refuse = |reason| Err(ImageError::InvalidOptions { format, reason });
        // Check everything before there is a file.
        match format {
            ImageFormat::Ewf => return Err(ImageError::ReadOnlyFormat(format)),
            ImageFormat::Vhd => check_length(length)?,
            ImageFormat::Raw | ImageFormat::Vhdx if new.is_fixed => {
                return refuse("only a VHD can have a fixed size");
            }
            ImageFormat::Raw => {}
            ImageFormat::Vhdx => {
                if let Err(reason) = new.vhdx().check() {
                    return refuse(reason);
                }
            }
        }
        create_with(path, |file| {
            Ok(match format {
                ImageFormat::Vhd if new.is_fixed => {
                    file.file().set_len(length)?;
                    let layer = VhdLayer::create_fixed(
                        file,
                        Locks::DEFAULT,
                        length,
                        VhdIdentity::from_host(),
                    )?;
                    Media::Vhd(VirtualDisk::new(layer)?)
                }
                ImageFormat::Vhd => {
                    let new = NewVhd::new(length, VhdIdentity::from_host());
                    Media::Vhd(VirtualDisk::new(VhdLayer::create(
                        file,
                        Locks::DEFAULT,
                        &new,
                    )?)?)
                }
                ImageFormat::Vhdx => Media::Vhdx(VirtualDisk::new(VhdxLayer::create(
                    file,
                    Locks::DEFAULT,
                    &new.vhdx(),
                )?)?),
                // Windows attaches no VHD and no VHDX that is a sparse file.
                ImageFormat::Raw | ImageFormat::Ewf => {
                    sparse::allow_holes(&file);
                    file.file().set_len(length)?;
                    Media::Raw(PlainMedia::open(file)?)
                }
            })
        })
    }

    /// Makes a differencing image with the format of `parent`, a VHD or a VHDX. It has the
    /// content of the parent until a write changes it. It never replaces a file that
    /// exists.
    ///
    /// Do not change the parent any more: the new image does not accept it then.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent cannot be opened or has another format, or if the
    /// file exists or cannot be made.
    pub fn create_child(
        path: impl AsRef<Path>,
        parent: impl AsRef<Path>,
    ) -> Result<Self, ImageOpenError> {
        let (path, parent) = (path.as_ref(), parent.as_ref());
        let open_error = |error: ImageError| ImageOpenError::new(parent, error);
        let create_error = |error| ImageOpenError::new(path, error);
        let file = HostFile::open(parent).map_err(|error| open_error(error.into()))?;
        lock::wait_for_writer(file.file()).map_err(open_error)?;
        let format = detect(parent, &file).map_err(|error| open_error(error.into()))?;
        let media = match format {
            ImageFormat::Vhd => {
                let parent_disk = VhdLayer::open(file)
                    .and_then(|layer| chain::open(parent, layer, VhdLayer::open))
                    .map_err(open_error)?;
                create_with(path, |file| {
                    let place = NewVhdParent {
                        paths: &chain::paths_to(path, parent)?,
                        modified: chain::modified(parent)?,
                    };
                    let identity = VhdIdentity::from_host();
                    let layer = VhdLayer::create_child(
                        file,
                        Locks::DEFAULT,
                        identity,
                        parent_disk.layer(),
                        &place,
                    )?;
                    VirtualDisk::with_parent(layer, parent_disk).map(Media::Vhd)
                })
            }
            ImageFormat::Vhdx => {
                let parent_disk = VhdxLayer::open(file)
                    .and_then(|layer| chain::open(parent, layer, VhdxLayer::open))
                    .map_err(open_error)?;
                create_with(path, |file| {
                    let paths = chain::paths_to(path, parent)?;
                    let layer = VhdxLayer::create_child(
                        file,
                        Locks::DEFAULT,
                        random_bytes(),
                        parent_disk.layer(),
                        &paths,
                    )?;
                    VirtualDisk::with_parent(layer, parent_disk).map(Media::Vhdx)
                })
            }
            ImageFormat::Raw | ImageFormat::Ewf => {
                return Err(open_error(ImageError::InvalidOptions {
                    format,
                    reason: "only a VHD and a VHDX can be a parent",
                }));
            }
        };
        media.map(Self::new).map_err(create_error)
    }

    const fn new(media: Media) -> Self {
        Self {
            media,
            is_closed: false,
        }
    }

    /// Waits until the system has all changes on the disk, and marks the image as closed
    /// cleanly.
    ///
    /// A drop does the same, but it cannot tell about an error.
    ///
    /// # Errors
    ///
    /// Returns an error if the system could not store all changes.
    pub fn finish(mut self) -> io::Result<()> {
        // The drop must not try again after an error.
        self.is_closed = true;
        self.close()
    }

    fn close(&mut self) -> io::Result<()> {
        match &mut self.media {
            Media::Raw(media) => media.flush(),
            Media::Vhd(media) => Ok(media.close()?),
            Media::Vhdx(media) => Ok(media.close()?),
        }
    }
}

impl Drop for ImageWriter {
    fn drop(&mut self) {
        if !self.is_closed
            && let Err(error) = self.close()
        {
            tracing::error!(%error, "the last changes of an image are lost");
        }
    }
}

impl NewImage {
    fn vhdx(&self) -> NewVhdx {
        NewVhdx {
            sector_size: self.sector_size,
            ..NewVhdx::new(self.length, random_bytes())
        }
    }
}

/// Makes a file that does not exist, and lets `work` fill it. After an error, the file
/// is not there.
fn create_with(
    path: &Path,
    work: impl FnOnce(HostFile) -> Result<Media, ImageError>,
) -> Result<Media, ImageError> {
    let file = HostFile::open_with(
        OpenOptions::new().read(true).write(true).create_new(true),
        path,
    )?;
    let result = lock::for_changes(file.file()).and_then(|()| work(file));
    if result.is_err() {
        // The first error says more than one of this.
        let _ = std::fs::remove_file(path);
    }
    result
}

impl ReadAt for ImageWriter {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        with_media!(self, media => media.read_at(offset, buffer))
    }

    fn size(&self) -> io::Result<u64> {
        with_media!(self, media => media.size())
    }
}

impl WriteAt for ImageWriter {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        with_media!(self, media => media.write_at(offset, data))
    }

    fn flush(&self) -> io::Result<()> {
        with_media!(self, media => media.flush())
    }
}

impl ImageContainer for ImageWriter {
    fn format(&self) -> ImageFormat {
        with_media!(self, media => media.format())
    }

    fn len(&self) -> u64 {
        with_media!(self, media => media.len())
    }
}

#[cfg(test)]
mod tests;
