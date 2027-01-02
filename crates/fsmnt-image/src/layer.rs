//! The layers of a virtual disk: a file, and for a differencing disk the files
//! that it builds on.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::ErrorKind;
use fsmnt_parser_core::io::{self, ReadAt, WriteAt};
use fsmnt_parser_core::memory::{try_push, try_zeroed};
use fsmnt_parser_core::sync::Lock;

use crate::util::to_u64;
use crate::{ImageContainer, ImageError, ImageFormat};

/// The largest number of files in one virtual disk.
pub(crate) const CHAIN_LIMIT: usize = 64;

/// How a differencing disk states the path of its parent.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ParentPathKind {
    /// Relative to the directory of the differencing disk.
    Relative,
    /// Absolute, with the GUID of the Windows volume.
    Volume,
    /// Absolute, usually with a drive letter.
    Absolute,
}

/// A path where the parent of a differencing disk can be.
///
/// The image states the path for Windows. Treat it as hostile, and check the file
/// with [`ImageLayer::accepts_parent`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParentPath {
    /// The place that the path starts at.
    pub kind: ParentPathKind,
    /// The path, usually with backslashes.
    pub value: String,
}

/// Puts the paths of the best kind first. Paths of one kind keep their order.
///
/// The stable sort of `alloc` can panic without memory. A disk has few paths with a
/// known kind.
pub(crate) fn sort_by_kind(paths: &mut [ParentPath]) {
    for end in 1..paths.len() {
        let start = paths[..end].partition_point(|path| path.kind <= paths[end].kind);
        paths[start..=end].rotate_right(1);
    }
}

/// What a layer did with the start of a request. Both lengths are at least one and
/// at most the length of the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LayerRead {
    /// The layer filled this many bytes.
    Filled(usize),
    /// The layer does not hold this many bytes. They come from its parent, and are
    /// zeros without one.
    Absent(usize),
}

/// Fills a buffer from an offset on the virtual disk.
pub type ReadDisk<'a> = dyn Fn(u64, &mut [u8]) -> Result<(), ImageError> + 'a;

/// What a layer did with the start of a write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LayerWrite {
    /// The layer has this many bytes now, at least one.
    Written(usize),
    /// The layer does not hold the sector, and the request has only a part of it. The
    /// caller adds the other bytes from the parent.
    WholeSectorNeeded,
}

/// One file of a virtual disk. [`VirtualDisk`] makes a reader from it.
pub trait ImageLayer: Send + Sync {
    /// The container format of the file.
    const FORMAT: ImageFormat;

    /// Returns the length of the virtual disk in bytes.
    #[must_use]
    fn disk_length(&self) -> u64;

    /// Returns where the parent can be, with the best path first. Returns `None`
    /// if the layer holds the whole disk and needs no parent.
    #[must_use]
    fn parent_paths(&self) -> Option<&[ParentPath]>;

    /// Returns whether this layer was made from `parent`.
    #[must_use]
    fn accepts_parent(&self, parent: &Self) -> bool;

    /// Returns when the file of the parent changed the last time, in seconds since the
    /// start of the year 2000, if the layer states it.
    #[must_use]
    fn parent_modified(&self) -> Option<u32> {
        None
    }

    /// Reads bytes from `offset` on the virtual disk into the start of `buffer`.
    /// The range is inside the disk, and it is not empty.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, or if its structures are not
    /// valid.
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<LayerRead, ImageError>;
}

/// A layer that can also take changes. Open it for changes, or make a new one.
///
/// # Changes from several threads
///
/// Threads can write and [`flush`](Self::flush) at the same time. The caller orders
/// two writes only if they have a byte in common.
///
/// A write to a part of the disk that the file already holds takes no lock while the
/// file works. These requests take the lock of the image, one after the other:
///
/// - the first write after the open,
/// - a write that needs a new block, until the block has its place,
/// - a write of a part of a sector that the file does not hold,
/// - a write to the last bytes of the file, until the next flush,
/// - [`flush`](Self::flush), and a write after which the tables in memory are full.
///
/// The lock has the rank [`LockRank::Image`](fsmnt_parser_core::sync::LockRank::Image),
/// and comes from the [`Locks`](fsmnt_parser_core::sync::Locks) of the system.
///
/// # After a crash
///
/// New blocks are in memory until `flush`. A file without the last `flush` is valid
/// and has the content of the last complete one, and perhaps some of the later writes.
pub trait WritableLayer: ImageLayer {
    /// The size of the sectors that the layer can hold or not hold.
    #[must_use]
    fn sector_size(&self) -> usize;

    /// Writes the start of `data` at `offset` on the virtual disk. The range is inside
    /// the disk, and it is not empty. The parent does not change.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::OpenedReadOnly`] if the layer was not opened for changes.
    /// Returns another error if the file does not take the bytes, if its structures
    /// are not valid, or if an allocation fails.
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<LayerWrite, ImageError>;

    /// Writes the start of `data`, which is a part of a sector that the layer did not hold.
    /// Returns the number of bytes, all in that sector. `read` gives the content of the
    /// whole disk, with the layers below.
    ///
    /// # Errors
    ///
    /// See [`write_at`](Self::write_at). Also returns the error of `read`.
    fn complete_sector(
        &self,
        offset: u64,
        data: &[u8],
        read: &ReadDisk<'_>,
    ) -> Result<usize, ImageError>;

    /// Stores all writes that are complete, with the tables that lead to them.
    ///
    /// # Errors
    ///
    /// Returns an error if the file does not take them. A later call tries again.
    fn flush(&self) -> Result<(), ImageError>;

    /// Stores all writes, and marks the file as closed cleanly. Without this call, the
    /// next program can have to replay a log. A later write opens the file again.
    ///
    /// # Errors
    ///
    /// Returns an error if the file does not take the changes.
    fn close(&mut self) -> Result<(), ImageError>;
}

/// The media of a virtual disk, from one layer or from a chain of them.
///
/// A read goes down the chain until a layer holds the bytes. It uses the same
/// stack for each length of the chain.
pub struct VirtualDisk<L> {
    /// The layers, with the top one last.
    layers: Vec<L>,
}

impl<L> fmt::Debug for VirtualDisk<L> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualDisk")
            .field("layers", &self.layers.len())
            .finish_non_exhaustive()
    }
}

impl<L: ImageLayer> VirtualDisk<L> {
    /// Makes a disk from a layer that holds all of it.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::ParentRequired`] for a differencing disk, and
    /// [`ImageError::OutOfMemory`] if an allocation fails.
    pub fn new(layer: L) -> Result<Self, ImageError> {
        if layer.parent_paths().is_some() {
            return Err(ImageError::ParentRequired);
        }
        let mut layers = Vec::new();
        try_push(&mut layers, layer)?;
        Ok(Self { layers })
    }

    /// Makes a disk from the layer of a differencing disk and its parent.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::ParentMismatch`] if `layer` was not made from
    /// `parent`, [`ImageError::ParentChainTooDeep`] if the chain has more than
    /// 64 layers, and [`ImageError::OutOfMemory`] if an allocation fails.
    pub fn with_parent(layer: L, mut parent: Self) -> Result<Self, ImageError> {
        if !layer.accepts_parent(parent.layer()) {
            return Err(ImageError::ParentMismatch);
        }
        if parent.layers.len() >= CHAIN_LIMIT {
            return Err(ImageError::ParentChainTooDeep);
        }
        try_push(&mut parent.layers, layer)?;
        Ok(parent)
    }

    /// Returns the top layer.
    ///
    /// # Panics
    ///
    /// Never panics: both constructors add a layer.
    #[must_use]
    pub fn layer(&self) -> &L {
        self.layers.last().expect("a disk has a layer")
    }

    fn fill(&self, mut offset: u64, mut buffer: &mut [u8]) -> Result<(), ImageError> {
        while !buffer.is_empty() {
            let mut length = buffer.len();
            let mut is_filled = false;
            for layer in self.layers.iter().rev() {
                match layer.read_at(offset, &mut buffer[..length])? {
                    LayerRead::Filled(count) => {
                        length = count;
                        is_filled = true;
                        break;
                    }
                    // A parent can hold a part of what this layer does not.
                    LayerRead::Absent(count) => length = count,
                }
            }
            let (part, rest) = buffer.split_at_mut(length);
            if !is_filled {
                part.fill(0);
            }
            offset += to_u64(length);
            buffer = rest;
        }
        Ok(())
    }
}

impl<L: WritableLayer> VirtualDisk<L> {
    /// Stores all writes, and marks the top file as closed cleanly. See
    /// [`WritableLayer::close`].
    ///
    /// # Errors
    ///
    /// Returns an error if the file does not take the changes.
    ///
    /// # Panics
    ///
    /// Never panics: both constructors add a layer.
    pub fn close(&mut self) -> Result<(), ImageError> {
        let layer = self.layers.last_mut().expect("a disk has a layer");
        layer.close()
    }

    fn store(&self, mut offset: u64, mut data: &[u8]) -> Result<(), ImageError> {
        while !data.is_empty() {
            let count = match self.layer().write_at(offset, data)? {
                LayerWrite::Written(count) => count,
                LayerWrite::WholeSectorNeeded => {
                    let read = |offset, buffer: &mut [u8]| self.fill(offset, buffer);
                    self.layer().complete_sector(offset, data, &read)?
                }
            };
            offset += to_u64(count);
            data = &data[count..];
        }
        Ok(())
    }
}

/// Does the work of [`WritableLayer::complete_sector`] for a layer whose lock the caller
/// has. `write` is the write of the layer.
pub(crate) fn complete_sector(
    sector_size: usize,
    offset: u64,
    data: &[u8],
    read: &ReadDisk<'_>,
    mut write: impl FnMut(u64, &[u8]) -> Result<LayerWrite, ImageError>,
) -> Result<usize, ImageError> {
    // Another thread can have done it before this one got the lock.
    if let LayerWrite::Written(count) = write(offset, data)? {
        return Ok(count);
    }
    let mut sector = try_zeroed(sector_size)?;
    let inside = offset % to_u64(sector_size);
    let start = usize::try_from(inside).map_err(|_| ImageError::OutOfMemory)?;
    let count = data.len().min(sector_size - start);
    read(offset - inside, &mut sector)?;
    sector[start..start + count].copy_from_slice(&data[..count]);
    match write(offset - inside, &sector)? {
        LayerWrite::Written(written) if written == sector_size => Ok(count),
        // A layer takes a whole sector at once.
        _ => Err(io::Error::from(ErrorKind::WriteZero).into()),
    }
}

/// Lends the value of the lock to `work`. The thread can have it already.
pub(crate) fn with_lock<S, T>(
    lock: &Lock<S>,
    held: &mut Option<&mut S>,
    work: impl FnOnce(&mut S) -> T,
) -> T {
    match held {
        Some(state) => work(state),
        None => work(&mut lock.lock()),
    }
}

/// A write past the end of the disk writes zero bytes. See [`WritableLayer`] for writes
/// from several threads.
impl<L: WritableLayer> WriteAt for VirtualDisk<L> {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        let count = clamp(data.len(), self.len().saturating_sub(offset));
        self.store(offset, &data[..count])?;
        Ok(count)
    }

    fn flush(&self) -> io::Result<()> {
        Ok(self.layer().flush()?)
    }
}

fn clamp(wanted: usize, left: u64) -> usize {
    usize::try_from(left).map_or(wanted, |left| left.min(wanted))
}

impl<L: ImageLayer> ReadAt for VirtualDisk<L> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let count = clamp(buffer.len(), self.len().saturating_sub(offset));
        self.fill(offset, &mut buffer[..count])?;
        Ok(count)
    }

    fn size(&self) -> io::Result<u64> {
        Ok(self.len())
    }
}

impl<L: ImageLayer> ImageContainer for VirtualDisk<L> {
    fn format(&self) -> ImageFormat {
        L::FORMAT
    }

    fn len(&self) -> u64 {
        self.layer().disk_length()
    }
}
