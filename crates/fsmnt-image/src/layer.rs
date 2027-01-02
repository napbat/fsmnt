//! The layers of a virtual disk: a file, and for a differencing disk the files
//! that it builds on.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::io::{self, ReadAt};

use fsmnt_parser_core::memory::try_push;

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

    /// Reads bytes from `offset` on the virtual disk into the start of `buffer`.
    /// The range is inside the disk, and it is not empty.
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be read, or if its structures are not
    /// valid.
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<LayerRead, ImageError>;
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

impl<L: ImageLayer> ReadAt for VirtualDisk<L> {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        let left = self.len().saturating_sub(offset);
        let count = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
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
