//! The data of files and of long symbolic links.

use alloc::boxed::Box;

use fsmnt_parser_core::error::ErrorKind;

use crate::block_map::{collect_block_map_blocks_into, resolve_block_map};
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::extent::{Extent, collect_extents_into, resolve_extent};
use crate::inode::InodeFlags;
use crate::io::{FsReadSeek, Read, Seek, SeekFrom, seek_target};

pub(crate) mod positioned;
use positioned::ExtPositionedFile;

/// The parts of an inode that lead to its blocks.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Mapping {
    pub(crate) inode_number: u32,
    pub(crate) generation: u32,
    pub(crate) i_block: [u8; 60],
    pub(crate) flags: InodeFlags,
}

impl Mapping {
    /// Finds the blocks for a logical block. A hole has none.
    fn resolve<T: Read + Seek>(
        &self,
        ext: &Ext,
        fs: &mut T,
        logical_block: u32,
    ) -> Result<Option<Extent>> {
        let extent = if self.flags.contains(InodeFlags::EXTENTS_FL) {
            resolve_extent(
                ext,
                fs,
                self.inode_number,
                self.generation,
                &self.i_block,
                logical_block,
            )?
        } else {
            resolve_block_map(ext, fs, &self.i_block, logical_block)?.map(|physical_block| Extent {
                logical_block,
                physical_block,
                len: 1,
                uninitialized: false,
            })
        };
        Ok(extent.filter(|extent| !extent.uninitialized))
    }

    /// Finds the place of a logical block on the volume in bytes, and the
    /// number of blocks there that are next to each other. A hole has none.
    pub(crate) fn place<T: Read + Seek>(
        &self,
        ext: &Ext,
        fs: &mut T,
        logical_block: u32,
    ) -> Result<Option<(u64, u64)>> {
        let Some(extent) = self.resolve(ext, fs, logical_block)? else {
            return Ok(None);
        };
        let before = logical_block - extent.logical_block;
        let block = extent.physical_block + u64::from(before);
        let blocks = u64::from(extent.len - before);
        if block + blocks > ext.blocks_count {
            return Err(ExtError::BlockOutOfRange { block });
        }
        Ok(Some((block * u64::from(ext.block_size), blocks)))
    }

    /// Fills `buffer` from the byte `position`. A hole reads as zeros.
    ///
    /// It does not know the size of the file.
    pub(crate) fn read_exact_at<T: Read + Seek>(
        &self,
        ext: &Ext,
        fs: &mut T,
        mut position: u64,
        mut buffer: &mut [u8],
    ) -> Result<()> {
        let block_size = u64::from(ext.block_size);
        while !buffer.is_empty() {
            let block = position / block_size;
            let logical = u32::try_from(block).map_err(|_| ExtError::BlockOutOfRange { block })?;
            let in_block = position % block_size;
            let place = self.place(ext, fs, logical)?;
            let blocks = place.map_or(1, |(_, blocks)| blocks);
            let length = blocks * block_size - in_block;
            let length = usize::try_from(length).map_or(buffer.len(), |l| l.min(buffer.len()));
            let (part, rest) = buffer.split_at_mut(length);
            match place {
                Some((place, _)) => {
                    fs.seek(SeekFrom::Start(place + in_block))?;
                    fs.read_exact(part)?;
                }
                None => part.fill(0),
            }
            buffer = rest;
            position = position
                .checked_add(length as u64)
                .ok_or(ErrorKind::InvalidInput)?;
        }
        Ok(())
    }
}

/// File data reader for ext2/ext3/ext4 inodes.
///
/// Implements [`FsReadSeek`] to provide sequential and random-access
/// reads of file data, routing through either the extent tree, the
/// classic indirect block map, or inline data depending on the inode.
///
/// Created via [`ExtInode::open_file()`](crate::inode::ExtInode::open_file).
pub struct ExtFile<'e> {
    ext: &'e Ext,
    file: ExtPositionedFile,
    stream_pos: u64,
}

impl core::fmt::Debug for ExtFile<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtFile")
            .field("size", &self.file.len())
            .field("stream_pos", &self.stream_pos)
            .finish_non_exhaustive()
    }
}

impl<'e> ExtFile<'e> {
    fn new(ext: &'e Ext, file: ExtPositionedFile) -> Self {
        Self {
            ext,
            file,
            stream_pos: 0,
        }
    }

    /// Create a mapped (block-backed) file reader.
    pub(crate) fn new_mapped(ext: &'e Ext, mapping: Mapping, size: u64) -> Self {
        Self::new(ext, ExtPositionedFile::mapped(mapping, size))
    }

    /// Create an encrypted block-backed file reader.
    ///
    /// The cipher is built lazily on first [`read`](FsReadSeek::read)
    /// call: opening the file never touches the keystore, so
    /// `MissingFscryptKey` only surfaces when the caller actually tries
    /// to read data.
    #[cfg(feature = "fscrypt")]
    pub(crate) fn new_encrypted_mapped(ext: &'e Ext, mapping: Mapping, size: u64) -> Self {
        Self::new(ext, ExtPositionedFile::encrypted(mapping, size))
    }

    /// Create an fs-verity-protected block-backed file reader.
    ///
    /// The [`VerityVerifier`](crate::verity::VerityVerifier) is built
    /// lazily on first [`read`](FsReadSeek::read): opening the file never
    /// reads the descriptor, so an absent or malformed descriptor only
    /// surfaces when the caller actually reads data.
    #[cfg(feature = "verity")]
    pub(crate) fn new_verity_mapped(ext: &'e Ext, mapping: Mapping, size: u64) -> Self {
        Self::new(ext, ExtPositionedFile::verity(mapping, size))
    }

    /// Create an inline-short file reader (data fits in `i_block`).
    pub(crate) fn new_inline_short(ext: &'e Ext, i_block: [u8; 60], size: u64) -> Self {
        Self::new(ext, ExtPositionedFile::inline_short(i_block, size))
    }

    /// Create an inline-overflow file reader.
    pub(crate) fn new_inline_overflow(
        ext: &'e Ext,
        i_block: [u8; 60],
        overflow: Box<[u8]>,
        size: u64,
    ) -> Self {
        Self::new(
            ext,
            ExtPositionedFile::inline_overflow(i_block, overflow, size),
        )
    }

    /// Detaches this reader from its parent [`Ext`] for long-lived positioned
    /// access.
    ///
    /// The returned handle keeps the parts of the inode that lead to the data,
    /// and the cipher or the verifier if a read made one. Call
    /// [`ExtPositionedFile::read_at`] with the same [`Ext`] that created this
    /// file.
    #[must_use]
    pub fn into_positioned(self) -> ExtPositionedFile {
        self.file
    }

    /// Resolve a logical block index to its physical filesystem block number.
    ///
    /// Dispatches to the extent tree (`EXTENTS_FL`) or indirect block map
    /// depending on the inode flags. Returns `Err(BlockOutOfRange)` for holes
    /// (sparse blocks map to no physical block) and for out-of-range logical
    /// indices on inline inodes.
    pub(crate) fn logical_to_physical_block<T: Read + Seek>(
        &self,
        fs: &mut T,
        logical: u32,
    ) -> Result<u64> {
        let extent = match self.file.mapping() {
            Some(mapping) => mapping.resolve(self.ext, fs, logical)?,
            None => None,
        };
        extent
            .map(|extent| extent.physical_block + u64::from(logical - extent.logical_block))
            .ok_or(ExtError::BlockOutOfRange {
                block: u64::from(logical),
            })
    }

    /// Enumerate every concrete data block owned by this file and append
    /// their physical block numbers to `out`.
    ///
    /// For extent-backed files (`EXTENTS_FL`): walks the entire extent tree,
    /// including interior index blocks, and appends every allocated physical
    /// block (initialized and uninitialized).
    ///
    /// For block-map files: walks direct and indirect pointer blocks,
    /// appending both data blocks and the pointer blocks themselves.
    ///
    /// Inline files own no disk blocks; `out` is left unchanged.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "used in the tests of the orphan replay")
    )]
    pub(crate) fn owned_blocks_into<T: Read + Seek>(
        &self,
        fs: &mut T,
        out: &mut alloc::vec::Vec<u64>,
    ) -> Result<()> {
        let Some(mapping) = self.file.mapping() else {
            return Ok(());
        };
        if mapping.flags.contains(InodeFlags::EXTENTS_FL) {
            collect_extents_into(
                self.ext,
                fs,
                mapping.inode_number,
                mapping.generation,
                &mapping.i_block,
                out,
            )
        } else {
            collect_block_map_blocks_into(self.ext, fs, &mapping.i_block, out)
        }
    }
}

impl<R: Read + Seek> FsReadSeek<R> for ExtFile<'_> {
    type Error = ExtError;

    fn read(&mut self, fs: &mut R, buf: &mut [u8]) -> Result<usize> {
        // A read of nothing tells whether the key is there.
        #[cfg(feature = "fscrypt")]
        self.file.check_key(self.ext, fs)?;
        let count = self.file.read_at(self.ext, fs, self.stream_pos, buf)?;
        self.stream_pos += count as u64;
        Ok(count)
    }

    fn seek(&mut self, _fs: &mut R, pos: SeekFrom) -> Result<u64> {
        self.stream_pos =
            seek_target(pos, self.stream_pos, self.file.len()).ok_or(ErrorKind::InvalidInput)?;
        Ok(self.stream_pos)
    }

    fn stream_position(&self) -> u64 {
        self.stream_pos
    }

    fn len(&self) -> u64 {
        self.file.len()
    }
}
