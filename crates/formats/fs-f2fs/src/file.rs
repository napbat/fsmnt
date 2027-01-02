//! The content of files and links.

mod cluster;
mod lz4;
mod lzo;
#[cfg(feature = "zstd")]
mod zstd;

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{Spare, try_box_with, try_to_vec, try_zeroed};

use crate::inode::{F2fsFileType, extent};
use crate::io::{ReadAt, read_growing};
use crate::node::{Address, Addresses, COMPRESSED, HOLE, NodeCache, RESERVED};
use crate::volume::F2fs;
use crate::{F2fsError, F2fsInode, Result};
use cluster::ClusterMemory;

/// An open file.
///
/// It has the block of its inode, and its key if it is encrypted. Many threads can
/// read it at the same time.
pub struct F2fsFile {
    inode: F2fsInode,
    block: Vec<u8>,
    cipher: Option<linux_fscrypt::ContentCipher>,
    memory: Spare<Box<FileMemory>>,
}

impl core::fmt::Debug for F2fsFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("F2fsFile")
            .field("inode", &self.inode)
            .finish_non_exhaustive()
    }
}

/// Memory that one read after the other uses.
#[derive(Default)]
struct FileMemory {
    nodes: NodeCache,
    /// The decrypted block that a read used last, and its index in the file.
    plain: (Option<u64>, Vec<u8>),
    cluster: ClusterMemory,
}

/// A part of the file whose blocks follow each other on the volume.
#[derive(Clone, Copy)]
struct Run {
    /// The address of the first block. Zero is a hole.
    address: u32,
    blocks: u64,
}

impl F2fsFile {
    /// Returns the metadata of the file.
    #[must_use]
    pub const fn inode(&self) -> &F2fsInode {
        &self.inode
    }

    /// Reads bytes from `offset` into the start of `buffer`, and returns their
    /// number. It is smaller than the length of the buffer only at the end of the
    /// file. A hole reads as zeros.
    ///
    /// `volume` must be the one that opened the file.
    ///
    /// # Errors
    ///
    /// Returns an error if an address or a compressed cluster is damaged, if the
    /// source fails, or if an allocation fails.
    pub fn read_at<R: ReadAt>(
        &self,
        volume: &F2fs<R>,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let rest = self.inode.size().saturating_sub(offset);
        let length = usize::try_from(rest).map_or(buffer.len(), |rest| rest.min(buffer.len()));
        let buffer = &mut buffer[..length];
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.inode.has_inline_data() {
            let data = &self.block[self.inode.inline_data(self.block.len())];
            // `open_file` checked that the area has the complete content.
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            buffer.copy_from_slice(&data[start..start + length]);
            return Ok(length);
        }
        let mut memory = match self.memory.take() {
            Some(memory) => memory,
            None => try_box_with(FileMemory::default)?,
        };
        let reader = Reader { volume, file: self };
        let result = if self.inode.clusters().is_some() {
            reader.read_clusters(offset, buffer, &mut memory)
        } else {
            reader.read_blocks(offset, buffer, &mut memory)
        };
        self.memory.put(memory);
        result.map(|()| length)
    }

    /// Reads the complete content.
    ///
    /// # Errors
    ///
    /// As [`read_at`](Self::read_at). It is also an error if the content does not fit
    /// in memory.
    pub fn read_all<R: ReadAt>(&self, volume: &F2fs<R>) -> Result<Vec<u8>> {
        let size = self.inode.size();
        let length = usize::try_from(size).map_err(|_| F2fsError::ObjectTooLarge(size))?;
        let mut content = Vec::new();
        read_growing(
            &mut content,
            length,
            || F2fsError::OutOfMemory,
            |offset, buffer| self.read_at(volume, offset, buffer),
        )?;
        Ok(content)
    }
}

/// One read of a file.
struct Reader<'f, R> {
    volume: &'f F2fs<R>,
    file: &'f F2fsFile,
}

impl<R: ReadAt> Reader<'_, R> {
    fn invalid(&self, reason: &'static str) -> F2fsError {
        F2fsError::InvalidInode {
            inode: self.file.inode.number(),
            reason,
        }
    }

    /// Finds the address of the block `index`, and how many of the `wanted` blocks
    /// after it follow it on the volume.
    fn run(&self, index: u64, wanted: u64, nodes: &mut NodeCache) -> Result<Run> {
        if self.file.inode.is_device_alias() {
            return Ok(self.alias_run(index));
        }
        let addresses =
            match self
                .volume
                .addresses(&self.file.inode, &self.file.block, index, nodes)?
            {
                Addresses::Hole(blocks) => {
                    return Ok(Run {
                        address: HOLE,
                        blocks,
                    });
                }
                Addresses::Blocks(addresses) => addresses,
            };
        let content = |bytes: Address| match u32::from_le_bytes(bytes) {
            RESERVED => HOLE,
            address => address,
        };
        let address = content(addresses[0]);
        let is_hole = address == HOLE;
        let blocks = addresses
            .iter()
            .zip(0_u32..)
            .take_while(|(bytes, step)| {
                let expected = if is_hole {
                    Some(HOLE)
                } else {
                    address.checked_add(*step)
                };
                u64::from(*step) < wanted && Some(content(**bytes)) == expected
            })
            .count() as u64;
        if address == COMPRESSED {
            return Err(self.invalid("a compressed cluster starts at a wrong block"));
        }
        Ok(Run { address, blocks })
    }

    /// The run in a file that shows a device. Only its largest extent has addresses.
    fn alias_run(&self, index: u64) -> Run {
        let (first, address, length) = extent(&self.file.block);
        let run = index
            .checked_sub(u64::from(first))
            .and_then(|step| u32::try_from(step).ok())
            .filter(|step| *step < length)
            .and_then(|step| Some((address.checked_add(step)?, length - step)));
        match run {
            Some((address, blocks)) => Run {
                address,
                blocks: u64::from(blocks),
            },
            None => Run {
                address: HOLE,
                blocks: 1,
            },
        }
    }

    /// Reads a part of the file that is not compressed.
    fn read_blocks(
        &self,
        mut offset: u64,
        mut buffer: &mut [u8],
        memory: &mut FileMemory,
    ) -> Result<()> {
        let block_size = self.file.block.len() as u64;
        while !buffer.is_empty() {
            let (index, skip) = (offset / block_size, offset % block_size);
            let wanted = (skip + buffer.len() as u64).div_ceil(block_size);
            let run = self.run(index, wanted, &mut memory.nodes)?;
            let bytes = run.blocks.saturating_mul(block_size) - skip;
            let length = usize::try_from(bytes).map_or(buffer.len(), |run| run.min(buffer.len()));
            let (part, rest) = buffer.split_at_mut(length);
            if run.address == HOLE {
                part.fill(0);
            } else {
                // At most the blocks of a node, so the last address does not overflow.
                let used = (skip + length as u64).div_ceil(block_size);
                let last = u32::try_from(used - 1)
                    .ok()
                    .and_then(|step| run.address.checked_add(step))
                    .unwrap_or(u32::MAX);
                self.volume.check_main_block(run.address)?;
                self.volume.check_main_block(last)?;
                self.read_run(run.address, offset, part, memory)?;
            }
            offset += length as u64;
            buffer = rest;
        }
        Ok(())
    }

    /// Reads blocks that follow each other on the volume, from the block at `address`
    /// that has the byte `offset` of the file.
    fn read_run(
        &self,
        address: u32,
        offset: u64,
        buffer: &mut [u8],
        memory: &mut FileMemory,
    ) -> Result<()> {
        let skip = offset % self.file.block.len() as u64;
        if let Some(cipher) = &self.file.cipher {
            return self.read_encrypted_run(cipher, address, offset, buffer, memory);
        }
        self.volume.devices.read(address, skip, buffer)
    }

    /// As [`read_run`](Self::read_run), for blocks that are encrypted one by one.
    fn read_encrypted_run(
        &self,
        cipher: &linux_fscrypt::ContentCipher,
        mut address: u32,
        mut offset: u64,
        mut buffer: &mut [u8],
        memory: &mut FileMemory,
    ) -> Result<()> {
        let block_bytes = self.file.block.len();
        let block_size = block_bytes as u64;
        while !buffer.is_empty() {
            let index = offset / block_size;
            let skip = usize::try_from(offset % block_size).unwrap_or(0);
            let length = if skip == 0 && buffer.len() >= block_bytes {
                // Complete blocks need no copy.
                let length = buffer.len() / block_bytes * block_bytes;
                let part = &mut buffer[..length];
                self.volume.devices.read(address, 0, part)?;
                for (index, block) in (index..).zip(part.chunks_exact_mut(block_bytes)) {
                    cipher.decrypt_block(block, u128::from(index))?;
                }
                length
            } else {
                let (cached, plain) = &mut memory.plain;
                if *cached != Some(index) {
                    if plain.is_empty() {
                        *plain = try_zeroed(block_bytes)?;
                    }
                    *cached = None;
                    self.volume.devices.read(address, 0, plain)?;
                    cipher.decrypt_block(plain, u128::from(index))?;
                    *cached = Some(index);
                }
                let length = (block_bytes - skip).min(buffer.len());
                buffer[..length].copy_from_slice(&plain[skip..skip + length]);
                length
            };
            offset += length as u64;
            // The blocks of a run are at most the ones of a node.
            address += u32::try_from((skip + length) / block_bytes).unwrap_or(u32::MAX);
            buffer = &mut buffer[length..];
        }
        Ok(())
    }
}

impl<R: ReadAt> F2fs<R> {
    /// Opens the content of a regular file, or the stored data of a symbolic link.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode has another kind or is damaged, if the file is
    /// encrypted and its key is not registered, if the source fails, or if an
    /// allocation fails.
    pub fn open_file(&self, inode: u32) -> Result<F2fsFile> {
        self.with_inode(inode, |inode, scratch| {
            if !matches!(
                inode.file_type(),
                F2fsFileType::Regular | F2fsFileType::SymbolicLink
            ) {
                return Err(F2fsError::NotAFile(inode.number()));
            }
            let inline_size = inode.inline_data(scratch.inode.len()).len() as u64;
            if inode.has_inline_data() && inode.size() > inline_size {
                return Err(F2fsError::InvalidInode {
                    inode: inode.number(),
                    reason: "its inline data has more bytes than the inode",
                });
            }
            let cipher = self.content_cipher(&inode, scratch)?;
            Ok(F2fsFile {
                inode,
                block: try_to_vec(&scratch.inode)?,
                cipher,
                memory: Spare::new(),
            })
        })
    }

    /// Reads the target of a symbolic link.
    ///
    /// Without its key, the target of an encrypted link is in the form that Linux
    /// shows then.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode is not a symbolic link or is damaged, if the
    /// source fails, or if an allocation fails.
    pub fn read_link(&self, inode: u32) -> Result<Vec<u8>> {
        let file = self.open_file(inode)?;
        let invalid = |reason| F2fsError::InvalidInode { inode, reason };
        if file.inode.file_type() != F2fsFileType::SymbolicLink {
            return Err(invalid("it is not a symbolic link"));
        }
        // Linux makes no longer link.
        if file.inode.size() > file.block.len() as u64 {
            return Err(invalid("the target does not fit in a block"));
        }
        let data = file.read_all(self)?;
        if !file.inode.is_encrypted() {
            return Ok(data);
        }
        self.with_inode(inode, |inode, scratch| {
            self.encrypted_link(&inode, scratch, &data)
        })
    }
}
