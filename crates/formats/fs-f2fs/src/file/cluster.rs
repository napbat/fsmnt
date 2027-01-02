//! Compressed clusters.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{try_push, try_resize};

use super::{FileMemory, Reader, lz4, lzo};
use crate::checksum::checksum;
use crate::inode::{Clusters, F2fsCompression};
use crate::io::ReadAt;
use crate::node::{Addresses, COMPRESSED, HOLE, RESERVED};
use crate::{DecompressionFault, F2fsError, Result};

/// The length and the checksum of the compressed data, and reserved bytes.
const HEADER_SIZE: usize = 24;

/// Memory to read clusters.
#[derive(Default)]
pub(super) struct ClusterMemory {
    /// The cluster that is in `content`.
    number: Option<u64>,
    content: Vec<u8>,
    addresses: Vec<u32>,
    compressed: Vec<u8>,
    #[cfg(feature = "zstd")]
    zstd: Vec<u8>,
}

/// Why a cluster has no content.
pub(super) enum Failure {
    #[cfg(feature = "zstd")]
    Memory,
    #[cfg(not(feature = "zstd"))]
    Disabled,
    Fault(DecompressionFault),
}

impl From<DecompressionFault> for Failure {
    fn from(fault: DecompressionFault) -> Self {
        Self::Fault(fault)
    }
}

impl<R: ReadAt> Reader<'_, R> {
    /// Reads a part of a compressed file.
    pub(super) fn read_clusters(
        &self,
        mut offset: u64,
        mut buffer: &mut [u8],
        memory: &mut FileMemory,
    ) -> Result<()> {
        let Some(clusters) = self.file.inode.clusters() else {
            return self.read_blocks(offset, buffer, memory);
        };
        // At most 256 blocks of 64 KiB.
        let cluster_size = self.file.block.len() << clusters.log_blocks;
        while !buffer.is_empty() {
            let number = offset / cluster_size as u64;
            let skip = usize::try_from(offset % cluster_size as u64).unwrap_or(0);
            let length = (cluster_size - skip).min(buffer.len());
            let (part, rest) = buffer.split_at_mut(length);
            if memory.cluster.number == Some(number) {
                part.copy_from_slice(&memory.cluster.content[skip..skip + length]);
            } else if !self.find_cluster(clusters, number, memory)? {
                self.read_blocks(offset, part, memory)?;
            } else if length == cluster_size {
                self.decode_cluster(clusters, number, memory, part)?;
            } else {
                memory.cluster.number = None;
                let mut content = core::mem::take(&mut memory.cluster.content);
                let result = try_resize(&mut content, cluster_size)
                    .map_err(F2fsError::from)
                    .and_then(|()| self.decode_cluster(clusters, number, memory, &mut content));
                memory.cluster.content = content;
                result?;
                memory.cluster.number = Some(number);
                part.copy_from_slice(&memory.cluster.content[skip..skip + length]);
            }
            offset += length as u64;
            buffer = rest;
        }
        Ok(())
    }

    /// Finds the compressed blocks of a cluster. Returns `false` if it is a hole or is
    /// not compressed.
    fn find_cluster(
        &self,
        clusters: Clusters,
        number: u64,
        memory: &mut FileMemory,
    ) -> Result<bool> {
        let blocks = 1 << clusters.log_blocks;
        let first = number << clusters.log_blocks;
        let inode = &self.file.inode;
        let nodes = &mut memory.nodes;
        let addresses = match self
            .volume
            .addresses(inode, &self.file.block, first, nodes)?
        {
            Addresses::Hole(_) => return Ok(false),
            Addresses::Blocks(addresses) => addresses,
        };
        if u32::from_le_bytes(addresses[0]) != COMPRESSED {
            return Ok(false);
        }
        let found = &mut memory.cluster.addresses;
        found.clear();
        for address in addresses.iter().take(blocks).skip(1) {
            match u32::from_le_bytes(*address) {
                HOLE | RESERVED => break,
                address => {
                    self.volume.check_main_block(address)?;
                    try_push(found, address)?;
                }
            }
        }
        Ok(true)
    }

    /// Reads and decodes the cluster that [`find_cluster`](Self::find_cluster) found.
    fn decode_cluster(
        &self,
        clusters: Clusters,
        number: u64,
        memory: &mut FileMemory,
        output: &mut [u8],
    ) -> Result<()> {
        let block_size = self.file.block.len();
        let ClusterMemory {
            addresses,
            compressed,
            ..
        } = &mut memory.cluster;
        try_resize(compressed, addresses.len() * block_size)?;
        let mut rest = compressed.as_mut_slice();
        for run in addresses.chunk_by(|left, right| left.checked_add(1) == Some(*right)) {
            let (part, after) = rest.split_at_mut(run.len() * block_size);
            self.volume.devices.read(run[0], 0, part)?;
            rest = after;
        }
        if let Some(cipher) = &self.file.cipher {
            // The first block of the cluster has no data of its own.
            let first = (number << clusters.log_blocks) + 1;
            for (index, block) in (first..).zip(compressed.chunks_exact_mut(block_size)) {
                cipher.decrypt_block(block, u128::from(index))?;
            }
        }
        decode(clusters, &mut memory.cluster, output).map_err(|failure| match failure {
            #[cfg(feature = "zstd")]
            Failure::Memory => F2fsError::OutOfMemory,
            #[cfg(not(feature = "zstd"))]
            Failure::Disabled => F2fsError::ZstdDisabled,
            Failure::Fault(fault) => F2fsError::Decompression {
                inode: self.file.inode.number(),
                cluster: number,
                fault,
            },
        })
    }
}

/// Decodes the data of a cluster, which must fill `output`.
fn decode(
    clusters: Clusters,
    memory: &mut ClusterMemory,
    output: &mut [u8],
) -> Result<(), Failure> {
    let (header, data) = memory
        .compressed
        .split_at_checked(HEADER_SIZE)
        .ok_or(DecompressionFault::Truncated)?;
    let data = usize::try_from(le_u32(header, 0))
        .ok()
        .and_then(|length| data.get(..length))
        .ok_or(DecompressionFault::Truncated)?;
    if clusters.has_checksum && !is_checksum(checksum(data), le_u32(header, 4)) {
        return Err(DecompressionFault::Checksum.into());
    }
    let actual = match clusters.algorithm {
        F2fsCompression::Lzo | F2fsCompression::LzoRle => lzo::decompress(data, output)?,
        F2fsCompression::Lz4 => lz4::decompress(data, output)?,
        #[cfg(feature = "zstd")]
        F2fsCompression::Zstd => super::zstd::decompress(data, &mut memory.zstd, output)?,
        #[cfg(not(feature = "zstd"))]
        F2fsCompression::Zstd => return Err(Failure::Disabled),
    };
    if actual != output.len() {
        return Err(DecompressionFault::Length {
            expected: output.len(),
            actual,
        }
        .into());
    }
    Ok(())
}

/// The output of a decoder that copies parts of it again.
pub(super) struct Output<'o> {
    bytes: &'o mut [u8],
    length: usize,
}

impl<'o> Output<'o> {
    pub(super) const fn new(bytes: &'o mut [u8]) -> Self {
        Self { bytes, length: 0 }
    }

    /// The number of bytes that the decoder wrote.
    pub(super) const fn len(&self) -> usize {
        self.length
    }

    fn take(&mut self, length: usize) -> Result<&mut [u8], DecompressionFault> {
        let expected = self.bytes.len();
        let end = self.length.saturating_add(length);
        let part = self
            .bytes
            .get_mut(self.length..end)
            .ok_or(DecompressionFault::Length {
                expected,
                actual: end,
            })?;
        self.length = end;
        Ok(part)
    }

    pub(super) fn copy(&mut self, literals: &[u8]) -> Result<(), DecompressionFault> {
        self.take(literals.len())?.copy_from_slice(literals);
        Ok(())
    }

    pub(super) fn fill_zeros(&mut self, length: usize) -> Result<(), DecompressionFault> {
        self.take(length)?.fill(0);
        Ok(())
    }

    /// Copies `length` bytes that start `distance` bytes before the end of the
    /// output. The two parts can overlap: the copy repeats the bytes then.
    pub(super) fn repeat(
        &mut self,
        distance: usize,
        length: usize,
    ) -> Result<(), DecompressionFault> {
        let end = self.length;
        let start = end
            .checked_sub(distance)
            .filter(|_| distance != 0)
            .ok_or(DecompressionFault::Malformed)?;
        self.take(length)?;
        let mut copied = 0;
        while copied < length {
            // The bytes from `start` to the end of the last copy have the pattern.
            let step = (distance + copied).min(length - copied);
            self.bytes.copy_within(start..start + step, end + copied);
            copied += step;
        }
        Ok(())
    }
}
