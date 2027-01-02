//! The space manager (`spaceman_phys_t`) — free-space and allocation
//! mapping.
//!
//! The space manager tracks which blocks of a container are allocated. Its
//! per-chunk allocation bitmaps are the basis for free-space reporting and
//! for unallocated-block recovery scanning.
//!
//! Apple File System Reference, `16-space-manager.md`.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{OutOfMemory, try_push};
use fsmnt_parser_core::traverse::{FsId, FsIdSet};
use zerocopy::{FromBytes, I64, Immutable, KnownLayout, LittleEndian as LE, U32, U64, Unaligned};

use crate::checkpoint::read_block;
use crate::error::{ApfsError, Result};
use crate::io::{Read, Seek};
use crate::object::OBJ_PHYS_SIZE;

/// Number of storage devices a space manager describes (`SD_COUNT`).
pub const SD_COUNT: usize = 2;
/// Index of the main storage device (`SD_MAIN`).
pub const SD_MAIN: usize = 0;
/// Offset of the `sm_dev` array within `spaceman_phys_t`.
const SM_DEV_OFFSET: usize = OBJ_PHYS_SIZE + 16;
/// Size of a `spaceman_device_t`.
const SPACEMAN_DEVICE_SIZE: usize = 48;
/// Size of a `chunk_info_t`.
const CHUNK_INFO_SIZE: usize = 32;
/// Offset of the `chunk_info` array within a `chunk_info_block`.
const CIB_CHUNK_INFO_OFFSET: usize = OBJ_PHYS_SIZE + 8;
/// Offset of the `cab_cib_addr` array within a `cib_addr_block` (after the
/// object header, `cab_index`, and `cab_cib_count`).
const CAB_CIB_ADDR_OFFSET: usize = OBJ_PHYS_SIZE + 8;
/// Offset of `cab_cib_count` within a `cib_addr_block`.
const CAB_CIB_COUNT_OFFSET: usize = OBJ_PHYS_SIZE + 4;

/// On-disk `spaceman_device_t` (48 bytes).
#[expect(
    clippy::struct_field_names,
    reason = "the sm_ prefixes preserve the names in Apple's APFS on-disk specification"
)]
#[derive(Clone, Copy, FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct RawSpacemanDevice {
    sm_block_count: U64<LE>,
    sm_chunk_count: U64<LE>,
    sm_cib_count: U32<LE>,
    sm_cab_count: U32<LE>,
    sm_free_count: U64<LE>,
    sm_addr_offset: U32<LE>,
    sm_reserved: U32<LE>,
    sm_reserved2: U64<LE>,
}

/// On-disk `chunk_info_t` (32 bytes).
#[expect(
    clippy::struct_field_names,
    reason = "the ci_ prefixes preserve the names in Apple's APFS on-disk specification"
)]
#[derive(Clone, Copy, FromBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct RawChunkInfo {
    ci_xid: U64<LE>,
    ci_addr: U64<LE>,
    ci_block_count: U32<LE>,
    ci_free_count: U32<LE>,
    ci_bitmap_addr: I64<LE>,
}

/// One of a space manager's storage devices (`spaceman_device_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpacemanDevice {
    /// Total number of blocks on the device.
    pub block_count: u64,
    /// Number of allocation chunks on the device.
    pub chunk_count: u64,
    /// Number of chunk-info blocks.
    pub cib_count: u32,
    /// Number of chunk-info address blocks (zero for a single-level layout).
    pub cab_count: u32,
    /// Number of free blocks on the device.
    pub free_count: u64,
    /// Offset, within `spaceman_phys_t`, of the device's address array.
    addr_offset: u32,
}

/// A parsed space manager.
#[derive(Debug, Clone)]
pub struct SpaceManager {
    /// The space-manager block, kept to read the per-device address arrays.
    block: Vec<u8>,
    /// Container block size, in bytes.
    pub block_size: u32,
    /// Number of blocks per allocation chunk.
    pub blocks_per_chunk: u32,
    /// Number of chunks per chunk-info block.
    pub chunks_per_cib: u32,
    /// Number of chunk-info blocks per chunk-info address block (the
    /// two-level layout).
    pub cibs_per_cab: u32,
    /// The main storage device.
    pub main_device: SpacemanDevice,
    /// The secondary (Fusion tier-2) storage device.
    pub tier2_device: SpacemanDevice,
}

/// Parses a `spaceman_device_t` at `offset` within `block`.
fn parse_device(block: &[u8], offset: usize) -> Result<SpacemanDevice> {
    let raw = block
        .get(offset..offset + SPACEMAN_DEVICE_SIZE)
        .and_then(|slice| RawSpacemanDevice::ref_from_bytes(slice).ok())
        .ok_or(ApfsError::Truncated {
            structure: "spaceman_device_t",
            expected: offset + SPACEMAN_DEVICE_SIZE,
            actual: block.len(),
        })?;
    Ok(SpacemanDevice {
        block_count: raw.sm_block_count.get(),
        chunk_count: raw.sm_chunk_count.get(),
        cib_count: raw.sm_cib_count.get(),
        cab_count: raw.sm_cab_count.get(),
        free_count: raw.sm_free_count.get(),
        addr_offset: raw.sm_addr_offset.get(),
    })
}

impl SpaceManager {
    /// Parses a space manager from its (ephemeral) block.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::Truncated`] for a block too small to hold the
    /// fixed `spaceman_phys_t` fields, and [`ApfsError::Malformed`] when the
    /// stated block size is not the length of `block` or when the block
    /// counts of the two devices overflow.
    ///
    /// # Panics
    ///
    /// Panics only if a fixed-width space-manager field ceases to fit the
    /// minimum block length checked before parsing.
    pub fn parse(block: Vec<u8>) -> Result<Self> {
        if block.len() < SM_DEV_OFFSET + SD_COUNT * SPACEMAN_DEVICE_SIZE {
            return Err(ApfsError::Truncated {
                structure: "spaceman_phys_t",
                expected: SM_DEV_OFFSET + SD_COUNT * SPACEMAN_DEVICE_SIZE,
                actual: block.len(),
            });
        }
        let block_size = u32::from_le_bytes(block[0x20..0x24].try_into().expect("4 bytes"));
        let blocks_per_chunk = u32::from_le_bytes(block[0x24..0x28].try_into().expect("4 bytes"));
        let chunks_per_cib = u32::from_le_bytes(block[0x28..0x2C].try_into().expect("4 bytes"));
        let cibs_per_cab = u32::from_le_bytes(block[0x2C..0x30].try_into().expect("4 bytes"));
        // Later reads allocate one block of this size.
        if usize::try_from(block_size).ok() != Some(block.len()) {
            return Err(ApfsError::Malformed {
                structure: "spaceman_phys_t",
                reason: "block size differs from the container block size",
            });
        }
        let main_device = parse_device(&block, SM_DEV_OFFSET)?;
        let tier2_device = parse_device(&block, SM_DEV_OFFSET + SPACEMAN_DEVICE_SIZE)?;
        let totals_fit = main_device
            .block_count
            .checked_add(tier2_device.block_count)
            .is_some()
            && main_device
                .free_count
                .checked_add(tier2_device.free_count)
                .is_some();
        if !totals_fit {
            return Err(ApfsError::Malformed {
                structure: "spaceman_device_t",
                reason: "block counts exceed the addressable range",
            });
        }
        Ok(Self {
            block,
            block_size,
            blocks_per_chunk,
            chunks_per_cib,
            cibs_per_cab,
            main_device,
            tier2_device,
        })
    }

    /// Total number of blocks tracked across both devices.
    #[must_use]
    pub fn total_blocks(&self) -> u64 {
        self.main_device.block_count + self.tier2_device.block_count
    }

    /// Number of free blocks across both devices.
    #[must_use]
    pub fn free_blocks(&self) -> u64 {
        self.main_device.free_count + self.tier2_device.free_count
    }

    /// Reads the `index`-th eight-byte address from the main device's
    /// address array in the space-manager block.
    fn device_address(&self, index: u64) -> Result<u64> {
        let entry = self.main_device.addr_offset as usize
            + usize::try_from(index)
                .unwrap_or(usize::MAX)
                .saturating_mul(8);
        let addr = self
            .block
            .get(entry..entry + 8)
            .ok_or(ApfsError::Malformed {
                structure: "spaceman_phys_t",
                reason: "device address array out of range",
            })?;
        Ok(u64::from_le_bytes(addr.try_into().expect("8 bytes")))
    }

    /// Resolves the chunk-info-block address for `chunk_index` on the main
    /// device.
    ///
    /// A single-level device (`cab_count == 0`) indexes the chunk-info
    /// blocks directly; a two-level device walks a chunk-info address block
    /// (`cib_addr_block`) — Apple File System Reference, `16-space-manager.md`.
    fn cib_address<T: Read + Seek>(&self, reader: &mut T, chunk_index: u64) -> Result<u64> {
        let chunks_per_cib = u64::from(self.chunks_per_cib);
        if chunks_per_cib == 0 {
            return Err(ApfsError::Malformed {
                structure: "spaceman_phys_t",
                reason: "chunks-per-cib is zero",
            });
        }
        let cib_index = chunk_index / chunks_per_cib;
        if cib_index >= u64::from(self.main_device.cib_count) {
            return Err(ApfsError::Malformed {
                structure: "spaceman_device_t",
                reason: "chunk index past the device's chunk-info blocks",
            });
        }
        if self.main_device.cab_count == 0 {
            // Single-level: the address array holds CIB addresses directly.
            return self.device_address(cib_index);
        }
        // Two-level: the address array holds CAB addresses; each CAB lists
        // the addresses of `cibs_per_cab` chunk-info blocks.
        let cibs_per_cab = u64::from(self.cibs_per_cab);
        if cibs_per_cab == 0 {
            return Err(ApfsError::Malformed {
                structure: "spaceman_phys_t",
                reason: "cibs-per-cab is zero with a two-level layout",
            });
        }
        let address_block_index = cib_index / cibs_per_cab;
        let cib_in_cab = cib_index % cibs_per_cab;
        if address_block_index >= u64::from(self.main_device.cab_count) {
            return Err(ApfsError::Malformed {
                structure: "spaceman_device_t",
                reason: "chunk index past the device's address blocks",
            });
        }
        let cab = read_block(
            reader,
            self.block_size,
            self.device_address(address_block_index)?,
        )?;
        let cab_cib_count = u64::from(u32::from_le_bytes(
            cab.get(CAB_CIB_COUNT_OFFSET..CAB_CIB_COUNT_OFFSET + 4)
                .and_then(|slice| slice.try_into().ok())
                .ok_or(ApfsError::Malformed {
                    structure: "cib_addr_block",
                    reason: "truncated address block",
                })?,
        ));
        if cib_in_cab >= cab_cib_count {
            return Err(ApfsError::Malformed {
                structure: "cib_addr_block",
                reason: "chunk-info-block index past the address block",
            });
        }
        let entry = CAB_CIB_ADDR_OFFSET + usize::try_from(cib_in_cab).unwrap_or(usize::MAX) * 8;
        let addr = cab.get(entry..entry + 8).ok_or(ApfsError::Malformed {
            structure: "cib_addr_block",
            reason: "chunk-info-block address out of range",
        })?;
        Ok(u64::from_le_bytes(addr.try_into().expect("8 bytes")))
    }

    /// Reads the `chunk_info_t` for `chunk_index` on the main device.
    fn chunk_info<T: Read + Seek>(&self, reader: &mut T, chunk_index: u64) -> Result<RawChunkInfo> {
        let cib_addr = self.cib_address(reader, chunk_index)?;
        let chunk_in_cib =
            usize::try_from(chunk_index % u64::from(self.chunks_per_cib)).unwrap_or(usize::MAX);
        let cib = read_block(reader, self.block_size, cib_addr)?;
        let ci_start = CIB_CHUNK_INFO_OFFSET + chunk_in_cib * CHUNK_INFO_SIZE;
        cib.get(ci_start..ci_start + CHUNK_INFO_SIZE)
            .and_then(|slice| RawChunkInfo::ref_from_bytes(slice).ok())
            .copied()
            .ok_or(ApfsError::Malformed {
                structure: "chunk_info_block",
                reason: "chunk-info entry out of range",
            })
    }

    /// Returns whether the block at `block_addr` on the **main device** is
    /// allocated.
    ///
    /// Tier-2 (Fusion hard-drive) allocation is not queried here; a
    /// `block_addr` past the main device is rejected.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::Malformed`] for an out-of-range address or a
    /// malformed space manager, and propagates I/O errors.
    pub fn is_allocated<T: Read + Seek>(&self, reader: &mut T, block_addr: u64) -> Result<bool> {
        if block_addr >= self.main_device.block_count {
            return Err(ApfsError::Malformed {
                structure: "spaceman",
                reason: "block address past the main device",
            });
        }
        let blocks_per_chunk = u64::from(self.blocks_per_chunk);
        if blocks_per_chunk == 0 {
            return Err(ApfsError::Malformed {
                structure: "spaceman_phys_t",
                reason: "blocks-per-chunk is zero",
            });
        }
        let chunk_index = block_addr / blocks_per_chunk;
        let info = self.chunk_info(reader, chunk_index)?;
        let bitmap_addr = info.ci_bitmap_addr.get();

        // A chunk with no bitmap is uniformly allocated or uniformly free.
        if bitmap_addr <= 0 {
            return Ok(info.ci_free_count.get() == 0 && info.ci_block_count.get() != 0);
        }
        let bitmap_addr = u64::try_from(bitmap_addr).map_err(|_| ApfsError::Malformed {
            structure: "chunk_info_t",
            reason: "bitmap address is negative",
        })?;
        let bitmap = read_block(reader, self.block_size, bitmap_addr)?;
        let bit = usize::try_from(block_addr % blocks_per_chunk).unwrap_or(usize::MAX);
        let byte = bitmap.get(bit / 8).ok_or(ApfsError::Malformed {
            structure: "spaceman bitmap",
            reason: "bit index past the bitmap block",
        })?;
        // A set bit marks an allocated block.
        Ok(byte & (1 << (bit % 8)) != 0)
    }

    /// Lists every free (unallocated) extent on the main device.
    ///
    /// The chunks are scanned in order, and contiguous free blocks — across
    /// chunk boundaries — are coalesced into a single [`FreeExtent`], so the
    /// extents are non-overlapping and their lengths sum to the device's
    /// free-block count. This lets a recovery scan iterate only the
    /// unallocated ranges instead of probing every block.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::Malformed`] for a malformed space manager, and
    /// propagates I/O errors.
    pub fn free_extents<T: Read + Seek>(&self, reader: &mut T) -> Result<Vec<FreeExtent>> {
        let blocks_per_chunk = u64::from(self.blocks_per_chunk);
        if blocks_per_chunk == 0 {
            return Err(ApfsError::Malformed {
                structure: "spaceman_phys_t",
                reason: "blocks-per-chunk is zero",
            });
        }
        let mut extents: Vec<FreeExtent> = Vec::new();
        // Each chunk owns its bitmap. The check stops one hostile bitmap from
        // adding thousands of extents for each of millions of chunks.
        let mut bitmaps = FsIdSet::new();
        for chunk_index in 0..self.main_device.chunk_count {
            let chunk_start = chunk_index.saturating_mul(blocks_per_chunk);
            let info = self.chunk_info(reader, chunk_index)?;
            let block_count = u64::from(info.ci_block_count.get());
            let bitmap_addr = info.ci_bitmap_addr.get();
            if bitmap_addr <= 0 {
                // Uniform chunk: every block free, or every block allocated.
                if info.ci_free_count.get() != 0 {
                    push_free(&mut extents, chunk_start, block_count)?;
                }
                continue;
            }
            let bitmap_addr = u64::try_from(bitmap_addr).map_err(|_| ApfsError::Malformed {
                structure: "chunk_info_t",
                reason: "bitmap address is negative",
            })?;
            if !bitmaps.insert(FsId(bitmap_addr))? {
                return Err(ApfsError::Malformed {
                    structure: "chunk_info_t",
                    reason: "two chunks share a bitmap block",
                });
            }
            let bitmap = read_block(reader, self.block_size, bitmap_addr)?;
            // The bitmap block must cover every block of the chunk.
            if (bitmap.len() as u64).saturating_mul(8) < block_count {
                return Err(ApfsError::Malformed {
                    structure: "spaceman bitmap",
                    reason: "bitmap is shorter than the chunk it covers",
                });
            }
            let mut run_start: Option<u64> = None;
            for bit in 0..block_count {
                let idx = usize::try_from(bit).unwrap_or(usize::MAX);
                let allocated = bitmap[idx / 8] & (1 << (idx % 8)) != 0;
                if allocated {
                    if let Some(start) = run_start.take() {
                        push_free(&mut extents, chunk_start + start, bit - start)?;
                    }
                } else if run_start.is_none() {
                    run_start = Some(bit);
                }
            }
            if let Some(start) = run_start {
                push_free(&mut extents, chunk_start + start, block_count - start)?;
            }
        }
        Ok(extents)
    }
}

/// A run of contiguous free (unallocated) blocks on the main device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeExtent {
    /// First free block of the run.
    pub start: u64,
    /// Number of consecutive free blocks.
    pub length: u64,
}

/// Appends a free run, coalescing it with the previous extent when the two
/// are contiguous.
fn push_free(extents: &mut Vec<FreeExtent>, start: u64, length: u64) -> Result<(), OutOfMemory> {
    if length == 0 {
        return Ok(());
    }
    if let Some(last) = extents.last_mut()
        && last.start.saturating_add(last.length) == start
    {
        last.length += length;
        return Ok(());
    }
    try_push(extents, FreeExtent { start, length })
}

#[cfg(test)]
mod tests;
