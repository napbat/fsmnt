//! The devices of a volume, and the places of its logical addresses on them.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_zeroed};
use spin::RwLock;

use crate::chunk::{ChunkMapping, profile};
use crate::io::{ReadAt, WriteAt};
use crate::tree::{BlockHeader, BlockPointer};
use crate::volume::validation::validate_tree_identity;
use crate::{BtrfsError, ChecksumType, Result};

/// The largest number of copies of a byte.
const MAX_COPIES: usize = 4;
/// The bytes of a striped chunk that are next to each other on a device.
pub(super) const STRIPE: u64 = 64 << 10;

/// The sizes and the identity of a volume.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a feature of the format"
)]
#[derive(Clone, Copy, Debug)]
pub(super) struct Geometry {
    pub(super) node_size: usize,
    pub(super) sector_size: usize,
    pub(super) checksum: ChecksumType,
    /// The identity in the header of each tree block.
    pub(super) fsid: [u8; 16],
    pub(super) chunk_tree_uuid: [u8; 16],
    pub(super) no_holes: bool,
    pub(super) skinny_metadata: bool,
    pub(super) mixed_groups: bool,
    pub(super) extended_references: bool,
}

impl Geometry {
    pub(super) const fn node(&self) -> u64 {
        self.node_size as u64
    }

    pub(super) const fn sector(&self) -> u64 {
        self.sector_size as u64
    }

    pub(super) const fn sector_start(&self, offset: u64) -> u64 {
        offset & !(self.sector() - 1)
    }

    /// The end of the sector of the byte before `offset`.
    pub(super) fn sector_end(&self, offset: u64) -> Result<u64> {
        offset
            .checked_next_multiple_of(self.sector())
            .ok_or(BtrfsError::FileTooLarge { size: offset })
    }

    /// The place of a byte in its sector.
    pub(super) fn in_sector(&self, offset: u64) -> usize {
        // Smaller than 64 KiB.
        usize::try_from(offset % self.sector()).unwrap_or(0)
    }

    /// The bytes that a leaf has for its items.
    pub(super) const fn leaf_capacity(&self) -> usize {
        self.node_size - super::layout::HEADER
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Stripe {
    /// The index of the device in the volume.
    pub(super) device: usize,
    pub(super) offset: u64,
}

#[derive(Debug)]
pub(super) struct Chunk {
    pub(super) logical: u64,
    pub(super) length: u64,
    pub(super) flags: u64,
    pub(super) stripes: Vec<Stripe>,
}

/// The copies of bytes that are next to each other on each device.
#[derive(Clone, Copy, Debug)]
pub(super) struct Copies {
    pub(super) length: u64,
    places: [Stripe; MAX_COPIES],
    count: usize,
}

impl Copies {
    pub(super) fn places(&self) -> &[Stripe] {
        &self.places[..self.count]
    }
}

impl Chunk {
    /// The number of copies of each byte.
    pub(super) fn copies(&self) -> usize {
        match self.flags & profile::MASK {
            0 | profile::RAID0 => 1,
            profile::RAID10 => 2,
            _ => self.stripes.len(),
        }
    }

    /// The number of devices that share the bytes of one copy.
    pub(super) fn width(&self) -> usize {
        self.stripes.len() / self.copies()
    }

    /// The bytes that the chunk has on each of its stripes.
    pub(super) fn stripe_length(&self) -> u64 {
        self.length / self.width() as u64
    }

    fn map(&self, relative: u64) -> Result<Copies> {
        let copies = self.copies();
        let width = self.width() as u64;
        let (first, offset, length) = if width == 1 {
            (0, relative, self.length - relative)
        } else {
            let number = relative / STRIPE;
            let inside = relative % STRIPE;
            let index = usize::try_from(number % width).map_err(|_| BtrfsError::IntegerOverflow)?;
            let length = (STRIPE - inside).min(self.length - relative);
            (index * copies, number / width * STRIPE + inside, length)
        };
        let mut places = [Stripe {
            device: 0,
            offset: 0,
        }; MAX_COPIES];
        let stripes = &self.stripes[first..first + copies];
        for (place, stripe) in places.iter_mut().zip(stripes) {
            *place = Stripe {
                device: stripe.device,
                offset: stripe
                    .offset
                    .checked_add(offset)
                    .ok_or(BtrfsError::IntegerOverflow)?,
            };
        }
        Ok(Copies {
            length,
            places,
            count: stripes.len().min(MAX_COPIES),
        })
    }
}

pub(super) struct Device<R> {
    pub(super) reader: R,
    pub(super) id: u64,
    pub(super) uuid: [u8; 16],
}

/// The part of a volume that does not need the lock of the metadata.
pub(super) struct Volume<R> {
    pub(super) devices: Vec<Device<R>>,
    /// Sorted by the logical address. A change holds the lock only to exchange the list.
    chunks: RwLock<Vec<Chunk>>,
    pub(super) geometry: Geometry,
}

/// What the trees need from a volume.
pub(super) trait Blocks {
    fn geometry(&self) -> &Geometry;

    /// Reads and checks a tree block of the tree `owner`.
    fn read_block(&self, pointer: &BlockPointer, owner: u64) -> Result<Vec<u8>>;

    /// Calls `visit` with the chunks.
    fn visit_chunks(&self, visit: &mut dyn FnMut(&Chunk));

    /// Adds the last chunk.
    fn add_chunk(&self, chunk: Chunk) -> Result<()>;

    /// Removes the last chunk.
    fn remove_last_chunk(&self);

    /// The identity of a device: its number and its UUID.
    fn device(&self, index: usize) -> Option<(u64, [u8; 16])>;
}

impl<R: ReadAt + WriteAt> Blocks for Volume<R> {
    fn geometry(&self) -> &Geometry {
        &self.geometry
    }

    #[inline(never)]
    fn read_block(&self, pointer: &BlockPointer, owner: u64) -> Result<Vec<u8>> {
        let mut data = try_zeroed(self.geometry.node_size)?;
        let copies = self.count_copies(pointer.logical)?;
        let mut last = BtrfsError::MalformedTreeBlock {
            logical: pointer.logical,
        };
        for copy in 0..copies {
            if let Err(error) = self.read_copy(pointer.logical, &mut data, copy) {
                last = error;
                continue;
            }
            // Not in `check_block`, because some hash functions need much of the stack.
            if let Err(error) = BlockHeader::verify(&data, pointer.logical, self.geometry.checksum)
            {
                last = error;
                continue;
            }
            match self.check_block(pointer, owner, &data) {
                Ok(()) => return Ok(data),
                Err(error) => last = error,
            }
        }
        Err(last)
    }

    fn visit_chunks(&self, visit: &mut dyn FnMut(&Chunk)) {
        self.chunks.read().iter().for_each(visit);
    }

    #[inline(never)]
    fn add_chunk(&self, chunk: Chunk) -> Result<()> {
        let mut chunks = Vec::new();
        // Only one request at a time changes the chunks, so the length stays.
        let count = self.chunks.read().len();
        chunks.try_reserve_exact(count + 1)?;
        let mut old = self.chunks.write();
        chunks.append(&mut old);
        chunks.push(chunk);
        core::mem::swap(&mut *old, &mut chunks);
        drop(old);
        Ok(())
    }

    fn remove_last_chunk(&self) {
        let chunk = self.chunks.write().pop();
        drop(chunk);
    }

    fn device(&self, index: usize) -> Option<(u64, [u8; 16])> {
        self.devices
            .get(index)
            .map(|device| (device.id, device.uuid))
    }
}

impl<R: ReadAt + WriteAt> Volume<R> {
    pub(super) fn new(
        devices: Vec<Device<R>>,
        mappings: &[ChunkMapping],
        geometry: Geometry,
    ) -> Result<Self> {
        let mut chunks = Vec::new();
        for mapping in mappings {
            let mut stripes = Vec::new();
            for stripe in &mapping.stripes {
                let device = devices
                    .iter()
                    .position(|device| {
                        device.id == stripe.device_id && device.uuid == stripe.device_uuid
                    })
                    .ok_or(BtrfsError::MissingDevice {
                        device_id: stripe.device_id,
                    })?;
                try_push(
                    &mut stripes,
                    Stripe {
                        device,
                        offset: stripe.offset,
                    },
                )?;
            }
            let chunk = Chunk {
                logical: mapping.logical,
                length: mapping.length,
                flags: mapping.flags,
                stripes,
            };
            if !chunk.length.is_multiple_of(chunk.width() as u64)
                || chunk.width() > 1 && !chunk.stripe_length().is_multiple_of(STRIPE)
            {
                return Err(BtrfsError::InvalidChunk {
                    logical: mapping.logical,
                });
            }
            try_push(&mut chunks, chunk)?;
        }
        Ok(Self {
            devices,
            chunks: RwLock::new(chunks),
            geometry,
        })
    }

    /// Finds the copies of the bytes from a logical address.
    pub(super) fn map(&self, logical: u64) -> Result<Copies> {
        let chunks = self.chunks.read();
        let index = chunks.partition_point(|chunk| chunk.logical <= logical);
        let chunk = index
            .checked_sub(1)
            .map(|index| &chunks[index])
            .filter(|chunk| logical - chunk.logical < chunk.length)
            .ok_or(BtrfsError::LogicalAddressUnmapped { logical })?;
        chunk.map(logical - chunk.logical)
    }

    /// Calls `visit` with each part of `length` bytes that is in one piece on a device.
    fn for_each_piece(
        &self,
        mut logical: u64,
        length: usize,
        mut visit: impl FnMut(&Copies, core::ops::Range<usize>) -> Result<()>,
    ) -> Result<()> {
        let mut done = 0;
        while done < length {
            let copies = self.map(logical)?;
            let rest = length - done;
            let count = usize::try_from(copies.length).map_or(rest, |count| count.min(rest));
            visit(&copies, done..done + count)?;
            done += count;
            logical += count as u64;
        }
        Ok(())
    }

    /// Reads one copy of the bytes from a logical address.
    #[inline(never)]
    pub(super) fn read_copy(&self, logical: u64, buffer: &mut [u8], copy: usize) -> Result<()> {
        self.for_each_piece(logical, buffer.len(), |copies, range| {
            let places = copies.places();
            let place = places[copy % places.len()];
            let reader = &self.devices[place.device].reader;
            Ok(reader.read_exact_at(place.offset, &mut buffer[range])?)
        })
    }

    /// Writes all copies of the bytes from a logical address.
    #[inline(never)]
    pub(super) fn write(&self, logical: u64, data: &[u8]) -> Result<()> {
        self.for_each_piece(logical, data.len(), |copies, range| {
            for place in copies.places() {
                let device = &self.devices[place.device].reader;
                device.write_all_at(place.offset, &data[range.clone()])?;
            }
            Ok(())
        })
    }

    pub(super) fn flush(&self) -> Result<()> {
        for device in &self.devices {
            device.reader.flush()?;
        }
        Ok(())
    }

    #[inline(never)]
    fn count_copies(&self, logical: u64) -> Result<usize> {
        Ok(self.map(logical)?.places().len())
    }

    #[inline(never)]
    fn check_block(&self, pointer: &BlockPointer, owner: u64, data: &[u8]) -> Result<()> {
        let geometry = &self.geometry;
        let sector_size =
            u32::try_from(geometry.sector_size).map_err(|_| BtrfsError::IntegerOverflow)?;
        let header = BlockHeader::parse_verified(
            data,
            pointer.logical,
            pointer.level,
            core::slice::from_ref(&geometry.fsid),
            sector_size,
        )?;
        if super::layout::has_old_references(data) {
            return Err(BtrfsError::NotWritable {
                reason: "a tree block has references in an old format",
            });
        }
        validate_tree_identity(
            owner,
            pointer.generation,
            pointer.first_key,
            header.owner,
            header.generation,
            header.first_key(data),
            pointer.logical,
        )
    }
}
