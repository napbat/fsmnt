//! A database of records: a header (`SDBC`) and blocks (`SDBB`).
//!
//! The pool has one database, and each virtual disk has one for the states of its
//! columns. A record is in one or more blocks, which can be anywhere.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{sort_by, try_box_with, try_push, try_zeroed};

use crate::disk_header::check;
use crate::error::{Result, SpacesError, Structure, malformed};
use crate::field::{BLOCK, Block, array, be_u16, be_u32, be_u64};
use crate::guid::Guid;

const SIGNATURE: &[u8] = b"SDBC    ";
const BLOCK_SIGNATURE: &[u8] = b"SDBB";

/// The bytes of a block, and the ones before its part of a record.
const BLOCK_LENGTH: usize = 64;
const BLOCK_HEADER: usize = 16;
const PAYLOAD: usize = BLOCK_LENGTH - BLOCK_HEADER;

/// The blocks that the header of the database takes.
const HEADER_BLOCKS: u32 = 8;

/// The bytes before the fields of a record.
const RECORD_HEADER: usize = 8;

/// The limit for the blocks in use. It has space for 250 TiB in extents of 256 MiB.
const MAX_BLOCKS: u32 = 1 << 21;

/// The flags of a record that a commit replaces, and of one that it adds.
const REPLACED: u16 = 1;
const ADDED: u16 = 2;

/// Reads bytes at an offset from the start of a database.
pub(crate) type ReadStore<'a> = &'a dyn Fn(u64, &mut [u8]) -> Result<()>;

/// The header of a database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StoreHeader {
    /// The size of the region for the database in bytes.
    pub(crate) length: u64,
    /// The sequence of the last commit that counts.
    pub(crate) sequence: u64,
    /// The blocks that can have a record, with the ones of the header.
    used: u32,
    /// Whether a commit is complete, but its records still have their flags.
    committed: bool,
}

impl StoreHeader {
    /// Reads the header of the database of `owner`, which is a pool or a virtual
    /// disk.
    pub(crate) fn read(read: ReadStore<'_>, owner: Guid, structure: Structure) -> Result<Self> {
        let mut block = try_box_with(|| [0; BLOCK])?;
        read(0, &mut *block)?;
        Self::parse(&block, owner, structure)
    }

    fn parse(block: &Block, owner: Guid, structure: Structure) -> Result<Self> {
        check(block, SIGNATURE, structure)?;
        let version = be_u16(block, 0x08);
        if version != 1 {
            return Err(SpacesError::Version {
                structure,
                version: u32::from(version),
            });
        }
        if array(block, 0x10) != owner {
            return Err(malformed(structure, "it belongs to something else"));
        }
        let (blocks, used) = (be_u32(block, 0x20), be_u32(block, 0x28));
        if usize::try_from(be_u32(block, 0x24)) != Ok(BLOCK_LENGTH) {
            return Err(malformed(structure, "the size of its blocks is unknown"));
        }
        if used < HEADER_BLOCKS || used > blocks {
            return Err(malformed(structure, "the number of its blocks is wrong"));
        }
        let (before, after) = (be_u64(block, 0x38), be_u64(block, 0x40));
        let (sequence, committed) = match be_u16(block, 0x30) {
            // Stable, a commit that did not end, and a commit that Windows took back.
            1 | 2 | 4 => (before, false),
            3 => (after, true),
            _ => return Err(malformed(structure, "its state is not valid")),
        };
        Ok(Self {
            length: u64::from(blocks) * BLOCK_LENGTH as u64,
            sequence,
            used,
            committed,
        })
    }
}

/// A part of a record, in the order of the records.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Fragment {
    record: u32,
    index: u16,
    count: u16,
    block: u32,
}

/// The blocks of a database.
pub(crate) struct Records {
    blocks: Vec<u8>,
    fragments: Vec<Fragment>,
    committed: bool,
    structure: Structure,
}

/// A record of a database.
pub(crate) struct Record<'a> {
    pub(crate) kind: u8,
    pub(crate) version: u8,
    pub(crate) fields: &'a [u8],
}

impl Records {
    /// Reads the blocks of a database that has at most `room` bytes.
    pub(crate) fn read(
        read: ReadStore<'_>,
        header: &StoreHeader,
        owner: Guid,
        room: u64,
        structure: Structure,
    ) -> Result<Self> {
        if u64::from(header.used) * BLOCK_LENGTH as u64 > room {
            return Err(malformed(structure, "it is longer than its region"));
        }
        if header.used > MAX_BLOCKS {
            return Err(SpacesError::TooLarge(structure));
        }
        let count = usize::try_from(header.used - HEADER_BLOCKS)
            .map_err(|_| SpacesError::TooLarge(structure))?;
        let mut blocks = try_zeroed(count * BLOCK_LENGTH)?;
        read(BLOCK as u64, &mut blocks)?;
        // Windows can write while the pool is in use.
        if StoreHeader::read(read, owner, structure)? != *header {
            return Err(malformed(structure, "it changed during the read"));
        }
        let mut fragments = Vec::new();
        let (found, _) = blocks.as_chunks::<BLOCK_LENGTH>();
        for (number, block) in (HEADER_BLOCKS..).zip(found) {
            if !block.starts_with(BLOCK_SIGNATURE) || be_u32(block, 0x04) != number {
                return Err(malformed(structure, "a block is not at its place"));
            }
            let record = be_u32(block, 0x08);
            if record != 0 {
                let fragment = Fragment {
                    record,
                    index: be_u16(block, 0x0C),
                    count: be_u16(block, 0x0E),
                    block: number - HEADER_BLOCKS,
                };
                try_push(&mut fragments, fragment)?;
            }
        }
        sort_by(&mut fragments, Ord::cmp);
        Ok(Self {
            blocks,
            fragments,
            committed: header.committed,
            structure,
        })
    }

    /// Calls `found` for each record that is valid after the last commit.
    pub(crate) fn for_each(&self, mut found: impl FnMut(Record<'_>) -> Result<()>) -> Result<()> {
        let error = |reason| malformed(self.structure, reason);
        let (blocks, _) = self.blocks.as_chunks::<BLOCK_LENGTH>();
        let mut bytes = Vec::new();
        for fragments in self
            .fragments
            .chunk_by(|left, right| left.record == right.record)
        {
            let count = fragments.len();
            let is_complete = (0..).zip(fragments).all(|(index, fragment)| {
                fragment.index == index && usize::from(fragment.count) == count
            });
            if !is_complete {
                return Err(error("a part of a record is missing"));
            }
            bytes.clear();
            bytes.try_reserve(count * PAYLOAD).map_err(out_of_memory)?;
            for fragment in fragments {
                // The number of the block comes from its place in `blocks`.
                let block = &blocks[fragment.block as usize];
                bytes.extend_from_slice(&block[BLOCK_HEADER..]);
            }
            let (header, fields) = bytes.split_at(RECORD_HEADER);
            let flags = be_u16(header, 4);
            let length = usize::from(be_u16(header, 6));
            if (length + RECORD_HEADER).div_ceil(PAYLOAD) != count {
                return Err(error("the length of a record is wrong"));
            }
            let is_valid = match flags {
                0 => true,
                REPLACED => !self.committed,
                ADDED => self.committed,
                _ => return Err(error("the state of a record is unknown")),
            };
            if is_valid {
                found(Record {
                    kind: header[0],
                    version: header[1],
                    fields: &fields[..length],
                })?;
            }
        }
        Ok(())
    }
}

fn out_of_memory(error: alloc::collections::TryReserveError) -> SpacesError {
    SpacesError::OutOfMemory(error.into())
}
