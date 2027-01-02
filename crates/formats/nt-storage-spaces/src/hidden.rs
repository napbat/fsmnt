//! The hidden disks of a pool, which hold more metadata.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_push;

use crate::error::{Feature, Result, SpacesError, Structure, malformed, of_copy};
use crate::layout::{map_regions, regions};
use crate::pool::{Pool, check_copies};
use crate::record::{NONE, Resiliency, SpaceRecord, States, usage};
use crate::segments::Segments;
use crate::store::{ReadStore, Records, StoreHeader};

/// The distance between two state databases.
const STATE_SLOT: u64 = 4 << 20;

/// A hidden disk. It has one or more copies, and a caller can read each one.
pub(crate) struct HiddenDisk<'a> {
    pool: &'a Pool<'a>,
    segments: Segments,
    copies: usize,
    length: u64,
    structure: Structure,
}

impl<'a> HiddenDisk<'a> {
    /// Finds the bytes of a hidden disk. `structure` is what it holds.
    pub(crate) fn new(
        pool: &'a Pool<'a>,
        space: &SpaceRecord,
        states: &States,
        structure: Structure,
    ) -> Result<Self> {
        let regions = regions(pool, space)?;
        let has_parity = regions
            .iter()
            .any(|region| region.geometry.resiliency == Resiliency::Parity);
        if has_parity {
            return Err(SpacesError::Unsupported(Feature::HiddenDisk(space.usage)));
        }
        let segments = map_regions(pool, &regions, states)?;
        Ok(Self {
            pool,
            copies: segments.copies(),
            segments,
            length: space.length,
            structure,
        })
    }

    pub(crate) const fn copies(&self) -> usize {
        self.copies
    }

    pub(crate) const fn length(&self) -> u64 {
        self.length
    }

    pub(crate) const fn segments(&self) -> &Segments {
        &self.segments
    }

    /// Reads from one copy. It is an error if its disk is missing.
    pub(crate) fn read(&self, copy: usize, mut offset: u64, mut buffer: &mut [u8]) -> Result<()> {
        while !buffer.is_empty() {
            let missing = SpacesError::Missing(self.structure);
            let piece = self.segments.piece_at(offset).ok_or(missing)?;
            let place = piece.columns.get(copy).copied().flatten();
            let place = place.ok_or(SpacesError::Missing(self.structure))?;
            let length = usize::try_from(piece.length).unwrap_or(usize::MAX);
            let length = length.min(buffer.len());
            let (start, rest) = buffer.split_at_mut(length);
            let reader = self.pool.disks[place.member].reader;
            reader.read_exact_at(place.offset + piece.offset, start)?;
            buffer = rest;
            offset += length as u64;
        }
        Ok(())
    }

    /// Returns the physical disk of one copy of the byte at `offset`.
    fn disk_guid(&self, copy: usize, offset: u64) -> Option<[u8; 16]> {
        let piece = self.segments.piece_at(offset)?;
        let place = piece.columns.get(copy).copied().flatten()?;
        Some(self.pool.disks[place.member].member.disk_guid())
    }
}

/// The state databases of all virtual disks of a pool.
pub(crate) struct StateDatabases<'a>(HiddenDisk<'a>);

impl<'a> StateDatabases<'a> {
    pub(crate) fn new(pool: &'a Pool<'a>) -> Result<Self> {
        const STRUCTURE: Structure = Structure::StateDatabase;
        let spaces = pool.database.spaces.iter();
        let mut spaces = spaces.filter(|space| space.usage == usage::STATES);
        let (Some(space), None) = (spaces.next(), spaces.next()) else {
            return Err(malformed(
                Structure::PoolDatabase,
                "it does not have one disk for the state databases",
            ));
        };
        HiddenDisk::new(pool, space, &States::default(), STRUCTURE).map(Self)
    }

    /// Reads the states of the columns of `space`.
    ///
    /// A virtual disk without a database is an error: a column can then have old data,
    /// and nothing shows it.
    pub(crate) fn read(&self, space: &SpaceRecord) -> Result<States> {
        const STRUCTURE: Structure = Structure::StateDatabase;
        let disk = &self.0;
        let spaces = &disk.pool.database.spaces;
        // A hidden disk can share the database of its virtual disk.
        let owner = if space.state_slot == NONE {
            let parent = spaces.binary_search_by_key(&space.parent, |space| space.id);
            parent.ok().map(|index| &spaces[index])
        } else {
            Some(space)
        };
        let owner = owner
            .filter(|owner| owner.state_slot != NONE)
            .ok_or(SpacesError::Missing(STRUCTURE))?;
        let start = u64::from(owner.state_slot) * STATE_SLOT;
        let room = disk.length().saturating_sub(start).min(STATE_SLOT);
        let mut found = Vec::new();
        for copy in 0..disk.copies() {
            let read: ReadStore<'_> = &|offset, buffer| disk.read(copy, start + offset, buffer);
            // Not each disk has each state database.
            if let Ok(header) = of_copy(StoreHeader::read(read, owner.guid, STRUCTURE))? {
                try_push(&mut found, (copy, header))?;
            }
        }
        let sequence = found.iter().map(|(_, header)| header.sequence).max();
        let sequence = sequence.ok_or(SpacesError::Missing(STRUCTURE))?;
        let newest = found
            .iter()
            .filter(|(_, header)| header.sequence == sequence);
        for (copy, header) in newest {
            let read: ReadStore<'_> = &|offset, buffer| disk.read(*copy, start + offset, buffer);
            let states = Records::read(read, header, owner.guid, room, STRUCTURE)
                .and_then(|records| States::decode(&records));
            let Ok(states) = of_copy(states)? else {
                continue;
            };
            match &states.holders {
                Some(holders) => {
                    let copies = found.iter().filter(|(copy, _)| {
                        let guid = disk.disk_guid(*copy, start);
                        guid.is_some_and(|guid| holders.contains(&guid))
                    });
                    check_copies(STRUCTURE, copies.count(), holders.len())?;
                }
                None => check_copies(STRUCTURE, found.len(), disk.copies())?,
            }
            return Ok(states);
        }
        Err(SpacesError::NoCurrentDatabase(STRUCTURE))
    }
}
