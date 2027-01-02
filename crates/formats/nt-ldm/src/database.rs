//! The database (`VMDB`) and its slots (`VBLK`).

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_collect, try_push, try_zeroed};

use crate::contents::DatabaseRegion;
use crate::error::{LdmError, Result, Structure, malformed};
use crate::field::{BLOCK, Block, array, be_u16, be_u32, be_u64, padded_text, read_block};
use crate::field::{Fields, until_nul};
use crate::guid;
use crate::record::{Component, Disk, DiskGroup, Partition, RawRecord, Record, Status, Volume};

const MAGIC: [u8; 4] = *b"VMDB";
const SLOT_MAGIC: [u8; 4] = *b"VBLK";
const VERSION: (u16, u16) = (4, 10);

/// The length of the header of a slot.
const SLOT_HEADER: usize = 16;

/// The limits for the length of a slot. Windows uses 128.
const SLOT_LENGTHS: core::ops::RangeInclusive<usize> = 64..=4096;

/// The limits for the slots. Windows uses 5920 slots, which are 740 KiB.
const MAX_SLOTS: usize = 1 << 16;
const MAX_LENGTH: usize = 16 << 20;

/// What Windows did with the database last.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum DatabaseState {
    /// No change is open.
    Clean,
    /// A change started and has no commit. The old records apply.
    Change,
    /// A change has its commit, but the old records can still be there. The new
    /// records apply.
    Commit,
    /// Windows was undoing a change. The old records apply.
    Abort,
    /// The database is new.
    New,
    /// Another disk of the group has a newer database.
    Stale,
    /// The database is not in use.
    Offline,
}

impl DatabaseState {
    fn new(status: u16) -> Result<Self> {
        Ok(match status {
            1 => Self::Clean,
            2 => Self::Change,
            3 => Self::Commit,
            4 => Self::Abort,
            5 => Self::New,
            6 => Self::Stale,
            8 => Self::Offline,
            _ => return Err(LdmError::Status(status)),
        })
    }

    /// Whether the database can describe its group.
    pub(crate) const fn is_current(self) -> bool {
        !matches!(self, Self::Stale | Self::Offline)
    }

    /// Whether a record with this status applies.
    fn applies(self, status: Status) -> bool {
        match status {
            Status::Active => true,
            Status::Old => self != Self::Commit,
            Status::New => self == Self::Commit,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Database {
    pub(crate) state: DatabaseState,
    /// The number of the last transaction that applies.
    pub(crate) sequence: u64,
    pub(crate) group: [u8; 16],
    pub(crate) group_name: String,
    /// In the order of their identifiers.
    pub(crate) volumes: Vec<Volume>,
    /// In the order of their volumes.
    components: Vec<Component>,
    /// In the order of their components.
    partitions: Vec<Partition>,
    /// In the order of their identifiers.
    pub(crate) disks: Vec<Disk>,
}

/// The header of the database.
struct Header {
    state: DatabaseState,
    sequence: u64,
    group: [u8; 16],
    group_name: String,
    /// The number of volumes, components, partitions and disks.
    counts: [u32; 4],
    slot_length: usize,
    /// The bytes of the region before the first slot and before the end.
    slots_start: usize,
    slots_end: usize,
}

/// One slot of a record that has more than one.
struct Fragment<'a> {
    record: u32,
    index: u16,
    count: u16,
    payload: &'a [u8],
}

impl Header {
    fn parse(block: &Block, region_length: u64) -> Result<Self> {
        const STRUCTURE: Structure = Structure::Database;
        if !block.starts_with(&MAGIC) {
            return Err(LdmError::Missing(STRUCTURE));
        }
        let (major, minor) = (be_u16(block, 0x12), be_u16(block, 0x14));
        if (major, minor) != VERSION {
            return Err(LdmError::Version {
                structure: STRUCTURE,
                major,
                minor,
            });
        }
        let state = DatabaseState::new(be_u16(block, 0x10))?;
        let size = |offset| usize::try_from(be_u32(block, offset)).unwrap_or(usize::MAX);
        let slot_length = size(0x08);
        if !SLOT_LENGTHS.contains(&slot_length) {
            return Err(malformed(STRUCTURE, "the slots have an impossible length"));
        }
        let slots_start = size(0x0C);
        // The header counts as the first slots.
        let slots_end = size(0x04).saturating_mul(slot_length);
        let fits = u64::try_from(slots_end).is_ok_and(|end| end <= region_length);
        if slots_start < BLOCK || slots_start > slots_end || !fits {
            return Err(malformed(STRUCTURE, "the slots are not in the region"));
        }
        let size = slots_end - slots_start;
        if size > MAX_LENGTH || size / slot_length > MAX_SLOTS {
            return Err(malformed(STRUCTURE, "it is too large"));
        }
        let (sequence, counts) = if state == DatabaseState::Commit {
            (0x7D, 0xA1)
        } else {
            (0x75, 0x85)
        };
        Ok(Self {
            state,
            sequence: be_u64(block, sequence),
            group: guid::parse(until_nul(&array::<64>(block, 0x35)))
                .ok_or(malformed(STRUCTURE, "the GUID of the group is not valid"))?,
            group_name: padded_text(&array::<31>(block, 0x16))?,
            counts: [0, 4, 8, 12].map(|offset| be_u32(block, counts + offset)),
            slot_length,
            slots_start,
            slots_end,
        })
    }
}

impl Database {
    pub(crate) fn read(
        source: &(impl ReadAt + ?Sized),
        region: DatabaseRegion,
        block: &mut Block,
    ) -> Result<Self> {
        let header = Header::parse(read_block(source, region.offset, block)?, region.length)?;
        let mut slots = try_zeroed(header.slots_end - header.slots_start)?;
        // The header is in the region, and the region is on the disk.
        let offset = region.offset + header.slots_start as u64;
        source.read_exact_at(offset, &mut slots)?;

        let mut database = Self {
            state: header.state,
            sequence: header.sequence,
            group: header.group,
            group_name: header.group_name,
            volumes: Vec::new(),
            components: Vec::new(),
            partitions: Vec::new(),
            disks: Vec::new(),
        };
        let mut fragments = Vec::new();
        for slot in slots.chunks_exact(header.slot_length) {
            let Some(fragment) = Fragment::new(slot)? else {
                continue;
            };
            if fragment.count == 1 {
                database.add(fragment.payload)?;
            } else {
                try_push(&mut fragments, fragment)?;
            }
        }
        database.add_fragmented(fragments)?;
        database.finish(header.counts)?;
        Ok(database)
    }

    /// Adds the records that have more than one slot.
    ///
    /// A record without all its slots is one that Windows did not finish. It is left
    /// out, and the number of records shows if it is necessary.
    fn add_fragmented(&mut self, mut fragments: Vec<Fragment<'_>>) -> Result<()> {
        fragments.sort_unstable_by_key(|fragment| (fragment.record, fragment.index));
        let mut payload = Vec::new();
        for record in fragments.chunk_by(|a, b| a.record == b.record) {
            if record
                .windows(2)
                .any(|pair| pair[0].index == pair[1].index || pair[0].count != pair[1].count)
            {
                return Err(malformed(
                    Structure::Database,
                    "the slots of a record do not agree",
                ));
            }
            if record.len() != usize::from(record[0].count) {
                continue;
            }
            payload.clear();
            for fragment in record {
                payload
                    .try_reserve(fragment.payload.len())
                    .map_err(OutOfMemory::from)?;
                payload.extend_from_slice(fragment.payload);
            }
            self.add(&payload)?;
        }
        Ok(())
    }

    fn add(&mut self, payload: &[u8]) -> Result<()> {
        let Some(raw) = RawRecord::new(payload)? else {
            return Ok(());
        };
        if !self.state.applies(raw.status) {
            return Ok(());
        }
        match raw.parse()? {
            Record::Volume(volume) => try_push(&mut self.volumes, volume)?,
            Record::Component(component) => try_push(&mut self.components, component)?,
            Record::Partition(partition) => try_push(&mut self.partitions, partition)?,
            Record::Disk(disk) => try_push(&mut self.disks, disk)?,
            Record::DiskGroup(DiskGroup { name, guid }) => {
                if guid != self.group {
                    return Err(malformed(
                        Structure::DiskGroup,
                        "it is not the group of the database",
                    ));
                }
                self.group_name = name;
            }
        }
        Ok(())
    }

    /// Checks the number of records, and puts them in order.
    fn finish(&mut self, [volumes, components, partitions, disks]: [u32; 4]) -> Result<()> {
        for (structure, expected, found) in [
            (Structure::Volume, volumes, self.volumes.len()),
            (Structure::Component, components, self.components.len()),
            (Structure::Partition, partitions, self.partitions.len()),
            (Structure::Disk, disks, self.disks.len()),
        ] {
            if usize::try_from(expected) != Ok(found) {
                return Err(LdmError::RecordCount {
                    structure,
                    expected,
                    found,
                });
            }
        }
        self.volumes.sort_unstable_by_key(|volume| volume.id);
        self.disks.sort_unstable_by_key(|disk| disk.id);
        for (structure, identifiers) in [
            (Structure::Volume, ids(&self.volumes, |volume| volume.id)?),
            (Structure::Component, ids(&self.components, |part| part.id)?),
            (Structure::Partition, ids(&self.partitions, |part| part.id)?),
            (Structure::Disk, ids(&self.disks, |disk| disk.id)?),
        ] {
            if identifiers.windows(2).any(|pair| pair[0] == pair[1]) {
                return Err(malformed(structure, "two records have one identifier"));
            }
        }
        self.components
            .sort_unstable_by_key(|component| (component.volume, component.id));
        self.partitions
            .sort_unstable_by_key(|partition| (partition.component, partition.id));
        Ok(())
    }

    /// Returns the components of a volume.
    pub(crate) fn components_of(&self, volume: u64) -> &[Component] {
        children(&self.components, |component| component.volume, volume)
    }

    /// Returns the partitions of a component.
    pub(crate) fn partitions_of(&self, component: u64) -> &[Partition] {
        children(&self.partitions, |partition| partition.component, component)
    }

    /// Returns the index of a disk in the list of disks.
    pub(crate) fn disk_index(&self, id: u64) -> Option<usize> {
        self.disks.binary_search_by_key(&id, |disk| disk.id).ok()
    }
}

impl<'a> Fragment<'a> {
    /// Reads a slot. Returns `None` if it is free.
    fn new(slot: &'a [u8]) -> Result<Option<Self>> {
        const STRUCTURE: Structure = Structure::Database;
        let (header, payload) = slot.split_at(SLOT_HEADER);
        let mut fields = Fields::new(header, STRUCTURE);
        if fields.array::<4>()? != SLOT_MAGIC {
            return Err(malformed(STRUCTURE, "a slot has no signature"));
        }
        // The number of the slot.
        fields.skip(4)?;
        let record = fields.u32()?;
        let index = u16::from_be_bytes(fields.array()?);
        let count = u16::from_be_bytes(fields.array()?);
        if count == 0 {
            return Ok(None);
        }
        if index >= count {
            return Err(malformed(
                STRUCTURE,
                "a slot is after the end of its record",
            ));
        }
        Ok(Some(Self {
            record,
            index,
            count,
            payload,
        }))
    }
}

/// Returns the identifiers of records in their order.
fn ids<T>(records: &[T], id: impl Fn(&T) -> u64) -> Result<Vec<u64>, OutOfMemory> {
    let mut ids = try_collect(records.iter().map(id))?;
    ids.sort_unstable();
    Ok(ids)
}

/// Returns the records with one parent from a list in the order of the parents.
fn children<T>(records: &[T], parent_of: impl Fn(&T) -> u64, parent: u64) -> &[T] {
    let start = records.partition_point(|record| parent_of(record) < parent);
    let count = records[start..].partition_point(|record| parent_of(record) == parent);
    &records[start..start + count]
}
