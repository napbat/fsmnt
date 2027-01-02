//! The records of the databases.
//!
//! Each version of a record has other fields, and no record has a list of them. The
//! tables of the versions come from `DiscUtils`, see the documentation of the crate.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{sort_by, sort_by_key, try_push, try_to_vec};

use crate::error::{Result, SpacesError, Structure, malformed};
use crate::field::Fields;
use crate::guid::Guid;
use crate::store::{Record, Records};

/// The unit of sizes in old records, and the slab size if the pool has no other.
const OLD_UNIT: u64 = 1 << 28;

/// The write cache of a parity in the first versions, which have no field for it.
const OLD_PARITY_CACHE: u64 = 32 << 20;

/// The type of a record.
mod kind {
    pub(super) const POOL: u8 = 1;
    pub(super) const DISK: u8 = 2;
    pub(super) const SPACE: u8 = 3;
    pub(super) const EXTENT: u8 = 4;
    pub(super) const COLUMN: u8 = 5;
    pub(super) const TIER: u8 = 6;
    pub(super) const HOLDERS: u8 = 7;
}

/// What a virtual disk is for.
pub(crate) mod usage {
    /// The hidden disk with the state databases.
    pub(crate) const STATES: u8 = 1;
    /// A virtual disk of a user.
    pub(crate) const DATA: u8 = 2;
    /// The journal and the table of the dirty regions in one, in old pools.
    pub(crate) const OLD_JOURNAL: u8 = 3;
    pub(crate) const READ_CACHE: u8 = 4;
    pub(crate) const JOURNAL: u8 = 5;
    /// The regions where the copies of a mirror can be different after a crash.
    pub(crate) const DIRTY_REGIONS: u8 = 6;
    pub(crate) const SNAPSHOT: u8 = 8;
    pub(crate) const VALID_DATA: u8 = 10;
    pub(crate) const CACHE: u8 = 11;
}

/// The unit of failure: a disk, or something with more disks.
pub(crate) const FAULT_DOMAIN_DISK: u8 = 1;

/// The number that means "nothing" in a field with the id of something else.
pub(crate) const NONE: u32 = u32::MAX;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PoolRecord {
    pub(crate) guid: Guid,
    pub(crate) name: String,
    /// The logical sector size of the virtual disks.
    pub(crate) sector_size: u32,
    /// The unit of the extents in bytes.
    pub(crate) slab: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DiskRecord {
    pub(crate) id: u32,
    pub(crate) guid: Guid,
    pub(crate) name: String,
    pub(crate) has_database: bool,
    /// The offset of the data area on the disk, if it is not after the database.
    pub(crate) data_offset: Option<u64>,
    pub(crate) data_length: u64,
}

/// How data is on the columns.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum Resiliency {
    /// Chunks that go round the columns.
    Simple,
    /// Two or more copies of each column.
    Mirror,
    /// Chunks with one or more parity columns.
    Parity,
}

/// The numbers that a virtual disk and a tier share.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Geometry {
    pub(crate) resiliency: Resiliency,
    /// Whether a part without extents is a part that nobody wrote.
    pub(crate) is_thin: bool,
    pub(crate) columns: u32,
    pub(crate) copies: u32,
    /// The disks that can fail.
    pub(crate) tolerance: u32,
    /// The groups of a parity with local groups.
    pub(crate) groups: u32,
    /// The bytes of a chunk.
    pub(crate) chunk: u32,
    /// The bytes of an extent.
    pub(crate) allocation: u64,
    pub(crate) fault_domain: u8,
    pub(crate) nested_fault_domain: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SpaceRecord {
    pub(crate) id: u32,
    pub(crate) guid: Guid,
    pub(crate) name: String,
    pub(crate) usage: u8,
    pub(crate) length: u64,
    /// The place of the state database, or [`NONE`].
    pub(crate) state_slot: u32,
    pub(crate) geometry: Geometry,
    pub(crate) write_cache: u64,
    pub(crate) read_cache: u64,
    /// The virtual disk that this one is a hidden part of, or 0.
    pub(crate) parent: u32,
    /// Whether Windows makes the disk from another one.
    pub(crate) is_copy: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TierRecord {
    pub(crate) id: u32,
    /// The virtual disk, or 0 for a template.
    pub(crate) space: u32,
    pub(crate) geometry: Geometry,
    /// The ranges of the virtual disk: the start and the length of each one.
    pub(crate) ranges: Vec<(u64, u64)>,
}

/// An allocation on a physical disk. The fields are in the order in which the code
/// looks for extents. The positions count in slabs.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ExtentRecord {
    /// Whether the owner is a tier.
    pub(crate) is_of_tier: bool,
    pub(crate) owner: u32,
    pub(crate) offset: u64,
    pub(crate) column: u32,
    pub(crate) copy: u32,
    pub(crate) length: u64,
    pub(crate) disk: u32,
    pub(crate) place: u64,
    pub(crate) is_current: bool,
    /// The flags that this crate does not know.
    pub(crate) unknown_flags: u16,
}

/// The state of a column of one extent. An extent without one is good.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct ColumnRecord {
    /// The offset of the extent in the virtual disk in bytes.
    pub(crate) offset: u64,
    pub(crate) column: u32,
    pub(crate) copy: u32,
    pub(crate) is_good: bool,
}

/// The records of a pool.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Database {
    pub(crate) pool: PoolRecord,
    pub(crate) disks: Vec<DiskRecord>,
    pub(crate) spaces: Vec<SpaceRecord>,
    pub(crate) tiers: Vec<TierRecord>,
    pub(crate) extents: Vec<ExtentRecord>,
}

/// The records of a virtual disk.
#[derive(Debug, Default)]
pub(crate) struct States {
    /// The columns with a state, in order.
    pub(crate) columns: Vec<ColumnRecord>,
    /// The disks that hold a copy of the database, if the database has a list.
    pub(crate) holders: Option<Vec<Guid>>,
}

impl Database {
    pub(crate) fn decode(records: &Records) -> Result<Self> {
        const STRUCTURE: Structure = Structure::PoolDatabase;
        let mut pool = None;
        let mut disks = Vec::new();
        let mut spaces = Vec::new();
        let mut tiers = Vec::new();
        let mut extents = Vec::new();
        records.for_each(|record| {
            match record.kind {
                kind::POOL if pool.is_none() => pool = Some(PoolRecord::decode(&record)?),
                kind::DISK => try_push(&mut disks, DiskRecord::decode(&record)?)?,
                kind::SPACE => try_push(&mut spaces, SpaceRecord::decode(&record)?)?,
                kind::EXTENT => try_push(&mut extents, ExtentRecord::decode(&record)?)?,
                kind::TIER => try_push(&mut tiers, TierRecord::decode(&record)?)?,
                kind::HOLDERS => {}
                _ => return Err(malformed(STRUCTURE, "it has an unknown record")),
            }
            Ok(())
        })?;
        sort_by_key(&mut disks, |disk| disk.id);
        sort_by_key(&mut spaces, |space| space.id);
        sort_by_key(&mut tiers, |tier| tier.id);
        sort_by(&mut extents, Ord::cmp);
        let is_unique = disks.is_sorted_by(|left, right| left.id < right.id)
            && spaces.is_sorted_by(|left, right| left.id < right.id)
            && tiers.is_sorted_by(|left, right| left.id < right.id);
        if !is_unique {
            return Err(malformed(STRUCTURE, "two records have the same number"));
        }
        Ok(Self {
            pool: pool.ok_or(SpacesError::Missing(Structure::Pool))?,
            disks,
            spaces,
            tiers,
            extents,
        })
    }

    /// Returns the extents of a virtual disk or of a tier, in the order of the disk.
    pub(crate) fn extents_of(&self, is_of_tier: bool, owner: u32) -> &[ExtentRecord] {
        let key = |extent: &ExtentRecord| (extent.is_of_tier, extent.owner);
        let extents = &self.extents;
        let start = extents.partition_point(|extent| key(extent) < (is_of_tier, owner));
        let end = extents.partition_point(|extent| key(extent) <= (is_of_tier, owner));
        &extents[start..end]
    }
}

impl States {
    pub(crate) fn decode(records: &Records) -> Result<Self> {
        let mut states = Self::default();
        records.for_each(|record| {
            match record.kind {
                kind::COLUMN => try_push(&mut states.columns, ColumnRecord::decode(&record)?)?,
                kind::HOLDERS if states.holders.is_none() => {
                    states.holders = Some(holders(&record)?);
                }
                _ => {
                    return Err(malformed(
                        Structure::StateDatabase,
                        "it has an unknown record",
                    ));
                }
            }
            Ok(())
        })?;
        sort_by(&mut states.columns, Ord::cmp);
        Ok(states)
    }

    /// Whether the column of an extent at an offset in bytes has all its data.
    pub(crate) fn is_good(&self, offset: u64, column: u32, copy: u32) -> bool {
        let wanted = (offset, column, copy);
        let key = |record: &ColumnRecord| (record.offset, record.column, record.copy);
        let first = self.columns.partition_point(|record| key(record) < wanted);
        self.columns[first..]
            .iter()
            .take_while(|record| key(record) == wanted)
            .all(|record| record.is_good)
    }
}

/// Starts to read a record whose version is in `known`.
fn fields<'a>(
    record: &Record<'a>,
    structure: Structure,
    known: core::ops::RangeInclusive<u8>,
) -> Result<Fields<'a>> {
    if known.contains(&record.version) {
        Ok(Fields::new(record.fields, structure))
    } else {
        Err(SpacesError::Version {
            structure,
            version: u32::from(record.version),
        })
    }
}

/// Checks that only the flags of a version are set.
fn check_flags(fields: &Fields<'_>, flags: u16, known: u16) -> Result<()> {
    if flags & !known == 0 {
        Ok(())
    } else {
        Err(fields.error("it has a flag that its version does not have"))
    }
}

/// Changes a number of old units to bytes.
fn old_units(fields: &Fields<'_>, units: u64, is_old: bool) -> Result<u64> {
    units
        .checked_mul(if is_old { OLD_UNIT } else { 1 })
        .ok_or_else(|| fields.error("a size does not fit 64 bits"))
}

fn resiliency(fields: &mut Fields<'_>) -> Result<Resiliency> {
    match fields.u8()? {
        1 => Ok(Resiliency::Simple),
        2 => Ok(Resiliency::Mirror),
        3 => Ok(Resiliency::Parity),
        _ => Err(fields.error("its resiliency is unknown")),
    }
}

/// Takes the provisioning, and returns whether it is thin.
fn is_thin(fields: &mut Fields<'_>) -> Result<bool> {
    match fields.u8()? {
        1 => Ok(true),
        2 => Ok(false),
        _ => Err(fields.error("its provisioning is unknown")),
    }
}

impl PoolRecord {
    fn decode(record: &Record<'_>) -> Result<Self> {
        let version = record.version;
        let mut fields = fields(record, Structure::Pool, 1..=16)?;
        // The number of the record and its sequence.
        fields.sized_u32()?;
        fields.sized_u64()?;
        let guid = fields.guid()?;
        let name = fields.text()?;
        fields.skip_text()?;
        let flags = fields.u16()?;
        check_flags(
            &fields,
            flags,
            match version {
                ..=7 => 0x3,
                8..=10 => 0x7,
                _ => 0x1F,
            },
        )?;
        // A reserved byte, and later the version of the pool.
        fields.when(version != 3, Fields::u8)?;
        let sector_size = fields.power_of_two()?;
        fields.power_of_two()?;
        // The alert threshold, the rapid repair, and the policy for lost disks.
        fields.u8()?;
        fields.when(version >= 7, Fields::u8)?;
        fields.when(version >= 3, Fields::u8)?;
        let slab = fields.when(version >= 14, Fields::u64)?;
        Self::skip_defaults(&mut fields, version)?;
        fields.finish()?;
        let slab = slab.unwrap_or(OLD_UNIT);
        if !sector_size.is_power_of_two() || !(512..=4096).contains(&sector_size) {
            return Err(fields.error("its sector size is not valid"));
        }
        if slab == 0 || slab % u64::from(sector_size) != 0 {
            return Err(fields.error("its slab size is not valid"));
        }
        Ok(Self {
            guid,
            name,
            sector_size,
            slab,
        })
    }

    /// Skips the values that Windows gives to a new virtual disk.
    fn skip_defaults(fields: &mut Fields<'_>, version: u8) -> Result<()> {
        fields.u8()?;
        fields.when(version >= 2, Fields::sized_u64)?;
        // The media and the fault domains.
        fields.when(version >= 13, Fields::u8)?;
        fields.when(version >= 10, Fields::u8)?;
        fields.when(version >= 16, Fields::u8)?;
        fields.u8()?;
        fields.u8()?;
        // The caches.
        fields.when(version >= 4, Fields::sized_u64)?;
        fields.when(version >= 15, Fields::sized_u64)?;
        fields.when(version >= 12, Fields::sized_u64)?;
        // The security descriptor.
        fields.skip_blob()?;
        // One template for each resiliency.
        for _ in 0..3 {
            fields.u8()?;
            fields.when(version >= 5, Fields::sized_u32)?;
            fields.sized_u32()?;
            fields.when(version >= 6, Fields::sized_u32)?;
            fields.sized_u32()?;
            fields.power_of_two()?;
        }
        Ok(())
    }
}

impl DiskRecord {
    fn decode(record: &Record<'_>) -> Result<Self> {
        /// The disk has a copy of the pool database.
        const HAS_DATABASE: u16 = 2;
        let version = record.version;
        // Version 9 has a list of data areas. No real pool shows how it works.
        let mut fields = fields(record, Structure::Disk, 1..=8)?;
        let id = fields.sized_u32()?;
        fields.sized_u64()?;
        let guid = fields.guid()?;
        let name = fields.text()?;
        fields.skip_text()?;
        let flags = fields.u16()?;
        check_flags(&fields, flags, if version < 3 { 1 } else { 3 })?;
        // The usage, such as a hot spare.
        fields.u8()?;
        if version >= 6 {
            // The manufacturer, the model and two serial numbers; then the bus.
            for _ in 0..4 {
                fields.skip_text()?;
            }
            fields.u8()?;
        }
        fields.when(version >= 2, Fields::u8)?;
        fields.when(version >= 6, |fields| {
            fields.guid()?;
            fields.guid()
        })?;
        fields.when(version >= 5, Fields::sized_u64)?;
        let length = fields.sized_u64()?;
        let data_length = old_units(&fields, length, version < 7)?;
        let data_offset = fields.when(version >= 8, Fields::sized_u64)?;
        fields.finish()?;
        Ok(Self {
            id,
            guid,
            name,
            has_database: version < 3 || flags & HAS_DATABASE != 0,
            data_offset: data_offset.filter(|&offset| offset != u64::MAX),
            data_length,
        })
    }
}

impl SpaceRecord {
    fn decode(record: &Record<'_>) -> Result<Self> {
        let version = record.version;
        // Version 18 can have a state database in two parts. No real pool shows how
        // it works.
        let mut fields = fields(record, Structure::Space, 1..=17)?;
        let id = fields.sized_u32()?;
        fields.when(version != 10, Fields::sized_u64)?;
        let guid = fields.guid()?;
        let name = fields.text()?;
        fields.skip_text()?;
        let flags = fields.u16()?;
        check_flags(
            &fields,
            flags,
            match version {
                ..=10 => 0x1,
                11 | 12 => 0x7,
                13..=15 => 0x1F,
                _ => 0x3F,
            },
        )?;
        let usage = fields.u8()?;
        let length = fields.sized_u64()?;
        let length = old_units(&fields, length, version < 11)?;
        let state_slot = fields.sized_u32()?;
        let is_thin = is_thin(&mut fields)?;
        let allocation = fields.when(version >= 2, Fields::sized_u64)?;
        // The media and the smallest fault domain.
        fields.when(version >= 9, Fields::u8)?;
        fields.when(version >= 7, Fields::u8)?;
        let nested_fault_domain = fields.when(version >= 17, Fields::u8)?;
        let fault_domain = match fields.u8()? {
            // Old versions tell only whether enclosures count.
            0 if version < 7 => FAULT_DOMAIN_DISK,
            1.. if version < 7 => FAULT_DOMAIN_DISK + 1,
            domain => domain,
        };
        fields.when(version >= 10, Fields::u8)?;
        let scope = fields.sized_u32()?;
        let resiliency = resiliency(&mut fields)?;
        let tolerance = fields.when(version >= 4, Fields::sized_u32)?;
        let copies = fields.sized_u32()?;
        let groups = fields.when(version >= 5, Fields::sized_u32)?;
        let columns = fields.sized_u32()?;
        let columns = match columns.checked_rem(copies) {
            None => return Err(fields.error("it has no copies")),
            Some(0) if version < 6 => columns / copies,
            Some(_) if version < 6 => return Err(fields.error("its columns are not complete")),
            Some(_) => columns,
        };
        let chunk = fields.power_of_two()?;
        let write_cache = fields.when(version >= 3, Fields::sized_u64)?;
        fields.when(version >= 16, Fields::sized_u64)?;
        let read_cache = fields.when(version >= 8, Fields::sized_u64)?;
        fields.skip_blob()?;
        fields.when(version >= 16, Fields::sized_u32)?;
        let parent = fields.sized_u32()?;
        let source = fields.when(version >= 12, Fields::sized_u32)?;
        let reserve = fields.when(version >= 14, Fields::sized_u32)?;
        // The limits for requests and bytes in a second.
        fields.when(version >= 15, |fields| {
            fields.sized_u64()?;
            fields.sized_u64()
        })?;
        fields.guids(scope)?;
        fields.finish()?;
        Ok(Self {
            id,
            guid,
            name,
            usage,
            length,
            state_slot,
            geometry: Geometry {
                resiliency,
                is_thin,
                columns,
                copies,
                tolerance: tolerance.unwrap_or(match resiliency {
                    Resiliency::Simple => 0,
                    Resiliency::Mirror => copies - 1,
                    Resiliency::Parity => 1,
                }),
                groups: groups.unwrap_or(1),
                chunk,
                allocation: allocation.unwrap_or(OLD_UNIT),
                fault_domain,
                nested_fault_domain: nested_fault_domain.unwrap_or(0),
            },
            write_cache: write_cache.unwrap_or(match resiliency {
                Resiliency::Parity => OLD_PARITY_CACHE,
                Resiliency::Simple | Resiliency::Mirror => 0,
            }),
            read_cache: read_cache.unwrap_or(0),
            parent,
            is_copy: source.unwrap_or(0) != 0 || reserve.unwrap_or(0) != 0,
        })
    }
}

impl TierRecord {
    fn decode(record: &Record<'_>) -> Result<Self> {
        let version = record.version;
        // Version 1 takes its geometry from the virtual disk. No real pool shows how
        // it works.
        let mut fields = fields(record, Structure::Tier, 2..=5)?;
        let id = fields.sized_u32()?;
        fields.when(version != 3, Fields::sized_u64)?;
        fields.guid()?;
        fields.skip_text()?;
        fields.skip_text()?;
        let flags = fields.u16()?;
        check_flags(&fields, flags, 0)?;
        fields.u8()?;
        let is_thin = is_thin(&mut fields)?;
        let allocation = fields.sized_u64()?;
        // The media and the smallest fault domain.
        fields.u8()?;
        fields.u8()?;
        let nested_fault_domain = fields.when(version >= 5, Fields::u8)?;
        let fault_domain = fields.u8()?;
        fields.when(version >= 3, Fields::u8)?;
        let scope = fields.sized_u32()?;
        let resiliency = resiliency(&mut fields)?;
        let tolerance = fields.sized_u32()?;
        let copies = fields.sized_u32()?;
        let groups = fields.sized_u32()?;
        let columns = fields.sized_u32()?;
        let chunk = fields.power_of_two()?;
        // The tier that this one is a part of.
        fields.sized_u32()?;
        let space = fields.sized_u32()?;
        let count = fields.u32()?;
        fields.guids(scope)?;
        let mut ranges = Vec::new();
        for _ in 0..count {
            try_push(&mut ranges, (fields.u64()?, fields.u64()?))?;
        }
        fields.finish()?;
        Ok(Self {
            id,
            space,
            geometry: Geometry {
                resiliency,
                is_thin,
                columns,
                copies,
                tolerance,
                groups,
                chunk,
                allocation,
                fault_domain,
                nested_fault_domain: nested_fault_domain.unwrap_or(0),
            },
            ranges,
        })
    }
}

impl ExtentRecord {
    fn decode(record: &Record<'_>) -> Result<Self> {
        /// The copy is out of date, or Windows still fills it.
        const NOT_COMPLETE: u16 = 1;
        /// The owner is a tier.
        const OF_TIER: u16 = 4;
        let version = record.version;
        // Version 1 counts the copies as columns. No real pool shows how it works.
        let mut fields = fields(record, Structure::Extent, 2..=6)?;
        fields.sized_u32()?;
        fields.sized_u64()?;
        let flags = fields.u16()?;
        check_flags(
            &fields,
            flags,
            match version {
                2 => 0x1,
                3 => 0x3,
                4 => 0x7,
                _ => 0xF,
            },
        )?;
        let length = fields.sized_u64()?;
        let owner = fields.sized_u32()?;
        let offset = fields.sized_u64()?;
        let column = fields.sized_u32()?;
        let copy = fields.sized_u32()?;
        // Another copy replaces this one.
        let replacement = fields.sized_u32()?;
        let disk = fields.sized_u32()?;
        let place = fields.sized_u64()?;
        fields.finish()?;
        Ok(Self {
            is_of_tier: flags & OF_TIER != 0,
            owner,
            offset,
            column,
            copy,
            length,
            disk,
            place,
            is_current: flags & NOT_COMPLETE == 0 && replacement == NONE,
            unknown_flags: flags & !(NOT_COMPLETE | OF_TIER),
        })
    }
}

impl ColumnRecord {
    fn decode(record: &Record<'_>) -> Result<Self> {
        /// The only state in which the column has all its data.
        const ACTIVE: u8 = 1;
        let version = record.version;
        let mut fields = fields(record, Structure::Column, 2..=5)?;
        fields.sized_u32()?;
        fields.sized_u64()?;
        let offset = fields.sized_u64()?;
        let offset = old_units(&fields, offset, version < 5)?;
        let column = fields.sized_u32()?;
        let copy = fields.when(version >= 3, Fields::sized_u32)?;
        // The sequence of the extent record.
        fields.sized_u64()?;
        let state = fields.u8()?;
        // The reason of the state.
        fields.u8()?;
        fields.finish()?;
        Ok(Self {
            offset,
            column,
            copy: copy.unwrap_or(0),
            is_good: state == ACTIVE,
        })
    }
}

/// Returns the disks that hold a copy of a database.
fn holders(record: &Record<'_>) -> Result<Vec<Guid>> {
    let mut fields = fields(record, Structure::Holders, 1..=1)?;
    fields.sized_u32()?;
    fields.sized_u64()?;
    let count = fields.sized_u32()?;
    let guids = fields.guids(count)?;
    fields.finish()?;
    Ok(try_to_vec(guids)?)
}
