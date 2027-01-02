//! Puts the physical disks of a pool together.

use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::block_map::Place;
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{sort_by, try_collect, try_push};

use crate::error::{Result, SpacesError, Structure, malformed};
use crate::locate::Partition;
use crate::member::{DATABASE, Member};
use crate::record::{Database, DiskRecord, ExtentRecord};
use crate::store::StoreHeader;

/// The unused bytes between the database and the data area.
const AFTER_DATABASE: u64 = 0x1000;

/// A physical disk of a pool, and its bytes.
///
/// The position of the logs on the disks is known only when all disks of a pool are
/// together. Thus a pool needs the bytes of each disk again.
#[derive(Clone, Copy)]
pub struct Disk<'a> {
    /// The metadata of the disk.
    pub member: &'a Member,
    /// The bytes of the whole disk, as for [`Member::read`].
    pub reader: &'a dyn ReadAt,
}

impl fmt::Debug for Disk<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Disk")
            .field("member", self.member)
            .finish_non_exhaustive()
    }
}

/// The newest database of a pool, and the disks that are there.
pub(crate) struct Pool<'a> {
    pub(crate) database: &'a Database,
    pub(crate) disks: &'a [Disk<'a>],
    /// The data area for each disk of the database.
    areas: Vec<Option<DataArea>>,
}

/// The region of a disk for the extents.
#[derive(Clone, Copy)]
struct DataArea {
    /// The index of the disk.
    member: usize,
    start: u64,
    length: u64,
}

/// Checks that so many copies of a database are there that one of them is the newest.
///
/// Windows starts a pool only with more than half of the copies, or with one of two.
/// So each change is on one of the copies that are there.
pub(crate) fn check_copies(structure: Structure, found: usize, total: usize) -> Result<()> {
    if found > total / 2 || (total == 2 && found == 1) {
        Ok(())
    } else {
        Err(SpacesError::TooFewCopies {
            structure,
            found,
            total,
        })
    }
}

/// Returns the newest database of the disks of a pool, and its header.
pub(crate) fn newest_database<'a>(
    disks: &'a [Disk<'a>],
) -> Result<Option<(&'a Database, &'a StoreHeader)>> {
    const STRUCTURE: Structure = Structure::PoolDatabase;
    let Some(first) = disks.first() else {
        return Ok(None);
    };
    for (index, disk) in disks.iter().enumerate() {
        if disk.member.pool() != first.member.pool() {
            return Err(SpacesError::MixedPools);
        }
        let guid = disk.member.disk_guid();
        if disks[..index]
            .iter()
            .any(|other| other.member.disk_guid() == guid)
        {
            return Err(SpacesError::DuplicateDisk);
        }
    }
    let copies = || {
        let copies = disks.iter().filter_map(|disk| disk.member.copy.as_ref());
        copies.filter_map(|copy| copy.header.as_ref().map(|header| (header, &copy.database)))
    };
    // An older copy must not replace a damaged one.
    let sequence = copies().map(|(header, _)| header.sequence).max();
    let mut newest = copies()
        .filter(|(header, _)| Some(header.sequence) == sequence)
        .filter_map(|(header, database)| Some((database.as_deref().ok()?, header)));
    let (database, header) = newest
        .next()
        .ok_or(SpacesError::NoCurrentDatabase(STRUCTURE))?;
    if newest.any(|(other, other_header)| other != database || other_header.length != header.length)
    {
        return Err(SpacesError::DatabasesDiffer);
    }
    if database.pool.guid != first.member.pool() {
        return Err(malformed(STRUCTURE, "it is not the database of the pool"));
    }
    let holders = || database.disks.iter().filter(|disk| disk.has_database);
    let found = holders().filter(|holder| {
        disks.iter().any(|disk| {
            let copy = disk.member.copy.as_ref();
            disk.member.disk_guid() == holder.guid && copy.is_some_and(|copy| copy.database.is_ok())
        })
    });
    check_copies(STRUCTURE, found.count(), holders().count())?;
    Ok(Some((database, header)))
}

impl<'a> Pool<'a> {
    /// Returns `None` if there are no disks.
    pub(crate) fn new(disks: &'a [Disk<'a>]) -> Result<Option<Self>> {
        let Some((database, header)) = newest_database(disks)? else {
            return Ok(None);
        };
        check_overlap(&database.extents)?;
        let areas = database.disks.iter().map(|record| {
            let member = disks
                .iter()
                .position(|disk| disk.member.disk_guid() == record.guid);
            member
                .map(|index| DataArea::new(index, disks[index].member.partition, record, header))
                .transpose()
        });
        let mut found = Vec::new();
        for area in areas {
            try_push(&mut found, area?)?;
        }
        Ok(Some(Self {
            database,
            disks,
            areas: found,
        }))
    }

    /// Returns the place of an extent of `length` bytes, or `None` if its disk is
    /// missing.
    pub(crate) fn place(&self, extent: &ExtentRecord, length: u64) -> Result<Option<Place>> {
        const STRUCTURE: Structure = Structure::Extent;
        let disks = &self.database.disks;
        let index = disks
            .binary_search_by_key(&extent.disk, |disk| disk.id)
            .map_err(|_| malformed(STRUCTURE, "its disk is unknown"))?;
        let Some(area) = self.areas[index] else {
            return Ok(None);
        };
        let start = extent.place.checked_mul(self.database.pool.slab);
        let start = start.filter(|start| {
            let end = start.checked_add(length);
            end.is_some_and(|end| end <= area.length)
        });
        let start = start.ok_or(malformed(STRUCTURE, "it is not in the data area"))?;
        Ok(Some(Place {
            member: area.member,
            // The area is inside the disk.
            offset: area.start + start,
        }))
    }
}

impl DataArea {
    fn new(
        member: usize,
        partition: Partition,
        record: &DiskRecord,
        header: &StoreHeader,
    ) -> Result<Self> {
        // The length of the database is below 2^38.
        let after_database = partition
            .start
            .checked_add(DATABASE + header.length + AFTER_DATABASE);
        let start = record.data_offset.or(after_database);
        let start = start.filter(|&start| {
            let end = start.checked_add(record.data_length);
            start >= partition.start && end.is_some_and(|end| end <= partition.end())
        });
        Ok(Self {
            member,
            start: start.ok_or(malformed(
                Structure::Disk,
                "its data area is not in its partition",
            ))?,
            length: record.data_length,
        })
    }
}

/// Checks that no two extents have the same part of a disk.
fn check_overlap(extents: &[ExtentRecord]) -> Result<()> {
    let ranges = extents.iter().map(|extent| {
        let end = extent.place.saturating_add(extent.length);
        (extent.disk, extent.place, end)
    });
    let mut ranges = try_collect(ranges)?;
    sort_by(&mut ranges, Ord::cmp);
    let is_valid = ranges
        .array_windows()
        .all(|&[(disk, _, end), (next_disk, next_start, _)]| {
            disk != next_disk || end <= next_start
        });
    if is_valid {
        Ok(())
    } else {
        Err(malformed(
            Structure::Extent,
            "another one has the same part of a disk",
        ))
    }
}
