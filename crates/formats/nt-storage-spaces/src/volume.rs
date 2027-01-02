//! Maps the virtual disks of a pool.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::block_map::{BlockMap, ManagedVolume};
use fsmnt_parser_core::memory::{try_push, try_string};

use crate::cache::Cache;
use crate::error::{Feature, Result, SpacesError, Structure, malformed};
use crate::guid;
use crate::hidden::{HiddenDisk, StateDatabases};
use crate::layout::{Region, map_regions, regions};
use crate::pool::{Disk, Pool, newest_database};
use crate::record::{Resiliency, SpaceRecord, usage};
use crate::segments::Segments;
use crate::valid_data::ValidData;

/// A virtual disk that [`volumes`] leaves out.
#[derive(Debug)]
#[non_exhaustive]
pub struct UnsupportedVolume {
    /// The GUID as text, as in [`ManagedVolume::id`].
    pub id: String,
    /// The name of the pool and of the virtual disk, as in [`ManagedVolume::name`].
    pub name: String,
    /// Why the virtual disk has no map.
    pub error: SpacesError,
}

/// Returns the virtual disks of a pool.
///
/// `disks` are the disks of one pool in any order.
/// [`Place::member`](fsmnt_parser_core::block_map::Place::member) is the index in this
/// slice. The newest database describes all virtual disks. A disk of the database that
/// is not in the slice is a missing disk, and its columns are `None`. A column with
/// old data is `None` too.
///
/// A virtual disk is like a whole physical disk: it has a partition table. Its
/// sectors have the size that [`sector_size`] returns.
///
/// A virtual disk without a map does not hide the others. [`unsupported_volumes`]
/// returns it and the reason.
///
/// # Errors
///
/// Returns an error if the disks are not from one pool, if no disk has a good copy of
/// the newest database, if so many disks are missing that a newer database can exist,
/// if there are virtual disks but none of them has a map, or if there is no memory.
pub fn volumes(disks: &[Disk<'_>]) -> Result<Vec<ManagedVolume>> {
    let mut mapped = Vec::new();
    let mut failure = None;
    map_volumes(disks, |Label { id, name }, result| {
        match result {
            Ok(map) => try_push(&mut mapped, ManagedVolume { id, name, map })?,
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
        Ok(())
    })?;
    match failure {
        Some(error) if mapped.is_empty() => Err(error),
        _ => Ok(mapped),
    }
}

/// Returns the virtual disks that [`volumes`] leaves out because their metadata is
/// damaged or because this crate cannot read them.
///
/// # Errors
///
/// Returns an error if the disks are not from one pool, if no disk has a good copy of
/// the newest database, if so many disks are missing that a newer database can exist,
/// or if there is no memory.
pub fn unsupported_volumes(disks: &[Disk<'_>]) -> Result<Vec<UnsupportedVolume>> {
    let mut volumes = Vec::new();
    map_volumes(disks, |Label { id, name }, result| {
        if let Err(error) = result {
            try_push(&mut volumes, UnsupportedVolume { id, name, error })?;
        }
        Ok(())
    })?;
    Ok(volumes)
}

/// Returns the size of a logical sector of the virtual disks of a pool, or `None` if
/// there are no disks. It can be larger than the one of the physical disks.
///
/// # Errors
///
/// Returns an error if no disk has a good copy of the newest database, or if the disks
/// are not from one pool.
pub fn sector_size(disks: &[Disk<'_>]) -> Result<Option<u32>> {
    Ok(newest_database(disks)?.map(|(database, _)| database.pool.sector_size))
}

struct Label {
    id: String,
    name: String,
}

/// Calls `found` for each virtual disk of the pool.
fn map_volumes(
    disks: &[Disk<'_>],
    mut found: impl FnMut(Label, Result<BlockMap>) -> Result<()>,
) -> Result<()> {
    let Some(pool) = Pool::new(disks)? else {
        return Ok(());
    };
    let database = pool.database;
    let of_user = |space: &&SpaceRecord| space.usage == usage::DATA;
    if !database.spaces.iter().any(|space| of_user(&space)) {
        return Ok(());
    }
    let states = StateDatabases::new(&pool)?;
    for space in database.spaces.iter().filter(of_user) {
        let name = database.pool.name.chars();
        let label = Label {
            id: guid::text(space.guid)?,
            name: try_string(name.chain(['/']).chain(space.name.chars()))?,
        };
        match map(&pool, &states, space) {
            Err(error @ SpacesError::OutOfMemory(_)) => return Err(error),
            result => found(label, result)?,
        }
    }
    Ok(())
}

/// The hidden disks of a virtual disk that change what a read returns.
#[derive(Default)]
struct HiddenParts<'a> {
    valid_data: Option<&'a SpaceRecord>,
    cache: Option<&'a SpaceRecord>,
}

impl<'a> HiddenParts<'a> {
    fn find(pool: &Pool<'a>, space: &SpaceRecord) -> Result<Self> {
        let unsupported = |feature| Err(SpacesError::Unsupported(feature));
        if space.is_copy || space.parent != 0 {
            return unsupported(Feature::Snapshot);
        }
        if space.read_cache != 0 {
            return unsupported(Feature::ReadCache);
        }
        let mut parts = Self::default();
        let spaces = pool.database.spaces.iter();
        for hidden in spaces.filter(|hidden| hidden.parent == space.id) {
            let part = match hidden.usage {
                usage::VALID_DATA => &mut parts.valid_data,
                usage::CACHE => &mut parts.cache,
                // The regions where copies can be different. Each copy is a correct
                // result of the writes before a crash.
                usage::DIRTY_REGIONS => continue,
                // Without a write cache, only the table of these regions is there.
                usage::OLD_JOURNAL if space.write_cache == 0 => continue,
                usage::OLD_JOURNAL | usage::JOURNAL => return unsupported(Feature::Journal),
                usage::READ_CACHE => return unsupported(Feature::ReadCache),
                usage::SNAPSHOT => return unsupported(Feature::Snapshot),
                usage => return unsupported(Feature::HiddenDisk(usage)),
            };
            if part.replace(hidden).is_some() {
                return Err(malformed(
                    Structure::Space,
                    "it has two hidden disks for the same use",
                ));
            }
        }
        if space.write_cache != 0 && parts.cache.is_none() {
            return unsupported(Feature::UnknownCache);
        }
        Ok(parts)
    }
}

fn map(pool: &Pool<'_>, databases: &StateDatabases<'_>, space: &SpaceRecord) -> Result<BlockMap> {
    let parts = HiddenParts::find(pool, space)?;
    let regions = regions(pool, space)?;
    let mut segments = map_regions(pool, &regions, &databases.read(space)?)?;
    let has_parity = regions.iter().any(has_parity);
    if has_parity {
        let hidden = parts.valid_data;
        let hidden = hidden.ok_or(SpacesError::Unsupported(Feature::ParityWithoutValidData))?;
        segments = with_valid_data(pool, databases, space, hidden, &regions, &segments)?;
    }
    if let Some(hidden) = parts.cache {
        let disk = hidden_disk(pool, databases, hidden, Structure::Cache)?;
        // The cache of a mirror or of a parity starts with a slot that tells whether
        // the cache is in use.
        let has_start = has_parity
            || regions
                .iter()
                .any(|region| region.geometry.resiliency == Resiliency::Mirror);
        let sector_size = pool.database.pool.sector_size;
        let cache = Cache::read(&disk, space.guid, space.length, sector_size, has_start)?;
        segments = cache.apply(&disk, space.length, &segments)?;
    }
    Ok(BlockMap::new(segments.into_segments()?)?)
}

fn has_parity(region: &Region) -> bool {
    region.geometry.resiliency == Resiliency::Parity
}

fn hidden_disk<'a>(
    pool: &'a Pool<'a>,
    databases: &StateDatabases<'_>,
    space: &SpaceRecord,
    structure: Structure,
) -> Result<HiddenDisk<'a>> {
    HiddenDisk::new(pool, space, &databases.read(space)?, structure)
}

/// Replaces the stripes without valid data by zeros.
fn with_valid_data(
    pool: &Pool<'_>,
    databases: &StateDatabases<'_>,
    space: &SpaceRecord,
    hidden: &SpaceRecord,
    regions: &[Region],
    segments: &Segments,
) -> Result<Segments> {
    let disk = hidden_disk(pool, databases, hidden, Structure::ValidData)?;
    let valid_data = ValidData::read(&disk, space.guid, space.length)?;
    let mut target = Segments::default();
    for region in regions {
        if has_parity(region) {
            valid_data.apply(region, segments, &mut target)?;
        } else {
            let Region { start, length, .. } = *region;
            segments.copy_range(start, start, length, &mut target)?;
        }
    }
    Ok(target)
}
