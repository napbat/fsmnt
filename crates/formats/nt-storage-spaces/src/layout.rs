//! Makes segments from the extents of a virtual disk or of a hidden one.

use alloc::vec::Vec;

use fsmnt_parser_core::block_map::Place;
use fsmnt_parser_core::memory::{sort_by_key, try_collect, try_push};

use crate::error::{Feature, Result, SpacesError, Structure, malformed};
use crate::pool::Pool;
use crate::record::{
    ExtentRecord, FAULT_DOMAIN_DISK, Geometry, Resiliency, SpaceRecord, States, TierRecord,
};
use crate::segments::{Layout, Segments};

/// A part of a virtual disk with one geometry: the whole disk, or a tier.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Region {
    /// The range in the virtual disk in bytes.
    pub(crate) start: u64,
    pub(crate) length: u64,
    pub(crate) geometry: Geometry,
    /// The bytes of a stripe without its parity.
    pub(crate) stripe: u64,
    is_of_tier: bool,
    owner: u32,
}

impl Region {
    fn new(
        geometry: Geometry,
        (start, length): (u64, u64),
        (is_of_tier, owner): (bool, u32),
        structure: Structure,
    ) -> Result<Self> {
        let error = |reason| malformed(structure, reason);
        if geometry.nested_fault_domain != 0 {
            return Err(SpacesError::Unsupported(Feature::NestedMirror));
        }
        let data_columns = match geometry.resiliency {
            Resiliency::Simple | Resiliency::Mirror => geometry.columns,
            Resiliency::Parity => {
                if geometry.tolerance != 1 || geometry.groups != 1 {
                    return Err(SpacesError::Unsupported(Feature::DoubleParity));
                }
                if geometry.fault_domain != FAULT_DOMAIN_DISK {
                    return Err(SpacesError::Unsupported(Feature::EnclosureParity));
                }
                if geometry.columns < 3 {
                    return Err(error("a parity has too few columns"));
                }
                geometry.columns - 1
            }
        };
        if (geometry.resiliency == Resiliency::Mirror) != (geometry.copies > 1) {
            return Err(error("its resiliency does not fit the number of copies"));
        }
        let chunk = u64::from(geometry.chunk);
        // A chunk is a power of two.
        let is_valid = data_columns != 0
            && chunk >= 512
            && geometry.allocation != 0
            && geometry.allocation.is_multiple_of(chunk);
        if !is_valid {
            return Err(error("its chunks or columns are impossible"));
        }
        Ok(Self {
            start,
            length,
            geometry,
            // Both numbers have 32 bits.
            stripe: chunk * u64::from(data_columns),
            is_of_tier,
            owner,
        })
    }

    /// Returns the bytes of the virtual disk that one extent of each column holds.
    fn row(&self, structure: Structure) -> Result<u64> {
        let stripes = self.geometry.allocation / u64::from(self.geometry.chunk);
        stripes
            .checked_mul(self.stripe)
            .ok_or(malformed(structure, "its size does not fit 64 bits"))
    }

    const fn structure(&self) -> Structure {
        if self.is_of_tier {
            Structure::Tier
        } else {
            Structure::Space
        }
    }
}

/// Returns the parts of a virtual disk in order. They cover it without a gap.
pub(crate) fn regions(pool: &Pool<'_>, space: &SpaceRecord) -> Result<Vec<Region>> {
    const STRUCTURE: Structure = Structure::Tier;
    if space.length == 0 {
        return Err(malformed(Structure::Space, "it has no bytes"));
    }
    let mut regions = Vec::new();
    let tiers = pool.database.tiers.iter();
    for tier in tiers.filter(|tier| tier.space == space.id) {
        try_push(&mut regions, region_of_tier(tier)?)?;
    }
    if regions.is_empty() {
        let region = Region::new(
            space.geometry,
            (0, space.length),
            (false, space.id),
            Structure::Space,
        )?;
        try_push(&mut regions, region)?;
        return Ok(regions);
    }
    if !pool.database.extents_of(false, space.id).is_empty() {
        return Err(malformed(STRUCTURE, "its virtual disk has other extents"));
    }
    sort_by_key(&mut regions, |region| region.start);
    let mut end = 0_u64;
    for region in &regions {
        if region.start != end || region.length == 0 {
            return Err(malformed(
                STRUCTURE,
                "it overlaps another one or leaves a gap",
            ));
        }
        end = end
            .checked_add(region.length)
            .ok_or(malformed(STRUCTURE, "its size does not fit 64 bits"))?;
    }
    if end != space.length {
        return Err(malformed(STRUCTURE, "its virtual disk has another length"));
    }
    Ok(regions)
}

fn region_of_tier(tier: &TierRecord) -> Result<Region> {
    let [range] = tier.ranges[..] else {
        return Err(SpacesError::Unsupported(Feature::TierRanges));
    };
    Region::new(tier.geometry, range, (true, tier.id), Structure::Tier)
}

/// Makes the segments of `regions`. They tell where the extents are, and do not know
/// what the logs hold.
pub(crate) fn map_regions(
    pool: &Pool<'_>,
    regions: &[Region],
    states: &States,
) -> Result<Segments> {
    let mut segments = Segments::default();
    for region in regions {
        map_region(pool, region, states, &mut segments)?;
    }
    Ok(segments)
}

fn map_region(
    pool: &Pool<'_>,
    region: &Region,
    states: &States,
    segments: &mut Segments,
) -> Result<()> {
    const STRUCTURE: Structure = Structure::Extent;
    let row = region.row(region.structure())?;
    // `regions` checked that the region does not end after 2^64.
    let end = region.start + region.length;
    let mut position = region.start;
    let extents = pool.database.extents_of(region.is_of_tier, region.owner);
    for extents in extents.chunk_by(|left, right| left.offset == right.offset) {
        let start = extents[0]
            .offset
            .checked_mul(pool.database.pool.slab)
            .filter(|&start| start >= position && start < end)
            .filter(|start| (start - region.start).is_multiple_of(row));
        let start = start.ok_or(malformed(STRUCTURE, "it has an impossible offset"))?;
        hole(region, position, start, segments)?;
        let length = row.min(end - start);
        let layout = map_row(pool, region, extents, start, states)?;
        segments.push(start, length, layout)?;
        position = start + length;
    }
    hole(region, position, end, segments)
}

/// Adds a part without extents. Nobody wrote it, so it reads as zeros.
fn hole(region: &Region, start: u64, end: u64, segments: &mut Segments) -> Result<()> {
    if start == end {
        return Ok(());
    }
    if !region.geometry.is_thin {
        return Err(malformed(
            region.structure(),
            "it is not thin, but a part has no extents",
        ));
    }
    segments.push(start, end - start, Layout::Zeros)
}

/// Makes the layout of the extents at one offset.
fn map_row(
    pool: &Pool<'_>,
    region: &Region,
    extents: &[ExtentRecord],
    offset: u64,
    states: &States,
) -> Result<Layout> {
    const STRUCTURE: Structure = Structure::Extent;
    let Geometry {
        resiliency,
        columns,
        allocation,
        chunk,
        ..
    } = region.geometry;
    let of_column = || extents.chunk_by(|left, right| left.column == right.column);
    let in_order = (0_u32..)
        .zip(of_column())
        .all(|(index, column)| column[0].column == index);
    if !in_order || Ok(of_column().count()) != usize::try_from(columns) {
        return Err(malformed(STRUCTURE, "a column has no extent"));
    }
    for extent in extents {
        if extent.unknown_flags != 0 {
            return Err(SpacesError::Unsupported(Feature::ExtentFlags(
                extent.unknown_flags,
            )));
        }
        if extent.length.checked_mul(pool.database.pool.slab) != Some(allocation) {
            return Err(malformed(STRUCTURE, "it has an impossible length"));
        }
    }
    let is_repeated =
        |pair: &[ExtentRecord; 2]| (pair[0].column, pair[0].copy) == (pair[1].column, pair[1].copy);
    if extents.array_windows().any(is_repeated) {
        return Err(malformed(STRUCTURE, "two extents are the same copy"));
    }
    // A copy that is not current has old data, so it must not replace lost data.
    let is_current = |extent: &&ExtentRecord| {
        extent.is_current && states.is_good(offset, extent.column, extent.copy)
    };
    let places = |column: &[ExtentRecord]| -> Result<Vec<Option<Place>>> {
        let mut places = Vec::new();
        for extent in column.iter().filter(is_current) {
            try_push(&mut places, pool.place(extent, allocation)?)?;
        }
        Ok(places)
    };
    let chunk = u64::from(chunk);
    if resiliency == Resiliency::Mirror {
        let mut found = Vec::new();
        for column in of_column() {
            try_push(&mut found, places(column)?)?;
        }
        // Windows can have a copy more or less during a repair.
        let copies = found.iter().map(Vec::len).max().unwrap_or(0).max(1);
        let columns = found
            .iter()
            .flat_map(|column| (0..copies).map(|copy| column.get(copy).copied().flatten()));
        let columns = try_collect(columns)?;
        return Ok(if found.len() == 1 {
            Layout::Copies(columns)
        } else {
            Layout::Striped {
                chunk,
                copies,
                columns,
            }
        });
    }
    let mut columns = Vec::new();
    for column in of_column() {
        // Windows moves a column to another disk as a new copy.
        let place = places(column)?.into_iter().flatten().next();
        try_push(&mut columns, place)?;
    }
    Ok(if resiliency == Resiliency::Parity {
        Layout::Parity {
            chunk,
            first_stripe: 0,
            columns,
        }
    } else if columns.len() == 1 {
        Layout::Copies(columns)
    } else {
        Layout::Striped {
            chunk,
            copies: 1,
            columns,
        }
    })
}
