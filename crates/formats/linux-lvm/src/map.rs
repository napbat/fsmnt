//! Puts the members of a group together and maps its volumes.

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Reverse;

use fsmnt_parser_core::block_map::{
    BlockMap, ManagedVolume, Mapping, Place, Segment as MapSegment,
};
use fsmnt_parser_core::memory::{OutOfMemory, try_collect, try_push, try_string, try_to_string};

use crate::error::{LvmError, Result};
use crate::group::{Area, Image, Kind, Layout, LogicalVolume, Segment, Target, VolumeGroup};
use crate::member::Member;

/// How deep volumes can be parts of other volumes. LVM needs four levels.
const MAX_DEPTH: u32 = 8;

/// The limit of steps and places for all volumes of a group. It bounds the time and
/// the memory, because a small text can name one volume many times.
const MAX_WORK: usize = 1 << 20;

/// A volume of a group that has no map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnsupportedVolume {
    /// The identifier, in the form of [`ManagedVolume::id`].
    pub id: String,
    /// The name, in the form of [`ManagedVolume::name`].
    pub name: String,
    /// The LVM type of the first segment, such as `thin`. Empty if it is damaged.
    pub level: String,
    /// Why there is no map.
    pub reason: UnsupportedReason,
}

/// Why a volume has no map.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum UnsupportedReason {
    /// A thin volume, or the pool of thin volumes.
    #[error("thin volumes are not supported")]
    Thin,
    /// A volume with a cache, or the pool of a cache. The newest bytes can be in the
    /// cache only.
    #[error("caches are not supported")]
    Cache,
    /// A volume with a write cache. The newest bytes can be in the cache only.
    #[error("write caches are not supported")]
    WriteCache,
    /// The store of a snapshot. Its origin is readable.
    #[error("snapshots are not supported")]
    Snapshot,
    /// A volume that takes back the state of its snapshot at the moment.
    #[error("the volume merges with its snapshot")]
    SnapshotMerge,
    /// A volume with deduplication, or its pool.
    #[error("VDO volumes are not supported")]
    Vdo,
    /// A volume with integrity data.
    #[error("integrity volumes are not supported")]
    Integrity,
    /// A RAID that changes its layout, or keeps the space for such a change.
    #[error("RAID volumes with a changed layout are not supported")]
    Reshape,
    /// A type that this crate does not know.
    #[error("the type of the volume is unknown")]
    UnknownType,
    /// The volume is a RAID on volumes that are not simple pieces of disks.
    #[error("the parts of the volume are combined in a way that is not supported")]
    Nested,
    /// A part starts or ends in the middle of a stripe.
    #[error("a part of the volume ends in the middle of a stripe")]
    Misaligned,
    /// The metadata of the volume contradicts itself.
    #[error("the metadata of the volume is damaged")]
    Damaged,
    /// The volume has more parts than this crate maps.
    #[error("the volume has too many parts")]
    TooComplex,
}

impl UnsupportedReason {
    /// Returns the reason for a segment type without a mapping.
    pub(crate) fn of_type(name: &str) -> Self {
        match name {
            "thin" | "thin-pool" => Self::Thin,
            "cache" | "cache-pool" => Self::Cache,
            "writecache" => Self::WriteCache,
            "snapshot" => Self::Snapshot,
            "vdo" | "vdo-pool" => Self::Vdo,
            "integrity" => Self::Integrity,
            _ => Self::UnknownType,
        }
    }
}

/// Maps the volumes of one group. The members can be in any order.
///
/// The newest metadata text wins. A member that it does not name is left out. If
/// two members have the same identifier, the one with the newer text wins.
/// Without any text there are no volumes.
///
/// A volume that is a part of another one is not in the result. A volume that has
/// no map is in the result of [`unsupported_volumes`].
///
/// # Errors
///
/// Returns an error if the members belong to more than one group, or if there is no
/// memory.
pub fn volumes(members: &[Member]) -> Result<Vec<ManagedVolume>> {
    let mut volumes = Vec::new();
    resolve(members, |id, name, _, map| {
        if let Ok(map) = map {
            try_push(&mut volumes, ManagedVolume { id, name, map })?;
        }
        Ok(())
    })?;
    Ok(volumes)
}

/// Returns the volumes that [`volumes`] leaves out, with the reason.
///
/// # Errors
///
/// Returns an error if the members belong to more than one group, or if there is no
/// memory.
pub fn unsupported_volumes(members: &[Member]) -> Result<Vec<UnsupportedVolume>> {
    let mut volumes = Vec::new();
    resolve(members, |id, name, volume, map| {
        if let Err(reason) = map {
            let volume = UnsupportedVolume {
                id,
                name,
                level: try_to_string(volume.level())?,
                reason,
            };
            try_push(&mut volumes, volume)?;
        }
        Ok(())
    })?;
    Ok(volumes)
}

type MapResult<T> = Result<T, MapError>;

/// Why there is no map at the moment.
enum MapError {
    Unsupported(UnsupportedReason),
    OutOfMemory(OutOfMemory),
}

impl From<UnsupportedReason> for MapError {
    fn from(reason: UnsupportedReason) -> Self {
        Self::Unsupported(reason)
    }
}

impl From<OutOfMemory> for MapError {
    fn from(error: OutOfMemory) -> Self {
        Self::OutOfMemory(error)
    }
}

/// Calls `found` for each volume that a person sees.
fn resolve(
    members: &[Member],
    mut found: impl FnMut(
        String,
        String,
        &LogicalVolume,
        Result<BlockMap, UnsupportedReason>,
    ) -> Result<(), OutOfMemory>,
) -> Result<()> {
    let mut newest: Option<&VolumeGroup> = None;
    for group in members.iter().filter_map(Member::volume_group) {
        match newest {
            Some(other) if other.uuid != group.uuid => return Err(LvmError::MixedGroups),
            Some(other) if other.sequence >= group.sequence => {}
            _ => newest = Some(group),
        }
    }
    let Some(group) = newest else {
        return Ok(());
    };
    let mut mapper = Mapper::new(group, members)?;
    for volume in group.logical_volumes.iter().filter(|volume| volume.visible) {
        // The form of the kernel: the identifier of a volume alone can be the same
        // in two groups that come from LVM1.
        let uuids = group.uuid.chars().chain(volume.uuid.chars());
        let id = try_string("LVM-".chars().chain(uuids))?;
        let name = try_string(group.name.chars().chain(['/']).chain(volume.name.chars()))?;
        let map = match mapper.volume(volume) {
            Ok(map) => Ok(map),
            Err(MapError::Unsupported(reason)) => Err(reason),
            Err(MapError::OutOfMemory(error)) => return Err(error.into()),
        };
        found(id, name, volume, map)?;
    }
    Ok(())
}

/// A piece of a column. The values are relative to the start of the column.
#[derive(Clone, Copy, Debug)]
struct Piece {
    end: u64,
    place: Option<Place>,
}

/// A part of a volume that waits for its map.
#[derive(Clone, Copy)]
struct Span {
    /// The offset in the segment.
    offset: u64,
    length: u64,
    /// The offset in the volume of the result.
    start: u64,
}

/// A column: where it starts, and whether its bytes are out of date.
#[derive(Clone, Copy)]
struct Column {
    area: Area,
    lost: bool,
}

/// How columns make the bytes of a segment.
#[derive(Clone, Copy)]
struct Form {
    layout: Layout,
    /// The bytes of one chunk.
    chunk: u64,
    /// The number of data chunks in one row of chunks.
    data: u64,
}

impl Form {
    fn new(layout: Layout, chunk: u64, columns: usize) -> MapResult<Self> {
        let data = match layout {
            Layout::Stripes => Some(columns),
            Layout::Mirror => Some(1),
            Layout::Copies(copies) => columns.is_multiple_of(copies).then_some(columns / copies),
            Layout::Parity(_) => columns.checked_sub(1),
            Layout::DoubleParity { .. } => columns.checked_sub(2),
        };
        let data = data
            .and_then(|data| u64::try_from(data).ok())
            .filter(|&data| data != 0)
            .ok_or(UnsupportedReason::Damaged)?;
        Ok(Self {
            layout,
            chunk,
            data,
        })
    }

    /// The bytes of the volume in one row of chunks.
    fn row(self) -> MapResult<u64> {
        let row = self.chunk.checked_mul(self.data);
        Ok(row.ok_or(UnsupportedReason::Damaged)?)
    }

    fn has_copies(self) -> bool {
        !matches!(self.layout, Layout::Stripes)
    }

    fn mapping(self, columns: Vec<Option<Place>>, first_row: u64) -> Mapping {
        let chunk = self.chunk;
        match self.layout {
            Layout::Stripes => Mapping::Striped { chunk, columns },
            Layout::Mirror => Mapping::Mirrored(columns),
            Layout::Copies(copies) => Mapping::StripedCopies {
                chunk,
                copies,
                columns,
            },
            Layout::Parity(layout) => Mapping::Parity {
                chunk,
                layout,
                first_stripe: first_row,
                columns,
            },
            Layout::DoubleParity {
                layout,
                second,
                syndrome,
                ahead,
            } => Mapping::DoubleParity {
                chunk,
                layout,
                second,
                syndrome,
                first_stripe: first_row + ahead,
                columns,
            },
        }
    }
}

struct Mapper<'a> {
    group: &'a VolumeGroup,
    members: &'a [Member],
    /// The member of each physical volume.
    disks: Vec<Option<usize>>,
    work: usize,
}

/// Returns the segments of a volume that have bytes in the range, with the range
/// in the segment.
fn overlapping(
    volume: &LogicalVolume,
    offset: u64,
    length: u64,
) -> MapResult<impl Iterator<Item = (&Segment, u64, u64)>> {
    if let Some(fault) = volume.fault {
        return Err(fault.into());
    }
    let end = offset
        .checked_add(length)
        .filter(|&end| end <= volume.size)
        .ok_or(UnsupportedReason::Damaged)?;
    let first = volume
        .segments
        .partition_point(|segment| segment.start + segment.length <= offset);
    Ok(volume.segments[first..]
        .iter()
        .take_while(move |segment| segment.start < end)
        .map(move |segment| {
            let from = offset.max(segment.start);
            let to = end.min(segment.start + segment.length);
            (segment, from - segment.start, to - from)
        }))
}

impl<'a> Mapper<'a> {
    fn new(group: &'a VolumeGroup, members: &'a [Member]) -> Result<Self, OutOfMemory> {
        // For one identifier, the newest member is the last one. Of equal ones, the
        // first in `members` counts.
        let order = |index: usize| {
            let member: &Member = &members[index];
            let sequence = member.volume_group().map(VolumeGroup::sequence);
            (member.uuid(), sequence, Reverse(index))
        };
        let mut by_uuid = try_collect(0..members.len())?;
        by_uuid.sort_unstable_by_key(|&index| order(index));
        let volumes = group.physical_volumes.iter();
        let disks = volumes.map(|volume| {
            let after = by_uuid.partition_point(|&index| members[index].uuid() <= volume.uuid);
            let newest = by_uuid[..after].last().copied();
            newest.filter(|&index| members[index].uuid() == volume.uuid)
        });
        Ok(Self {
            group,
            members,
            disks: try_collect(disks)?,
            work: MAX_WORK,
        })
    }

    fn spend(&mut self, work: usize) -> MapResult<()> {
        let left = self.work.checked_sub(work);
        self.work = left.ok_or(UnsupportedReason::TooComplex)?;
        Ok(())
    }

    fn volume(&mut self, volume: &'a LogicalVolume) -> MapResult<BlockMap> {
        let mut out = Vec::new();
        let all = Span {
            offset: 0,
            length: volume.size,
            start: 0,
        };
        self.expand(volume, all, 0, &mut out)?;
        Ok(BlockMap::new(out).map_err(|_| UnsupportedReason::Damaged)?)
    }

    /// Adds the map of a part of a volume to `out`.
    fn expand(
        &mut self,
        volume: &'a LogicalVolume,
        span: Span,
        depth: u32,
        out: &mut Vec<MapSegment>,
    ) -> MapResult<()> {
        if depth >= MAX_DEPTH {
            return Err(UnsupportedReason::Damaged.into());
        }
        let mut start = span.start;
        for (segment, offset, length) in overlapping(volume, span.offset, span.length)? {
            self.spend(1)?;
            let span = Span {
                offset,
                length,
                start,
            };
            start += length;
            let mut whole = |mapping| {
                let segment = MapSegment {
                    start: span.start,
                    length,
                    mapping,
                };
                try_push(out, segment)
            };
            match &segment.kind {
                Kind::Zero => whole(Mapping::Zero)?,
                Kind::Error => whole(Mapping::Linear(None))?,
                Kind::Unsupported(reason) => return Err((*reason).into()),
                Kind::Striped { areas, .. } if areas.len() == 1 => {
                    self.single(areas[0], span, depth, out)?;
                }
                // The copy of a move is complete only at its end.
                Kind::Mirror {
                    areas,
                    moving: true,
                } => self.single(areas[0], span, depth, out)?,
                Kind::Striped { chunk, areas } => {
                    let columns = areas.iter().map(|&area| Column { area, lost: false });
                    let columns = try_collect(columns)?;
                    self.rows(Layout::Stripes, *chunk, &columns, span, out)?;
                }
                Kind::Mirror { areas, .. } => self.mirror(areas, span, out)?,
                Kind::Raid {
                    layout,
                    chunk,
                    images,
                } => {
                    let columns = self.columns(images, *layout)?;
                    self.rows(*layout, *chunk, &columns, span, out)?;
                }
            }
        }
        Ok(())
    }

    /// Maps a segment that is one piece of a disk or of another volume.
    fn single(
        &mut self,
        area: Area,
        span: Span,
        depth: u32,
        out: &mut Vec<MapSegment>,
    ) -> MapResult<()> {
        if let Target::Logical(index) = area.target {
            let span = Span {
                offset: area.offset + span.offset,
                ..span
            };
            return self.expand(&self.group.logical_volumes[index], span, depth + 1, out);
        }
        let mut pieces = Vec::new();
        self.pieces(area, span.offset, span.length, false, 0, &mut pieces)?;
        let mut from = 0;
        for piece in pieces {
            let segment = MapSegment {
                start: span.start + from,
                length: piece.end - from,
                mapping: Mapping::Linear(piece.place),
            };
            try_push(out, segment)?;
            from = piece.end;
        }
        Ok(())
    }

    /// Finds the pieces of disks that make a range of an area. It adds them to
    /// `out`, after the ones that are there.
    ///
    /// With `copies`, other columns have the same bytes. Then a piece that can be
    /// out of date has no place.
    fn pieces(
        &mut self,
        area: Area,
        offset: u64,
        length: u64,
        copies: bool,
        depth: u32,
        out: &mut Vec<Piece>,
    ) -> MapResult<()> {
        self.spend(1)?;
        if depth >= MAX_DEPTH {
            return Err(UnsupportedReason::Damaged.into());
        }
        let offset = area.offset + offset;
        let index = match area.target {
            Target::Physical(index) => return self.disk_pieces(index, offset, length, copies, out),
            Target::Logical(index) => index,
        };
        let volume = &self.group.logical_volumes[index];
        for (segment, offset, length) in overlapping(volume, offset, length)? {
            match &segment.kind {
                _ if copies && volume.rebuild => push(out, length, None)?,
                Kind::Error => push(out, length, None)?,
                Kind::Unsupported(reason) => return Err((*reason).into()),
                Kind::Striped { areas, .. } if areas.len() == 1 => {
                    self.pieces(areas[0], offset, length, copies, depth + 1, out)?;
                }
                // The first area of a mirror is the one that the others copy.
                Kind::Mirror { areas, .. } => {
                    self.pieces(areas[0], offset, length, copies, depth + 1, out)?;
                }
                Kind::Zero | Kind::Striped { .. } | Kind::Raid { .. } => {
                    return Err(UnsupportedReason::Nested.into());
                }
            }
        }
        Ok(())
    }

    fn disk_pieces(
        &self,
        index: usize,
        offset: u64,
        length: u64,
        copies: bool,
        out: &mut Vec<Piece>,
    ) -> MapResult<()> {
        let disk = &self.group.physical_volumes[index];
        let end = offset.checked_add(length);
        if end.is_none_or(|end| end > disk.data_size) {
            return Err(UnsupportedReason::Damaged.into());
        }
        let member = self.disks[index].filter(|_| !(copies && disk.missing));
        let Some(member) = member else {
            push(out, length, None)?;
            return Ok(());
        };
        // A copy of a disk can be too short. Only whole extents count, so the end is
        // not in the middle of a stripe.
        let available = self.members[member]
            .length()
            .saturating_sub(disk.data_start);
        let available = available - available % self.group.extent_size;
        let there = available.saturating_sub(offset).min(length);
        if there != 0 {
            let place = Place {
                member,
                offset: disk.data_start + offset,
            };
            push(out, there, Some(place))?;
        }
        if there != length {
            push(out, length - there, None)?;
        }
        Ok(())
    }

    /// Returns the columns of a RAID, with the images that are out of date.
    fn columns(&mut self, images: &[Image], layout: Layout) -> MapResult<Vec<Column>> {
        let mut superblocks = Vec::new();
        for image in images {
            let superblock = match image.superblock {
                Some(index) => self.superblock(index)?,
                None => None,
            };
            try_push(&mut superblocks, superblock)?;
        }
        let known = superblocks.iter().flatten();
        let newest = known.copied().max_by_key(|superblock| superblock.events);
        if newest.is_some_and(|newest| newest.reshaped) {
            return Err(UnsupportedReason::Reshape.into());
        }
        let stripes = matches!(layout, Layout::Stripes);
        let columns = images.iter().zip(&superblocks).enumerate();
        Ok(try_collect(columns.map(|(number, (image, own))| {
            let failed = newest.is_some_and(|newest| newest.failed(number));
            let incomplete = own.is_some_and(|own| !own.complete);
            Column {
                area: Area {
                    target: Target::Logical(image.data),
                    offset: 0,
                },
                lost: !stripes && (failed || incomplete),
            }
        }))?)
    }

    /// Finds the superblock that a member read for a `_rmeta_` volume.
    fn superblock(&mut self, index: usize) -> MapResult<Option<&'a crate::superblock::Superblock>> {
        let area = Area {
            target: Target::Logical(index),
            offset: 0,
        };
        let mut pieces = Vec::new();
        self.pieces(area, 0, self.group.extent_size, true, 0, &mut pieces)?;
        let place = pieces.first().and_then(|piece| piece.place);
        Ok(place.and_then(|place| self.members[place.member].superblock(place.offset)))
    }

    /// Maps an old mirror. Its images can have stripes.
    fn mirror(&mut self, areas: &[Area], span: Span, out: &mut Vec<MapSegment>) -> MapResult<()> {
        let mut done = 0;
        while done < span.length {
            // The stripes of each image at this offset.
            let mut length = span.length - done;
            let mut stripes: Option<(u64, usize)> = None;
            let mut images = Vec::new();
            for area in areas {
                self.spend(1)?;
                let Some((segment, offset, rest)) =
                    self.striped_image(*area, span.offset + done)?
                else {
                    break;
                };
                let Kind::Striped { chunk, areas } = &segment.kind else {
                    break;
                };
                if *stripes.get_or_insert((*chunk, areas.len())) != (*chunk, areas.len()) {
                    return Err(UnsupportedReason::Nested.into());
                }
                length = length.min(rest);
                try_push(&mut images, (areas, offset))?;
            }
            let Some((chunk, count)) = stripes else {
                let columns = areas.iter().map(|&area| Column { area, lost: false });
                let columns = try_collect(columns)?;
                return self.rows(Layout::Mirror, 1, &columns, span, out);
            };
            if images.len() != areas.len() {
                return Err(UnsupportedReason::Nested.into());
            }
            // The copies of a chunk are next to each other in the result.
            self.spend(count * images.len())?;
            let row = Form::new(Layout::Stripes, chunk, count)?.row()?;
            let mut columns = Vec::new();
            for stripe in 0..count {
                for (areas, offset) in &images {
                    if offset % row != 0 {
                        return Err(UnsupportedReason::Misaligned.into());
                    }
                    let area = areas[stripe];
                    let column = Column {
                        area: Area {
                            offset: area.offset + offset / row * chunk,
                            ..area
                        },
                        lost: false,
                    };
                    try_push(&mut columns, column)?;
                }
            }
            let part = Span {
                offset: 0,
                length,
                start: span.start + done,
            };
            self.rows(Layout::Copies(images.len()), chunk, &columns, part, out)?;
            done += length;
        }
        Ok(())
    }

    /// Returns the segment of an image with more than one stripe, the offset in it,
    /// and the bytes that are left in it.
    fn striped_image(&self, area: Area, offset: u64) -> MapResult<Option<(&'a Segment, u64, u64)>> {
        let Target::Logical(index) = area.target else {
            return Ok(None);
        };
        let volume = &self.group.logical_volumes[index];
        let (segment, offset, _) = overlapping(volume, area.offset + offset, 1)?
            .next()
            .ok_or(UnsupportedReason::Damaged)?;
        let striped = matches!(&segment.kind, Kind::Striped { areas, .. } if areas.len() > 1);
        Ok(striped.then(|| (segment, offset, segment.length - offset)))
    }

    /// Maps columns that work together. Where a column goes on in another place, a
    /// new segment starts.
    fn rows(
        &mut self,
        layout: Layout,
        chunk: u64,
        columns: &[Column],
        span: Span,
        out: &mut Vec<MapSegment>,
    ) -> MapResult<()> {
        let form = Form::new(layout, chunk, columns.len())?;
        let row = form.row()?;
        if !span.offset.is_multiple_of(row) {
            return Err(UnsupportedReason::Misaligned.into());
        }
        let first_row = span.offset / row;
        let length = span
            .length
            .div_ceil(row)
            .checked_mul(chunk)
            .ok_or(UnsupportedReason::Damaged)?;
        let mut lists = try_collect(columns.iter().map(|_| Vec::new()))?;
        for (column, pieces) in columns.iter().zip(&mut lists) {
            if column.lost {
                push(pieces, length, None)?;
            } else {
                let offset = first_row * chunk;
                self.pieces(column.area, offset, length, form.has_copies(), 0, pieces)?;
            }
        }

        // The first piece of each column that is not at its end.
        let mut next = try_collect(lists.iter().map(|_| 0_usize))?;
        let mut from = 0;
        while from < length {
            self.spend(lists.len())?;
            if !from.is_multiple_of(chunk) {
                return Err(UnsupportedReason::Misaligned.into());
            }
            let current = || {
                lists
                    .iter()
                    .zip(&next)
                    .filter_map(|(list, &next)| list.get(next))
            };
            let end = current().map(|piece| piece.end).min().unwrap_or(length);
            let places = lists.iter().zip(&next).map(|(list, &next)| {
                let begin = next.checked_sub(1).map_or(0, |before| list[before].end);
                let place = list.get(next)?.place?;
                Some(Place {
                    offset: place.offset + (from - begin),
                    ..place
                })
            });
            let start = from * form.data;
            let segment = MapSegment {
                start: span.start + start,
                length: span.length.min(end.saturating_mul(form.data)) - start,
                mapping: form.mapping(try_collect(places)?, first_row + from / chunk),
            };
            try_push(out, segment)?;
            for (list, next) in lists.iter().zip(&mut next) {
                if list.get(*next).is_some_and(|piece| piece.end == end) {
                    *next += 1;
                }
            }
            from = end;
        }
        Ok(())
    }
}

/// Adds a piece after the others. A piece that goes on in the same place becomes a
/// part of the last one.
fn push(pieces: &mut Vec<Piece>, length: u64, place: Option<Place>) -> Result<(), OutOfMemory> {
    let (last_start, last_end) = match pieces.as_slice() {
        [.., before, last] => (before.end, last.end),
        [last] => (0, last.end),
        [] => (0, 0),
    };
    let end = last_end + length;
    if let Some(last) = pieces.last_mut() {
        let goes_on = match (last.place, place) {
            (None, None) => true,
            (Some(last), Some(place)) => {
                last.member == place.member && last.offset + (last_end - last_start) == place.offset
            }
            _ => false,
        };
        if goes_on {
            last.end = end;
            return Ok(());
        }
    }
    try_push(pieces, Piece { end, place })
}
