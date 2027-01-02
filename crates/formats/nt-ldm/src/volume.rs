//! Puts the disks of a group together, and maps its volumes.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::block_map::{
    BlockMap, ManagedVolume, Mapping, ParityLayout, Place, Segment,
};

use crate::database::Database;
use crate::error::{LdmError, Result, Structure, malformed};
use crate::guid;
use crate::member::Member;
use crate::record::{Component, Volume, layout};

/// The limit for the places in the map of one volume. It stops a small database
/// that describes a huge map.
const MAX_PLACES: usize = 8192;

/// A volume that [`volumes`] leaves out.
#[derive(Debug)]
#[non_exhaustive]
pub struct UnsupportedVolume {
    /// The GUID as text, as in [`ManagedVolume::id`].
    pub id: String,
    /// The name of the group and of the volume, as in [`ManagedVolume::name`].
    pub name: String,
    /// Why the volume has no map.
    pub error: LdmError,
}

/// Returns the volumes of a disk group.
///
/// `members` are the disks of one group in any order. [`Place::member`] is the index
/// in this slice. The newest database describes all volumes. A disk of the database
/// without a member is a missing disk, and its columns are `None`.
///
/// A mirror and a RAID 5 can have a column with old content, for example after a
/// disk was away. The records or an older database on that disk show it. Such a
/// column is `None` too, if the database has enough columns that are current.
///
/// A volume without a map does not hide the others. [`unsupported_volumes`] returns it
/// and the reason.
///
/// # Errors
///
/// Returns an error if the members are not from one group, if no member has a
/// current database, or if there are volumes but none of them has a map.
pub fn volumes(members: &[Member]) -> Result<Vec<ManagedVolume>> {
    let mut mapped = Vec::new();
    let mut failure = None;
    for (_, result) in map_volumes(members)? {
        match result {
            Ok(volume) => mapped.push(volume),
            Err(error) => {
                failure.get_or_insert(error);
            }
        }
    }
    match failure {
        Some(error) if mapped.is_empty() => Err(error),
        _ => Ok(mapped),
    }
}

/// Returns the volumes that [`volumes`] leaves out because their records are damaged
/// or their layout is not supported.
///
/// # Errors
///
/// Returns an error if the members are not from one group, or if no member has a
/// current database.
pub fn unsupported_volumes(members: &[Member]) -> Result<Vec<UnsupportedVolume>> {
    let results = map_volumes(members)?;
    Ok(results
        .into_iter()
        .filter_map(|(label, result)| {
            let error = result.err()?;
            Some(UnsupportedVolume {
                id: label.id,
                name: label.name,
                error,
            })
        })
        .collect())
}

struct Label {
    id: String,
    name: String,
}

fn map_volumes(members: &[Member]) -> Result<Vec<(Label, Result<ManagedVolume>)>> {
    let Some(first) = members.first() else {
        return Ok(Vec::new());
    };
    if members.iter().any(|member| member.group() != first.group()) {
        return Err(LdmError::MixedGroups);
    }
    let group = Group::new(members)?;
    Ok(group
        .database
        .volumes
        .iter()
        .map(|volume| {
            let label = || Label {
                id: guid::text(volume.guid),
                name: format!("{}/{}", group.database.group_name, volume.name),
            };
            let result = group.map(volume).map(|map| {
                let Label { id, name } = label();
                ManagedVolume { id, name, map }
            });
            (label(), result)
        })
        .collect())
}

/// The newest database of a group, and the disks that are there.
struct Group<'a> {
    database: &'a Database,
    /// The member for each disk of the database.
    disks: Vec<Option<PublicRegion>>,
}

/// The region with the content on a member, in bytes.
#[derive(Clone, Copy)]
struct PublicRegion {
    member: usize,
    start: u64,
    length: u64,
    /// Whether the disk was away when the database changed.
    stale: bool,
}

/// A partition as a part of a column, in bytes.
#[derive(Clone, Copy)]
struct Extent {
    column: u32,
    /// The offset in the column.
    offset: u64,
    length: u64,
    place: Option<Place>,
    stale: bool,
}

/// The numbers that all copies of a volume share.
#[derive(Clone, Copy, Eq, PartialEq)]
struct Geometry {
    layout: u8,
    /// The bytes of a chunk. It is 1 if there are no chunks.
    chunk: u64,
    columns: u32,
}

impl Geometry {
    fn new(component: &Component) -> Result<Self> {
        const STRUCTURE: Structure = Structure::Component;
        if component.log {
            return Err(LdmError::Layout("it has a partition for a log"));
        }
        let (chunk, columns) = match (component.layout, component.stripe) {
            (layout::CONCATENATED, _) => (1, 1),
            (layout::STRIPED | layout::RAID, Some(stripe)) => stripe,
            (layout::STRIPED | layout::RAID, None) => {
                return Err(malformed(STRUCTURE, "it has no size for its chunks"));
            }
            _ => return Err(LdmError::Layout("the type of a component is unknown")),
        };
        let least = if component.layout == layout::RAID {
            3
        } else {
            1
        };
        if chunk == 0 || columns < least {
            return Err(malformed(STRUCTURE, "its chunks or columns are impossible"));
        }
        Ok(Self {
            layout: component.layout,
            chunk,
            columns,
        })
    }

    /// Returns the columns of a stripe that hold content.
    fn data_columns(self) -> u64 {
        u64::from(self.columns - u32::from(self.layout == layout::RAID))
    }

    /// Returns the bytes that a volume of `length` bytes uses on its columns.
    fn column_length(self, length: u64) -> Option<u64> {
        let stripe = self.chunk.checked_mul(self.data_columns())?;
        Some(length / stripe * self.chunk + (length % stripe).min(self.chunk))
    }
}

impl<'a> Group<'a> {
    fn new(members: &'a [Member]) -> Result<Self> {
        // `max_by_key` returns the last maximum, and the first member must win.
        let database = members
            .iter()
            .rev()
            .map(|member| &member.database)
            .filter(|database| database.state.is_current())
            .max_by_key(|database| database.sequence)
            .ok_or(LdmError::NoCurrentDatabase)?;
        let disks = database
            .disks
            .iter()
            .map(|disk| {
                members
                    .iter()
                    .enumerate()
                    .rev()
                    .filter(|(_, member)| member.header.disk == disk.guid)
                    .max_by_key(|(_, member)| member.database.sequence)
                    .map(|(index, member)| PublicRegion {
                        member: index,
                        start: member.header.public_start,
                        length: member.header.public_length,
                        stale: member.database.sequence < database.sequence,
                    })
            })
            .collect();
        Ok(Self { database, disks })
    }

    fn map(&self, volume: &Volume) -> Result<BlockMap> {
        let components = self.database.components_of(volume.id);
        let Some(first) = components.first() else {
            return Err(malformed(Structure::Volume, "it has no component"));
        };
        if usize::try_from(volume.components) != Ok(components.len()) {
            return Err(malformed(
                Structure::Volume,
                "the number of its components is wrong",
            ));
        }
        let geometry = Geometry::new(first)?;
        for other in &components[1..] {
            if Geometry::new(other)? != geometry {
                return Err(LdmError::Layout("its copies have different layouts"));
            }
        }
        if (geometry.layout == layout::RAID) != volume.raid {
            return Err(malformed(
                Structure::Volume,
                "its type is not the one of its component",
            ));
        }
        if volume.raid && components.len() > 1 {
            return Err(LdmError::Layout("it is a mirror of RAID 5"));
        }
        let needed = geometry
            .column_length(volume.length)
            .ok_or(malformed(Structure::Component, "its chunks are too large"))?;
        let copies = components
            .iter()
            .map(|component| self.columns(component, geometry, needed))
            .collect::<Result<Vec<_>>>()?;
        // The copies of a column are next to each other, as in `StripedCopies`.
        let columns: Vec<&[Extent]> = (0..copies[0].len())
            .flat_map(|column| copies.iter().map(move |copy| copy[column].as_slice()))
            .collect();
        let segments = segments(&columns, copies.len(), geometry, volume.length, needed)?;
        Ok(BlockMap::new(segments)?)
    }

    /// Returns the columns of a component. Each one covers the `needed` bytes
    /// without a gap.
    fn columns(
        &self,
        component: &Component,
        geometry: Geometry,
        needed: u64,
    ) -> Result<Vec<Vec<Extent>>> {
        const STRUCTURE: Structure = Structure::Component;
        let partitions = self.database.partitions_of(component.id);
        if usize::try_from(component.partitions) != Ok(partitions.len()) {
            return Err(malformed(
                STRUCTURE,
                "the number of its partitions is wrong",
            ));
        }
        let mut extents = Vec::with_capacity(partitions.len());
        for partition in partitions {
            let index = self
                .database
                .disk_index(partition.disk)
                .ok_or(malformed(Structure::Partition, "its disk is unknown"))?;
            let disk = self.disks[index];
            let place = disk
                .map(|disk| disk.place(partition.start, partition.length))
                .transpose()?;
            extents.push(Extent {
                column: if geometry.layout == layout::CONCATENATED {
                    0
                } else {
                    partition.column
                },
                offset: partition.column_offset,
                length: partition.length,
                place,
                stale: component.stale
                    || partition.stale
                    || self.database.disks[index].detached
                    || disk.is_some_and(|disk| disk.stale),
            });
        }
        extents.sort_by_key(|extent| (extent.column, extent.offset));
        let columns: Vec<Vec<Extent>> = extents
            .chunk_by(|a, b| a.column == b.column)
            .map(<[Extent]>::to_vec)
            .collect();
        let in_order = (0_u32..)
            .zip(&columns)
            .all(|(index, column)| column[0].column == index);
        if usize::try_from(geometry.columns) != Ok(columns.len()) || !in_order {
            return Err(malformed(STRUCTURE, "a column has no partition"));
        }
        for column in &columns {
            let mut end = 0_u64;
            for extent in column {
                if extent.offset != end || extent.length == 0 {
                    return Err(malformed(
                        STRUCTURE,
                        "its partitions overlap or leave a gap",
                    ));
                }
                end = end
                    .checked_add(extent.length)
                    .ok_or(malformed(STRUCTURE, "its size does not fit 64 bits"))?;
            }
            if end < needed {
                return Err(malformed(STRUCTURE, "it is shorter than its volume"));
            }
        }
        Ok(columns)
    }
}

impl PublicRegion {
    fn place(self, start: u64, length: u64) -> Result<Place> {
        if start
            .checked_add(length)
            .is_none_or(|end| end > self.length)
        {
            return Err(malformed(Structure::Partition, "it is not on its disk"));
        }
        // `PrivateHeader` checked that the region is on the disk.
        Ok(Place {
            member: self.member,
            offset: self.start + start,
        })
    }
}

/// Makes the segments of a volume. A new segment starts where one of the columns
/// continues on another partition.
fn segments(
    columns: &[&[Extent]],
    copies: usize,
    geometry: Geometry,
    length: u64,
    needed: u64,
) -> Result<Vec<Segment>> {
    let mut starts: Vec<u64> = columns
        .iter()
        .flat_map(|column| column.iter().map(|extent| extent.offset))
        .filter(|&offset| offset < needed)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    if starts.len().saturating_mul(columns.len()) > MAX_PLACES {
        return Err(LdmError::Layout("it has too many partitions"));
    }
    if starts.iter().any(|start| start % geometry.chunk != 0) {
        return Err(LdmError::Layout("a partition starts inside a chunk"));
    }
    // No start is after the last stripe, so its product is not above `length`.
    let in_volume = |start: u64| start * geometry.data_columns();
    Ok(starts
        .iter()
        .enumerate()
        .map(|(index, &start)| {
            let end = starts
                .get(index + 1)
                .map_or(length, |&next| in_volume(next));
            let places = places(columns, copies, geometry, start);
            Segment {
                start: in_volume(start),
                length: end - in_volume(start),
                mapping: mapping(places, copies, geometry, start / geometry.chunk),
            }
        })
        .collect())
}

/// Returns the places of the columns at an offset. A column with old content has no
/// place if the database has enough current columns, also if their disks are missing:
/// old content must not replace the lost content without a sign.
fn places(
    columns: &[&[Extent]],
    copies: usize,
    geometry: Geometry,
    offset: u64,
) -> Vec<Option<Place>> {
    let mut found: Vec<(Option<Place>, bool)> = columns
        .iter()
        .map(|column| {
            // The first extent starts at 0, so there is always one before `offset`.
            let after = column.partition_point(|extent| extent.offset <= offset);
            let extent = column[after - 1];
            let place = extent.place.map(|place| Place {
                offset: place.offset + (offset - extent.offset),
                ..place
            });
            (place, extent.stale)
        })
        .collect();
    // The columns that replace each other, and how many of them a read needs.
    let (redundant, least) = if geometry.layout == layout::RAID {
        (columns.len(), columns.len() - 1)
    } else {
        (copies, 1)
    };
    for set in found.chunks_mut(redundant) {
        if set.iter().filter(|(_, stale)| !stale).count() >= least {
            for (place, _) in set.iter_mut().filter(|(_, stale)| *stale) {
                *place = None;
            }
        }
    }
    found.into_iter().map(|(place, _)| place).collect()
}

fn mapping(
    columns: Vec<Option<Place>>,
    copies: usize,
    geometry: Geometry,
    first_stripe: u64,
) -> Mapping {
    let chunk = geometry.chunk;
    match (geometry.layout, copies) {
        (layout::RAID, _) => Mapping::Parity {
            chunk,
            layout: ParityLayout::LeftSymmetric,
            first_stripe,
            columns,
        },
        (layout::STRIPED, 1) => Mapping::Striped { chunk, columns },
        (layout::STRIPED, _) => Mapping::StripedCopies {
            chunk,
            copies,
            columns,
        },
        (_, 1) => Mapping::Linear(columns[0]),
        _ => Mapping::Mirrored(columns),
    }
}
