//! The volume group that the metadata text describes.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::block_map::{ParityLayout, SecondParity, Syndrome};
use fsmnt_parser_core::memory::{OutOfMemory, try_collect, try_push, try_to_string};

use crate::error::{LvmError, Result, TextError, TextFault};
use crate::map::UnsupportedReason;
use crate::text::{self, Section, Value};
use crate::uuid::Uuid;

/// The unit of the sizes in the text.
const SECTOR: u64 = 512;

/// A volume group, as the text of one member describes it.
#[derive(Clone, Debug)]
pub struct VolumeGroup {
    pub(crate) name: String,
    pub(crate) uuid: Uuid,
    pub(crate) sequence: u64,
    /// The bytes of one extent. Never zero.
    pub(crate) extent_size: u64,
    pub(crate) physical_volumes: Vec<PhysicalVolume>,
    pub(crate) logical_volumes: Vec<LogicalVolume>,
}

/// A physical volume of a [`VolumeGroup`].
#[derive(Clone, Debug)]
pub struct PhysicalVolume {
    name: String,
    pub(crate) uuid: Uuid,
    /// The first extent, in bytes from the start of the member.
    pub(crate) data_start: u64,
    /// The bytes of all extents. `data_start + data_size` fits an `i64`.
    pub(crate) data_size: u64,
    size: Option<u64>,
    device: Option<String>,
    pub(crate) missing: bool,
}

/// A logical volume of a [`VolumeGroup`].
#[derive(Clone, Debug)]
pub struct LogicalVolume {
    pub(crate) name: String,
    pub(crate) uuid: Uuid,
    pub(crate) visible: bool,
    level: String,
    /// The length in bytes. It fits an `i64`.
    pub(crate) size: u64,
    /// The segments in order, without a gap.
    pub(crate) segments: Vec<Segment>,
    /// Another image supplies the bytes of this one at the moment.
    pub(crate) rebuild: bool,
    /// Why nobody can read the volume, whatever its segments are.
    pub(crate) fault: Option<UnsupportedReason>,
}

/// A part of a logical volume. The values are in bytes.
#[derive(Clone, Debug)]
pub(crate) struct Segment {
    pub(crate) start: u64,
    pub(crate) length: u64,
    pub(crate) kind: Kind,
}

/// What is in a segment.
#[derive(Clone, Debug)]
pub(crate) enum Kind {
    Zero,
    Error,
    /// One area or more, with chunks that go round.
    Striped {
        chunk: u64,
        areas: Vec<Area>,
    },
    /// The old mirror. The first area always has all the bytes.
    Mirror {
        areas: Vec<Area>,
        moving: bool,
    },
    Raid {
        layout: Layout,
        chunk: u64,
        images: Vec<Image>,
    },
    Unsupported(UnsupportedReason),
}

/// The start of a piece that a segment uses.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Area {
    pub(crate) target: Target,
    /// The offset in the target, in bytes.
    pub(crate) offset: u64,
}

/// An index in the lists of the group.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Target {
    Physical(usize),
    Logical(usize),
}

/// An image of a RAID, as indexes of logical volumes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Image {
    pub(crate) data: usize,
    pub(crate) superblock: Option<usize>,
}

/// How the columns of a segment work together.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Layout {
    Stripes,
    Mirror,
    Copies(usize),
    Parity(ParityLayout),
    DoubleParity {
        layout: ParityLayout,
        second: SecondParity,
        syndrome: Syndrome,
        /// What the rotation of the kernel is ahead of `layout`.
        ahead: u64,
    },
}

impl VolumeGroup {
    /// Returns the name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the identifier.
    #[must_use]
    pub const fn uuid(&self) -> Uuid {
        self.uuid
    }

    /// Returns the number of changes of the metadata. The text with the largest
    /// one is the newest.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the bytes of one extent.
    #[must_use]
    pub const fn extent_size(&self) -> u64 {
        self.extent_size
    }

    /// Returns all physical volumes, also those whose disk is not there.
    #[must_use]
    pub fn physical_volumes(&self) -> &[PhysicalVolume] {
        &self.physical_volumes
    }

    /// Returns all logical volumes, also the hidden ones that are parts of others.
    #[must_use]
    pub fn logical_volumes(&self) -> &[LogicalVolume] {
        &self.logical_volumes
    }
}

impl PhysicalVolume {
    /// Returns the name in the metadata, such as `pv0`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the identifier.
    #[must_use]
    pub const fn uuid(&self) -> Uuid {
        self.uuid
    }

    /// Returns the size of the device in bytes, if the text has it.
    #[must_use]
    pub const fn size(&self) -> Option<u64> {
        self.size
    }

    /// Returns the path that the device had on the last computer.
    #[must_use]
    pub fn device(&self) -> Option<&str> {
        self.device.as_deref()
    }

    /// Returns whether LVM changed the group while this volume was away. Its images
    /// of a RAID are then out of date.
    #[must_use]
    pub const fn is_missing(&self) -> bool {
        self.missing
    }
}

impl LogicalVolume {
    /// Returns the name without the one of the group.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the identifier.
    #[must_use]
    pub const fn uuid(&self) -> Uuid {
        self.uuid
    }

    /// Returns the length in bytes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Returns the LVM type of the first segment, such as `linear` or `raid5_ls`.
    #[must_use]
    pub fn level(&self) -> &str {
        &self.level
    }

    /// Returns `false` for a part of another volume, such as the image of a RAID.
    #[must_use]
    pub const fn is_visible(&self) -> bool {
        self.visible
    }
}

fn field(name: &'static str) -> LvmError {
    fault(TextFault::Field(name))
}

fn fault(fault: TextFault) -> LvmError {
    LvmError::Text(TextError { line: 0, fault })
}

/// Returns whether LVM accepts the name of a group or a volume.
fn valid_name(name: &str) -> bool {
    let valid = |byte: u8| byte.is_ascii_alphanumeric() || b"+_.-".contains(&byte);
    !matches!(name, "" | "." | "..") && name.bytes().all(valid)
}

fn has_flag(section: &Section<'_>, flag: &str) -> bool {
    ["status", "flags"].iter().any(|name| {
        let values = section.list(name).unwrap_or_default();
        let is_flag = |value: &Value<'_>| matches!(value, Value::Text(text) if text == flag);
        values.iter().any(is_flag)
    })
}

fn uuid(section: &Section<'_>) -> Result<Uuid> {
    let id = section.text("id").and_then(Uuid::parse);
    id.ok_or_else(|| field("id"))
}

/// Multiplies, and refuses a result that does not fit an `i64`. So the sum of two
/// results fits a `u64`.
fn bounded(count: u64, size: u64) -> Option<u64> {
    let bytes = count.checked_mul(size)?;
    (bytes <= i64::MAX.cast_unsigned()).then_some(bytes)
}

/// Parses the text of a metadata area.
pub(crate) fn parse(bytes: &[u8]) -> Result<VolumeGroup> {
    let root = text::parse(bytes)?;
    let no_group = || fault(TextFault::NoGroup);
    let contents = root.text("contents");
    if contents != Some("Text Format Volume Group") || root.number("version") != Some(1) {
        return Err(no_group());
    }
    let (name, group) = root.sections().next().ok_or_else(no_group)?;
    if !valid_name(name) {
        return Err(no_group());
    }
    let extent_size = group
        .number("extent_size")
        .and_then(|sectors| bounded(sectors, SECTOR))
        .filter(|&size| size != 0)
        .ok_or_else(|| field("extent_size"))?;

    let sections = |name| group.section(name).into_iter().flat_map(Section::sections);
    let mut physical_volumes = Vec::new();
    for (name, section) in sections("physical_volumes") {
        let volume = physical_volume(name, section, extent_size)?;
        try_push(&mut physical_volumes, volume)?;
    }
    let names = Names {
        physical: Indexes::new(sections("physical_volumes").map(|(name, _)| name))?,
        logical: Indexes::new(sections("logical_volumes").map(|(name, _)| name))?,
        extent_size,
    };
    let mut logical_volumes = Vec::new();
    for (name, section) in sections("logical_volumes") {
        let volume = names.logical_volume(name, section)?;
        try_push(&mut logical_volumes, volume)?;
    }
    for (name, section) in sections("logical_volumes") {
        names.mark_snapshot(name, section, &mut logical_volumes);
    }
    Ok(VolumeGroup {
        name: try_to_string(name)?,
        uuid: uuid(group)?,
        sequence: group.number("seqno").ok_or_else(|| field("seqno"))?,
        extent_size,
        physical_volumes,
        logical_volumes,
    })
}

fn physical_volume(name: &str, section: &Section<'_>, extent_size: u64) -> Result<PhysicalVolume> {
    let sectors = |name| {
        let number = section.number(name);
        number.and_then(|sectors| bounded(sectors, SECTOR))
    };
    let data_start = sectors("pe_start").ok_or_else(|| field("pe_start"))?;
    let data_size = section
        .number("pe_count")
        .and_then(|count| bounded(count, extent_size))
        .filter(|size| size + data_start <= i64::MAX.cast_unsigned())
        .ok_or_else(|| field("pe_count"))?;
    Ok(PhysicalVolume {
        name: try_to_string(name)?,
        uuid: uuid(section)?,
        data_start,
        data_size,
        size: sectors("dev_size"),
        device: section.text("device").map(try_to_string).transpose()?,
        missing: has_flag(section, "MISSING"),
    })
}

/// The place of each name in a list. If a name is there more than one time, the
/// last one wins.
struct Indexes<'a>(Vec<(&'a str, usize)>);

impl<'a> Indexes<'a> {
    fn new(names: impl Iterator<Item = &'a str>) -> Result<Self, OutOfMemory> {
        let mut indexes = try_collect(names.zip(0..))?;
        indexes.sort_unstable();
        Ok(Self(indexes))
    }

    fn get(&self, name: &str) -> Option<usize> {
        let after = self.0.partition_point(|entry| entry.0 <= name);
        let (found, index) = *self.0.get(after.checked_sub(1)?)?;
        (found == name).then_some(index)
    }
}

/// Finds the volumes that a segment names.
struct Names<'a> {
    physical: Indexes<'a>,
    logical: Indexes<'a>,
    extent_size: u64,
}

impl Names<'_> {
    /// Reads a volume. Damage to its segments does not harm the other volumes.
    fn logical_volume(&self, name: &str, section: &Section<'_>) -> Result<LogicalVolume> {
        if !valid_name(name) {
            return Err(field("logical_volumes"));
        }
        let mut segments = Vec::new();
        let mut level = None;
        let mut fault = None;
        for (_, section) in section.sections() {
            if let Some((segment, name)) = self.segment(section)? {
                if segment.start == 0 {
                    level = Some(try_to_string(name)?);
                }
                try_push(&mut segments, segment)?;
            } else {
                fault = Some(UnsupportedReason::Damaged);
            }
        }
        segments.sort_unstable_by_key(|segment| segment.start);
        let mut size = 0;
        for segment in &segments {
            // Both values fit an `i64`, so the sum fits.
            if segment.start != size {
                fault = Some(UnsupportedReason::Damaged);
            }
            size = segment.start + segment.length;
        }
        if size == 0 || size > i64::MAX.cast_unsigned() {
            fault = Some(UnsupportedReason::Damaged);
        }
        let reshape = ["RESHAPE", "RESHAPE_DATA_OFFSET", "RESHAPE_DELTA_DISKS_PLUS"]
            .iter()
            .chain(&["RESHAPE_DELTA_DISKS_MINUS", "REMOVE_AFTER_RESHAPE"]);
        if reshape.into_iter().any(|flag| has_flag(section, flag)) {
            fault = fault.or(Some(UnsupportedReason::Reshape));
        }
        Ok(LogicalVolume {
            name: try_to_string(name)?,
            uuid: uuid(section)?,
            visible: has_flag(section, "VISIBLE"),
            level: level.unwrap_or_default(),
            size,
            segments,
            rebuild: has_flag(section, "REBUILD"),
            fault,
        })
    }

    /// Reads a segment and the name of its type. `None` if it is damaged.
    fn segment<'s>(&self, section: &'s Section<'_>) -> Result<Option<(Segment, &'s str)>> {
        // A flag for other versions of LVM can come after the type.
        let full_type = section.text("type").unwrap_or("striped");
        let (name, flags) = full_type.split_once('+').unwrap_or((full_type, ""));
        let extents = |name| bounded(section.number(name)?, self.extent_size);
        let length = extents("extent_count").filter(|&length| length != 0);
        let (Some(start), Some(length)) = (extents("start_extent"), length) else {
            return Ok(None);
        };
        let Some((kind, level)) = self.kind(section, name, flags)? else {
            return Ok(None);
        };
        let segment = Segment {
            start,
            length,
            kind,
        };
        Ok(Some((segment, level)))
    }

    /// Reads what is in a segment of the type `name`, and returns it with the name
    /// that a person knows.
    fn kind<'s>(
        &self,
        section: &Section<'_>,
        name: &'s str,
        flags: &str,
    ) -> Result<Option<(Kind, &'s str)>> {
        let chunk = || bounded(section.number("stripe_size")?, SECTOR).filter(|&size| size != 0);
        let kind = match name {
            "striped" | "linear" => {
                let Some(areas) = self.areas(section, "stripes", "stripe_count")? else {
                    return Ok(None);
                };
                if areas.len() == 1 {
                    return Ok(Some((Kind::Striped { chunk: 1, areas }, "linear")));
                }
                chunk().map(|chunk| Kind::Striped { chunk, areas })
            }
            "mirror" => {
                let moving = section.value("extents_moved").is_some();
                let areas = self.areas(section, "mirrors", "mirror_count")?;
                areas.map(|areas| Kind::Mirror { areas, moving })
            }
            "zero" => Some(Kind::Zero),
            "error" => Some(Kind::Error),
            _ => match raid_layout(name, section) {
                Some(_)
                    if section.value("reshape_count").is_some()
                        || section.value("data_offset").is_some()
                        || flags.contains("RESHAPE") =>
                {
                    Some(Kind::Unsupported(UnsupportedReason::Reshape))
                }
                Some(layout) => {
                    let chunk = if matches!(layout, Layout::Mirror) {
                        Some(1)
                    } else {
                        chunk()
                    };
                    let images = self.images(section, name)?;
                    chunk.zip(images).map(|(chunk, images)| Kind::Raid {
                        layout,
                        chunk,
                        images,
                    })
                }
                None => Some(Kind::Unsupported(UnsupportedReason::of_type(name))),
            },
        };
        Ok(kind.map(|kind| (kind, name)))
    }

    /// Reads a list of names and extents. `None` if it is damaged.
    fn areas(&self, section: &Section<'_>, name: &str, count: &str) -> Result<Option<Vec<Area>>> {
        let pairs = section.list(name).unwrap_or_default();
        let (pairs, rest) = pairs.as_chunks::<2>();
        let count = section.number(count).map(usize::try_from);
        if pairs.is_empty() || !rest.is_empty() || count != Some(Ok(pairs.len())) {
            return Ok(None);
        }
        let mut areas = Vec::new();
        for pair in pairs {
            let Some(area) = self.area(pair) else {
                return Ok(None);
            };
            try_push(&mut areas, area)?;
        }
        Ok(Some(areas))
    }

    fn area(&self, pair: &[Value<'_>; 2]) -> Option<Area> {
        let [Value::Text(name), Value::Number(extent)] = pair else {
            return None;
        };
        let physical = self.physical.get(name).map(Target::Physical);
        let logical = || self.logical.get(name).map(Target::Logical);
        Some(Area {
            target: physical.or_else(logical)?,
            offset: bounded(u64::try_from(*extent).ok()?, self.extent_size)?,
        })
    }

    /// Reads the images of a RAID. The volume with the superblock comes before the
    /// one with the data. `None` if the list is damaged.
    fn images(&self, section: &Section<'_>, level: &str) -> Result<Option<Vec<Image>>> {
        // LVM writes `raid0_lvs`, but it takes `raids` from older versions.
        let values = section.list("raid0_lvs").filter(|_| level == "raid0");
        let values = values.or_else(|| section.list("raids")).unwrap_or_default();
        let mut images = Vec::new();
        let mut superblock = None;
        for value in values {
            let Value::Text(name) = value else {
                return Ok(None);
            };
            let Some(index) = self.logical.get(name) else {
                return Ok(None);
            };
            if superblock.is_none() && name.contains("_rmeta_") {
                superblock = Some(index);
            } else {
                let image = Image {
                    data: index,
                    superblock: superblock.take(),
                };
                try_push(&mut images, image)?;
            }
        }
        let count = section.number("device_count");
        let count = count.or_else(|| section.number("stripe_count"));
        let is_complete = count.map(usize::try_from) == Some(Ok(images.len()));
        // Without images there is no RAID, also if the list is not there.
        let is_valid = superblock.is_none() && is_complete && !images.is_empty();
        Ok(is_valid.then_some(images))
    }

    /// A snapshot is a volume `snapshotN` that names the origin and the store. A
    /// person sees the store under its own name, but LVM writes it as hidden. The
    /// store holds only changed chunks, so nobody can read it as a volume.
    fn mark_snapshot(&self, name: &str, section: &Section<'_>, volumes: &mut [LogicalVolume]) {
        let mut segments = section.sections().map(|(_, segment)| segment);
        let Some(segment) = segments.find(|segment| segment.text("type") == Some("snapshot"))
        else {
            return;
        };
        let merging = segment.value("merging_store").is_some();
        let store = if merging {
            "merging_store"
        } else {
            "cow_store"
        };
        let index = |name: Option<&str>| self.logical.get(name?);
        if let Some(store) = index(segment.text(store)) {
            volumes[store].fault = Some(UnsupportedReason::Snapshot);
            volumes[store].visible = true;
        }
        if let Some(pair) = index(Some(name)) {
            volumes[pair].visible = false;
        }
        if let Some(origin) = index(segment.text("origin")).filter(|_| merging) {
            volumes[origin].fault = Some(UnsupportedReason::SnapshotMerge);
        }
    }
}

/// Returns the layout of a RAID type. `None` if it is not one.
///
/// The names and the layouts are those of the kernel target `dm-raid`.
fn raid_layout(name: &str, section: &Section<'_>) -> Option<Layout> {
    use ParityLayout::{
        First, Last, LeftAsymmetric, LeftSymmetric, RightAsymmetric, RightSymmetric,
    };
    let rotating = |layout, second, ahead| Layout::DoubleParity {
        layout,
        second,
        syndrome: Syndrome::ByColumn,
        ahead,
    };
    let last_column = |layout| Layout::DoubleParity {
        layout,
        second: SecondParity::LastColumn,
        syndrome: Syndrome::AfterQ,
        ahead: 0,
    };
    Some(match name {
        "raid0" | "raid0_meta" => Layout::Stripes,
        "raid1" => Layout::Mirror,
        "raid10" | "raid10_near" => {
            let copies = section.number("data_copies").unwrap_or(0).max(2);
            Layout::Copies(usize::try_from(copies).ok()?)
        }
        "raid4" => Layout::Parity(First),
        "raid5" | "raid5_ls" => Layout::Parity(LeftSymmetric),
        "raid5_la" => Layout::Parity(LeftAsymmetric),
        "raid5_rs" => Layout::Parity(RightSymmetric),
        "raid5_ra" => Layout::Parity(RightAsymmetric),
        "raid5_n" => Layout::Parity(Last),
        "raid6" | "raid6_zr" => rotating(RightAsymmetric, SecondParity::AfterP, 0),
        // Its first stripe is the second one of the left asymmetric layout.
        "raid6_nr" => rotating(LeftAsymmetric, SecondParity::AfterP, 1),
        "raid6_nc" => rotating(LeftSymmetric, SecondParity::BeforeP, 0),
        "raid6_ls_6" => last_column(LeftSymmetric),
        "raid6_la_6" => last_column(LeftAsymmetric),
        "raid6_rs_6" => last_column(RightSymmetric),
        "raid6_ra_6" => last_column(RightAsymmetric),
        "raid6_n_6" => last_column(Last),
        _ => return None,
    })
}
