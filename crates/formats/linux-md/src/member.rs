//! One member of an array, and the search for its superblock.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::io::{Read, Seek, SeekFrom};

use crate::{MdError, Result};

mod v0;
mod v1;

/// The sector of md. It does not depend on the disk.
pub(crate) const SECTOR: u64 = 512;
/// The bytes that hold a superblock of any format.
const SUPERBLOCK: usize = 4096;
/// The first word of a superblock of any format.
const MAGIC: u32 = 0xa92b_4efc;

/// The format of a superblock, which also tells its position.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum Version {
    /// The old format, in the last 128 KiB.
    V0_90,
    /// The new format, in the last 12 KiB.
    V1_0,
    /// The new format, at the start.
    V1_1,
    /// The new format, 4 KiB after the start.
    V1_2,
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::V0_90 => "0.90",
            Self::V1_0 => "1.0",
            Self::V1_1 => "1.1",
            Self::V1_2 => "1.2",
        })
    }
}

/// How an array puts its members together.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum Level {
    /// The members follow one another.
    Linear,
    /// Chunks go round the members.
    Raid0,
    /// Each member has all data.
    Raid1,
    /// One member has the parity.
    Raid4,
    /// The parity goes round the members.
    Raid5,
    /// Two parities in each stripe.
    Raid6,
    /// Each chunk is on more than one member.
    Raid10,
    /// Another level, with the number that md gives to it.
    Other(i32),
}

impl Level {
    /// Returns the number that md gives to the level.
    #[must_use]
    pub const fn number(self) -> i32 {
        match self {
            Self::Linear => -1,
            Self::Raid0 => 0,
            Self::Raid1 => 1,
            Self::Raid4 => 4,
            Self::Raid5 => 5,
            Self::Raid6 => 6,
            Self::Raid10 => 10,
            Self::Other(number) => number,
        }
    }

    const fn from_word(word: u32) -> Self {
        match word.cast_signed() {
            -1 => Self::Linear,
            0 => Self::Raid0,
            1 => Self::Raid1,
            4 => Self::Raid4,
            5 => Self::Raid5,
            6 => Self::Raid6,
            10 => Self::Raid10,
            number => Self::Other(number),
        }
    }

    /// Returns whether the size of a member is the same for all of them.
    pub(crate) const fn has_one_size(self) -> bool {
        !matches!(self, Self::Linear | Self::Raid0)
    }
}

impl fmt::Display for Level {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Linear => f.write_str("linear"),
            Self::Other(number) => write!(f, "level {number}"),
            _ => write!(f, "raid{}", self.number()),
        }
    }
}

/// What a member does in its array.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Role {
    /// The member has the data of this slot.
    Active(u32),
    /// The member gets the data of this slot, but does not have all of it yet.
    Recovering(u32),
    /// The member waits until another one fails.
    Spare,
    /// The array does not use the member any more.
    Faulty,
    /// The member holds the write journal of a RAID with parity.
    Journal,
}

/// A disk or a partition that belongs to an md array.
///
/// The fields of the array are those that this member records. A member that
/// left the array has old values.
#[derive(Clone, Debug)]
pub struct Member {
    version: Version,
    group: [u8; 16],
    name: String,
    level: Level,
    layout: Layout,
    raid_disks: u32,
    /// The sectors of one chunk.
    chunk: u64,
    /// The sectors that the array uses on each member, except for linear and
    /// RAID 0.
    component: u64,
    /// The sectors before the data, and the sectors of the data.
    data_offset: u64,
    data_size: u64,
    /// The index of this member in `roles`.
    number: usize,
    role: Role,
    /// The roles of all devices that the array knows.
    roles: Vec<Role>,
    /// The feature bits of the format 1. The format 0.90 has none.
    features: u32,
    reshaping: bool,
    device: Option<[u8; 16]>,
    events: u64,
    created: u64,
    updated: u64,
    /// The sectors that are in sync. `None`: all.
    synced: Option<u64>,
}

/// The layout word, and whether the array records one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Layout {
    pub(crate) word: u32,
    pub(crate) recorded: bool,
}

/// A possible superblock, and where it was.
struct Candidate<'a> {
    bytes: &'a [u8; SUPERBLOCK],
    /// The first sector of the superblock.
    start: u64,
    /// The sectors of the member.
    sectors: u64,
}

impl Candidate<'_> {
    const fn field(&self, field: &'static str) -> MdError {
        MdError::Field {
            offset: self.start * SECTOR,
            field,
        }
    }

    const fn checksum(&self, stored: u32, actual: u32) -> MdError {
        MdError::Checksum {
            offset: self.start * SECTOR,
            stored,
            actual,
        }
    }
}

impl Member {
    /// Looks for an md superblock on a disk or a partition.
    ///
    /// `length` is the length of the disk or partition in bytes, and
    /// `sector_size` is the logical sector of the disk. If there is more than
    /// one valid superblock, the one of the newest array counts, as in `mdadm`.
    ///
    /// Returns `None` if there is no superblock, or if the disk belongs to a
    /// DDF or Intel container.
    ///
    /// # Errors
    ///
    /// Returns an error if the only superblock is damaged, or if a read fails.
    pub fn read<R: Read + Seek>(
        reader: &mut R,
        length: u64,
        sector_size: u32,
    ) -> Result<Option<Self>> {
        if !(512..=65536).contains(&sector_size) || !sector_size.is_power_of_two() {
            return Err(MdError::SectorSize(sector_size));
        }
        if in_container(reader, length, u64::from(sector_size))? {
            return Ok(None);
        }
        let sectors = length / SECTOR;
        let places = [
            (Version::V1_2, Some(8)),
            (Version::V1_1, Some(0)),
            (Version::V1_0, sectors.checked_sub(16).map(|end| end & !7)),
            (Version::V0_90, (sectors & !127).checked_sub(128)),
        ];
        let mut bytes = [0; SUPERBLOCK];
        let mut newest: Option<Self> = None;
        let mut damage = None;
        for (version, start) in places {
            let Some(start) = start.filter(|start| start + 8 <= sectors) else {
                continue;
            };
            read_at(reader, start * SECTOR, &mut bytes)?;
            let candidate = Candidate {
                bytes: &bytes,
                start,
                sectors,
            };
            let member = match version {
                Version::V0_90 => v0::parse(&candidate),
                _ => v1::parse(&candidate, version),
            };
            match member {
                Ok(Some(member)) => {
                    if newest
                        .as_ref()
                        .is_none_or(|best| member.created > best.created)
                    {
                        newest = Some(member);
                    }
                }
                Ok(None) => {}
                Err(error) => damage = damage.or(Some(error)),
            }
        }
        match (newest, damage) {
            (None, Some(error)) => Err(error),
            (newest, _) => Ok(newest),
        }
    }

    /// Returns the identifier of the array. Members with the same value belong
    /// together. Its hexadecimal form is the one that `mdadm` prints.
    #[must_use]
    pub const fn group(&self) -> [u8; 16] {
        self.group
    }

    /// Returns the format of the superblock.
    #[must_use]
    pub const fn version(&self) -> Version {
        self.version
    }

    /// Returns the name of the array, such as `host:0`. The format 0.90 has no
    /// name, and the result is then empty.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the level of the array.
    #[must_use]
    pub const fn level(&self) -> Level {
        self.level
    }

    /// Returns the number of slots of the array. Spare members do not count.
    #[must_use]
    pub const fn raid_disks(&self) -> u32 {
        self.raid_disks
    }

    /// Returns the length of one chunk in bytes. It is 0 if the level has no
    /// chunks.
    #[must_use]
    pub const fn chunk_size(&self) -> u64 {
        self.chunk * SECTOR
    }

    /// Returns the bytes that the array uses on this member.
    #[must_use]
    pub const fn used_size(&self) -> u64 {
        if self.level.has_one_size() {
            self.component * SECTOR
        } else {
            self.data_size * SECTOR
        }
    }

    /// Returns the offset of the data on this member, in bytes.
    #[must_use]
    pub const fn data_offset(&self) -> u64 {
        self.data_offset * SECTOR
    }

    /// Returns what this member does, as far as it knows. Another member can
    /// have newer metadata that says something else.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Returns whether this member replaces one that still works.
    #[must_use]
    pub const fn is_replacement(&self) -> bool {
        self.features & v1::REPLACEMENT != 0
    }

    /// Returns whether the array is in the middle of a change of its geometry.
    #[must_use]
    pub const fn is_reshaping(&self) -> bool {
        self.reshaping
    }

    /// Returns whether the member records blocks that have no valid data. The
    /// map of a volume does not leave them out.
    #[must_use]
    pub const fn has_bad_blocks(&self) -> bool {
        self.features & v1::BAD_BLOCKS != 0
    }

    /// Returns whether the array has a write journal. If the array did not
    /// stop cleanly, the newest data can be in the journal only.
    #[must_use]
    pub const fn has_journal(&self) -> bool {
        self.features & v1::JOURNAL != 0
    }

    /// Returns the number of bytes at the start of each member that are in
    /// sync. `None` means all. After this point, a copy or a parity can be old.
    #[must_use]
    pub const fn synced(&self) -> Option<u64> {
        match self.synced {
            Some(sectors) => Some(sectors.saturating_mul(SECTOR)),
            None => None,
        }
    }

    /// Returns the identifier of this member. The format 0.90 has none.
    #[must_use]
    pub const fn device_id(&self) -> Option<[u8; 16]> {
        self.device
    }

    /// Returns the event counter. The member with the largest one has the
    /// newest metadata.
    #[must_use]
    pub const fn events(&self) -> u64 {
        self.events
    }

    /// Returns when the array was made, in seconds after 1970.
    #[must_use]
    pub const fn created(&self) -> u64 {
        self.created
    }

    /// Returns when the metadata last changed, in seconds after 1970.
    #[must_use]
    pub const fn updated(&self) -> u64 {
        self.updated
    }

    pub(crate) const fn layout(&self) -> Layout {
        self.layout
    }

    pub(crate) const fn chunk_sectors(&self) -> u64 {
        self.chunk
    }

    pub(crate) const fn component_sectors(&self) -> u64 {
        self.component
    }

    pub(crate) const fn data_sectors(&self) -> u64 {
        self.data_size
    }

    pub(crate) const fn unknown_features(&self) -> u32 {
        self.features & !v1::KNOWN_FEATURES
    }

    /// Returns whether the member can have the newest metadata. The counter of
    /// a spare says nothing.
    pub(crate) const fn is_in_use(&self) -> bool {
        !matches!(self.role, Role::Spare | Role::Faulty)
    }

    /// Returns the slot whose data this member has, if the member with the
    /// newest metadata agrees.
    pub(crate) fn slot(&self, newest: &Self) -> Option<u32> {
        let Role::Active(slot) = self.role else {
            return None;
        };
        // The kernel accepts a difference of one: the computer can stop
        // between the updates of two members.
        let is_fresh = self.events.saturating_add(1) >= newest.events;
        let is_same_array = (self.version == Version::V0_90) == (newest.version == Version::V0_90)
            && self.level == newest.level
            && self.layout == newest.layout
            && self.chunk == newest.chunk
            && self.raid_disks == newest.raid_disks;
        let is_large_enough = !newest.level.has_one_size() || self.data_size >= newest.component;
        let is_known = newest.roles.get(self.number) == Some(&Role::Active(slot));
        (is_fresh && is_same_array && is_large_enough && is_known && slot < newest.raid_disks)
            .then_some(slot)
    }
}

fn read_at<R: Read + Seek>(reader: &mut R, offset: u64, bytes: &mut [u8]) -> Result<()> {
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(bytes)?;
    Ok(())
}

/// Returns whether the disk belongs to a container of a firmware RAID. An md
/// superblock on such a disk is old, or is inside a volume of the container.
fn in_container<R: Read + Seek>(reader: &mut R, length: u64, sector_size: u64) -> Result<bool> {
    const DDF_MAGIC: [u8; 4] = [0xde, 0x11, 0xde, 0x11];
    const IMSM_MAGIC: &[u8] = b"Intel Raid ISM Cfg Sig. ";
    let sectors = length / sector_size;
    let mut sector = vec![0; usize::try_from(sector_size).unwrap_or(SUPERBLOCK)];
    // Some firmware puts the DDF anchor before a private area of 256 sectors.
    for (from_end, is_ddf) in [(1, true), (2, false), (257, true)] {
        let Some(start) = sectors.checked_sub(from_end) else {
            continue;
        };
        read_at(reader, start * sector_size, &mut sector)?;
        // The revision of a DDF header is text, such as `01.02.00`.
        let found = if is_ddf {
            sector.starts_with(&DDF_MAGIC) && sector[32] == b'0' && sector[34] == b'.'
        } else {
            sector.starts_with(IMSM_MAGIC)
        };
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Adds words as md does: the carry of 32 bits goes back in one time.
fn checksum(words: impl Iterator<Item = u32>) -> u32 {
    let sum: u64 = words.map(u64::from).sum();
    let halves = sum.to_le_bytes();
    let halves = halves.as_chunks::<4>().0.iter();
    halves.fold(0, |sum, half| sum.wrapping_add(u32::from_le_bytes(*half)))
}

fn has_magic(bytes: &[u8]) -> bool {
    le_u32(bytes, 0) == MAGIC
}
