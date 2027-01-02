//! One disk of a disk group.

use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::try_box_with;

use crate::contents::DatabaseRegion;
use crate::database::{Database, DatabaseState};
use crate::error::{LdmError, Result, Structure, malformed};
use crate::field::BLOCK;
use crate::private_header::{PrivateHeader, is_sector_size};
use crate::record::{Volume, layout};

/// A dynamic disk, with the copy of the database on it.
#[derive(Clone, Debug)]
pub struct Member {
    pub(crate) header: PrivateHeader,
    pub(crate) database: Database,
}

/// How a volume uses its disks.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum VolumeKind {
    /// One partition.
    Simple,
    /// Partitions one after the other.
    Spanned,
    /// Chunks that go round the disks (RAID 0).
    Striped,
    /// Copies of a simple or a spanned volume (RAID 1).
    Mirrored,
    /// Copies of a striped volume.
    MirroredStriped,
    /// Chunks with parity (RAID 5).
    Raid5,
}

/// A volume in the database of a disk.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct VolumeInfo<'a> {
    /// The name in the database, such as `Volume1`.
    pub name: &'a str,
    /// The GUID, in the order of its text.
    pub guid: [u8; 16],
    /// The kind, or `None` if the records do not describe a known one.
    pub kind: Option<VolumeKind>,
    /// The length in bytes.
    pub length: u64,
    /// The state, such as `ACTIVE`. The state `SYNC` means that the parity or the
    /// copies can be out of date.
    pub state: &'a str,
    /// The content as an MBR partition type, such as `0x07` for NTFS.
    pub partition_type: u8,
    /// The last drive letter, such as `E:`.
    pub drive_hint: Option<&'a str>,
}

/// A disk in the database of a group. It can be missing.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct DiskInfo<'a> {
    /// The name in the database, such as `Disk1`.
    pub name: &'a str,
    /// The GUID, in the order of its text.
    pub guid: [u8; 16],
    /// Whether Windows removed or detached the disk.
    pub detached: bool,
}

/// A range of a disk that belongs to a volume.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct PartitionInfo<'a> {
    /// The name in the database, such as `Disk1-01`.
    pub name: &'a str,
    /// The name of the volume.
    pub volume: &'a str,
    /// The offset from the start of the disk in bytes.
    pub offset: u64,
    /// The length in bytes.
    pub length: u64,
}

impl Member {
    /// Reads the LDM metadata of a whole disk.
    ///
    /// `length` is the length of the disk in bytes. Returns `None` if the partition
    /// table is not the one of a dynamic disk, or if an MBR disk with the partition
    /// type of LDM has no private header.
    ///
    /// # Errors
    ///
    /// Returns an error if a read fails, if the metadata is damaged or has an
    /// unknown version, or if there is no memory.
    pub fn read(
        source: &(impl ReadAt + ?Sized),
        length: u64,
        sector_size: u32,
    ) -> Result<Option<Self>> {
        if !is_sector_size(sector_size) {
            return Err(LdmError::SectorSize(sector_size));
        }
        let mut block = try_box_with(|| [0; BLOCK])?;
        let Some(header) = PrivateHeader::read(source, length, sector_size, &mut block)? else {
            return Ok(None);
        };
        let region = DatabaseRegion::read(source, &header, &mut block)?;
        let database = Database::read(source, region, &mut block)?;
        if database.group != header.group {
            return Err(malformed(
                Structure::Database,
                "it is not the database of the group of the disk",
            ));
        }
        Ok(Some(Self { header, database }))
    }

    /// Returns the GUID of the disk group, in the order of its text. Disks with the
    /// same value belong together.
    #[must_use]
    pub const fn group(&self) -> [u8; 16] {
        self.header.group
    }

    /// Returns the name of the disk group, such as `SERVER-Dg0`.
    #[must_use]
    pub fn group_name(&self) -> &str {
        &self.database.group_name
    }

    /// Returns the GUID of the disk, in the order of its text.
    #[must_use]
    pub const fn disk_guid(&self) -> [u8; 16] {
        self.header.disk
    }

    /// Returns the name of the disk, such as `Disk1`, or `None` if the database on
    /// the disk does not know the disk.
    #[must_use]
    pub fn disk_name(&self) -> Option<&str> {
        self.disks()
            .find(|disk| disk.guid == self.header.disk)
            .map(|disk| disk.name)
    }

    /// Returns the state of the database on the disk.
    #[must_use]
    pub const fn state(&self) -> DatabaseState {
        self.database.state
    }

    /// Returns the number of the last transaction. In a group, the disk with the
    /// highest number has the newest database.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.database.sequence
    }

    /// Returns the start of the region with the content, in bytes.
    #[must_use]
    pub const fn data_offset(&self) -> u64 {
        self.header.public_start
    }

    /// Returns the length of the region with the content, in bytes.
    #[must_use]
    pub const fn data_length(&self) -> u64 {
        self.header.public_length
    }

    /// Returns the disks of the group, also the ones that are missing.
    pub fn disks(&self) -> impl Iterator<Item = DiskInfo<'_>> {
        self.database.disks.iter().map(|disk| DiskInfo {
            name: &disk.name,
            guid: disk.guid,
            detached: disk.detached,
        })
    }

    /// Returns the volumes of the group, also the ones on other disks.
    pub fn volumes(&self) -> impl Iterator<Item = VolumeInfo<'_>> {
        self.database.volumes.iter().map(|volume| VolumeInfo {
            name: &volume.name,
            guid: volume.guid,
            kind: self.kind(volume),
            length: volume.length,
            state: &volume.state,
            partition_type: volume.partition_type,
            drive_hint: volume.hint.as_deref(),
        })
    }

    /// Returns the ranges of this disk that belong to volumes.
    pub fn partitions(&self) -> impl Iterator<Item = PartitionInfo<'_>> {
        let database = &self.database;
        let disk = database
            .disks
            .iter()
            .find(|disk| disk.guid == self.header.disk)
            .map(|disk| disk.id);
        database.volumes.iter().flat_map(move |volume| {
            database
                .components_of(volume.id)
                .iter()
                .flat_map(|component| database.partitions_of(component.id))
                .filter(move |partition| Some(partition.disk) == disk)
                .map(|partition| PartitionInfo {
                    name: &partition.name,
                    volume: &volume.name,
                    offset: self.header.public_start.saturating_add(partition.start),
                    length: partition.length,
                })
        })
    }

    fn kind(&self, volume: &Volume) -> Option<VolumeKind> {
        let components = self.database.components_of(volume.id);
        let first = components.first()?;
        if components.iter().any(|other| other.layout != first.layout) {
            return None;
        }
        match (first.layout, components.len(), first.partitions) {
            (layout::CONCATENATED, 1, 1) => Some(VolumeKind::Simple),
            (layout::CONCATENATED, 1, _) => Some(VolumeKind::Spanned),
            (layout::CONCATENATED, _, _) => Some(VolumeKind::Mirrored),
            (layout::STRIPED, 1, _) => Some(VolumeKind::Striped),
            (layout::STRIPED, _, _) => Some(VolumeKind::MirroredStriped),
            (layout::RAID, 1, _) => Some(VolumeKind::Raid5),
            _ => None,
        }
    }
}
