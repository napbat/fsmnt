//! The records of the database (`VBLK`).

use alloc::string::String;

use crate::error::{LdmError, Result, Structure, malformed};
use crate::field::{Fields, padded_text};
use crate::guid;

/// The length of the header of a record: status, flags, type and length.
const HEADER_LENGTH: usize = 8;

/// How a record takes part in the last change of the database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Status {
    Active,
    /// The change deletes the record.
    Old,
    /// The change adds the record.
    New,
}

/// A record with a header that is valid.
pub(crate) struct RawRecord<'a> {
    pub(crate) status: Status,
    flags: u8,
    structure: Structure,
    revision: u8,
    fields: &'a [u8],
}

#[derive(Clone, Debug)]
pub(crate) enum Record {
    Volume(Volume),
    Component(Component),
    Partition(Partition),
    Disk(Disk),
    DiskGroup(DiskGroup),
}

#[derive(Clone, Debug)]
pub(crate) struct Volume {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) raid: bool,
    pub(crate) state: String,
    pub(crate) components: u32,
    /// In bytes.
    pub(crate) length: u64,
    pub(crate) partition_type: u8,
    pub(crate) guid: [u8; 16],
    pub(crate) hint: Option<String>,
}

/// One copy of a volume.
#[derive(Clone, Debug)]
pub(crate) struct Component {
    pub(crate) id: u64,
    pub(crate) volume: u64,
    pub(crate) layout: u8,
    pub(crate) partitions: u32,
    /// Whether the partitions have content that is not current.
    pub(crate) stale: bool,
    /// Whether the component has a partition for a log.
    pub(crate) log: bool,
    /// The bytes of a chunk, and the number of columns.
    pub(crate) stripe: Option<(u64, u32)>,
}

/// The values of [`Component::layout`].
pub(crate) mod layout {
    pub(crate) const STRIPED: u8 = 1;
    pub(crate) const CONCATENATED: u8 = 2;
    pub(crate) const RAID: u8 = 3;
}

#[derive(Clone, Debug)]
pub(crate) struct Partition {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) component: u64,
    pub(crate) disk: u64,
    /// The offset in the public region of the disk, in bytes.
    pub(crate) start: u64,
    /// The offset in the column of the component, in bytes.
    pub(crate) column_offset: u64,
    pub(crate) length: u64,
    pub(crate) column: u32,
    /// Whether the content is not current.
    pub(crate) stale: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Disk {
    pub(crate) id: u64,
    pub(crate) name: String,
    pub(crate) guid: [u8; 16],
    /// Whether Windows removed or detached the disk.
    pub(crate) detached: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct DiskGroup {
    pub(crate) name: String,
    pub(crate) guid: [u8; 16],
}

impl<'a> RawRecord<'a> {
    /// Reads the header of a record. Returns `None` for a record that is blank, or
    /// that has a type without a meaning for the volumes.
    pub(crate) fn new(payload: &'a [u8]) -> Result<Option<Self>> {
        const STRUCTURE: Structure = Structure::Database;
        let mut header = Fields::new(payload, STRUCTURE);
        let status = u16::from_be_bytes(header.array()?);
        let flags = header.u8()?;
        let kind = header.u8()?;
        let length = header.u32()?;
        let structure = match kind & 0x0F {
            1 => Structure::Volume,
            2 => Structure::Component,
            3 => Structure::Partition,
            4 => Structure::Disk,
            5 => Structure::DiskGroup,
            _ => return Ok(None),
        };
        let status = match status {
            0 => Status::Active,
            1 => Status::Old,
            2 => Status::New,
            _ => return Err(malformed(structure, "the update status is not valid")),
        };
        let fields = usize::try_from(length)
            .ok()
            .and_then(|length| payload[HEADER_LENGTH..].get(..length))
            .ok_or(malformed(structure, "it is longer than its slots"))?;
        Ok(Some(Self {
            status,
            flags,
            structure,
            revision: kind >> 4,
            fields,
        }))
    }

    pub(crate) fn parse(&self) -> Result<Record> {
        let fields = Fields::new(self.fields, self.structure);
        match (self.structure, self.revision) {
            (Structure::Volume, 5) => self.volume(fields).map(Record::Volume),
            (Structure::Component, 3) => self.component(fields).map(Record::Component),
            (Structure::Partition, 3) => self.partition(fields).map(Record::Partition),
            (Structure::Disk, 3 | 4) => self.disk(fields).map(Record::Disk),
            (Structure::DiskGroup, 3 | 4) => self.disk_group(fields).map(Record::DiskGroup),
            (structure, revision) => Err(LdmError::Revision {
                structure,
                revision,
            }),
        }
    }

    const fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    fn volume(&self, mut fields: Fields<'_>) -> Result<Volume> {
        let id = fields.sized_u64()?;
        let name = fields.sized_text()?;
        let raid = fields.sized()? == b"raid5";
        // Whether Windows gives no drive letter to the volume.
        fields.sized()?;
        let state = padded_text(&fields.array::<14>()?)?;
        // The read policy, the number of the volume, and its flags.
        fields.skip(1)?;
        fields.sized()?;
        fields.skip(4)?;
        let components = fields.sized_u32()?;
        // Two numbers of transactions.
        fields.skip(16)?;
        let blocks = fields.sized_u64()?;
        let length = fields.bytes(blocks)?;
        fields.skip(4)?;
        let partition_type = fields.u8()?;
        let guid = fields.array()?;
        // Two identifiers and the size of a column.
        for flag in [0x08, 0x20, 0x80] {
            if self.has(flag) {
                fields.sized()?;
            }
        }
        let hint = self.has(0x02).then(|| fields.sized_text()).transpose()?;
        Ok(Volume {
            id,
            name,
            raid,
            state,
            components,
            length,
            partition_type,
            guid,
            hint,
        })
    }

    fn component(&self, mut fields: Fields<'_>) -> Result<Component> {
        /// The component needs recovery, had an I/O error, or is not ready.
        const STALE: u32 = 0x02 | 0x04 | 0x08;
        let id = fields.sized_u64()?;
        // The name, which no one sees.
        fields.sized()?;
        let active = fields.sized()? == b"ACTIVE";
        let layout = fields.u8()?;
        let flags = fields.u32()?;
        let partitions = fields.sized_u32()?;
        // Two numbers of transactions.
        fields.skip(16)?;
        let volume = fields.sized_u64()?;
        let log = fields.sized_u64()? != 0;
        let stripe = if self.has(0x10) {
            let blocks = fields.sized_u64()?;
            Some((fields.bytes(blocks)?, fields.sized_u32()?))
        } else {
            None
        };
        Ok(Component {
            id,
            volume,
            layout,
            partitions,
            stale: !active || flags & STALE != 0,
            log,
            stripe,
        })
    }

    fn partition(&self, mut fields: Fields<'_>) -> Result<Partition> {
        /// The partition needs recovery, or Windows detached it.
        const STALE: u32 = 0x08 | 0x10;
        let id = fields.sized_u64()?;
        let name = fields.sized_text()?;
        let flags = fields.u32()?;
        // The number of a transaction.
        fields.skip(8)?;
        let start = fields.u64()?;
        let column_offset = fields.u64()?;
        let blocks = fields.sized_u64()?;
        let component = fields.sized_u64()?;
        let disk = fields.sized_u64()?;
        // Windows leaves the index of the first column out.
        let column = if self.has(0x08) {
            fields.sized_u32()?
        } else {
            0
        };
        Ok(Partition {
            id,
            name,
            component,
            disk,
            start: fields.bytes(start)?,
            column_offset: fields.bytes(column_offset)?,
            length: fields.bytes(blocks)?,
            column,
            stale: flags & STALE != 0,
        })
    }

    fn disk(&self, mut fields: Fields<'_>) -> Result<Disk> {
        /// Windows removed or detached the disk.
        const DETACHED: u32 = 0x100 | 0x200;
        let id = fields.sized_u64()?;
        let name = fields.sized_text()?;
        let guid = self.guid(&mut fields)?;
        // The last name of the device.
        fields.sized()?;
        let detached = fields.u32()? & DETACHED != 0;
        Ok(Disk {
            id,
            name,
            guid,
            detached,
        })
    }

    fn disk_group(&self, mut fields: Fields<'_>) -> Result<DiskGroup> {
        fields.sized()?;
        Ok(DiskGroup {
            name: fields.sized_text()?,
            guid: self.guid(&mut fields)?,
        })
    }

    /// Takes the GUID of a disk or a disk group. Revision 3 has it as text, and
    /// revision 4 as bytes with the GUID of a disk set after it.
    fn guid(&self, fields: &mut Fields<'_>) -> Result<[u8; 16]> {
        if self.revision == 3 {
            guid::parse(fields.sized()?).ok_or_else(|| fields.error("a GUID is not valid"))
        } else {
            let guid = fields.array()?;
            fields.skip(16)?;
            Ok(guid)
        }
    }
}
