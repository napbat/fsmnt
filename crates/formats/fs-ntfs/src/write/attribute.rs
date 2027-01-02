//! The attributes of a file record, as the writer keeps them in memory.

use alloc::vec::Vec;
use core::ops::Range;

use super::bytes::{append, long, offset16, offset32, put, short, u16_at, u32_at, u64_at, wide};
use super::runs::{PairEncoder, Runs};
use crate::attribute::NtfsAttributeType;
use crate::error::{NtfsError, Result};

/// The type codes of the attributes that the writer handles itself.
pub(super) mod kind {
    pub(in crate::write) const STANDARD_INFORMATION: u32 = 0x10;
    pub(in crate::write) const ATTRIBUTE_LIST: u32 = 0x20;
    pub(in crate::write) const FILE_NAME: u32 = 0x30;
    pub(in crate::write) const OBJECT_ID: u32 = 0x40;
    pub(in crate::write) const SECURITY_DESCRIPTOR: u32 = 0x50;
    pub(in crate::write) const VOLUME_NAME: u32 = 0x60;
    pub(in crate::write) const VOLUME_INFORMATION: u32 = 0x70;
    pub(in crate::write) const DATA: u32 = 0x80;
    pub(in crate::write) const INDEX_ROOT: u32 = 0x90;
    pub(in crate::write) const INDEX_ALLOCATION: u32 = 0xA0;
    pub(in crate::write) const BITMAP: u32 = 0xB0;
    pub(in crate::write) const REPARSE_POINT: u32 = 0xC0;
    pub(in crate::write) const EA_INFORMATION: u32 = 0xD0;
    pub(in crate::write) const EA: u32 = 0xE0;
    pub(in crate::write) const LOGGED_UTILITY_STREAM: u32 = 0x100;
    pub(super) const END: u32 = u32::MAX;
}

pub(super) const COMPRESSED: u16 = 0x0001;
pub(super) const ENCRYPTED: u16 = 0x4000;
pub(super) const SPARSE: u16 = 0x8000;

const RESIDENT_HEADER: usize = 24;
const MAPPED_HEADER: usize = 64;

#[derive(Debug)]
pub(super) struct Mapped {
    pub(super) runs: Runs,
    pub(super) size: u64,
    /// The bytes after this offset read as zeros.
    pub(super) initialized: u64,
    /// The clusters of a compression unit, as a power of two.
    pub(super) unit: u8,
}

impl Mapped {
    /// The clusters that a sparse or compressed stream allocates together.
    pub(super) fn unit_clusters(&self) -> u64 {
        1 << self.unit.min(32)
    }
}

#[derive(Debug)]
pub(super) enum Body {
    Resident(Vec<u8>),
    Mapped(Mapped),
}

#[derive(Debug)]
pub(super) struct Attribute {
    pub(super) kind: u32,
    /// The name in UTF-16LE.
    pub(super) name: Vec<u8>,
    pub(super) flags: u16,
    /// The flags of a resident value. An index needs its `$FILE_NAME`.
    pub(super) indexed: u8,
    pub(super) body: Body,
}

/// A part of an attribute, which one record holds.
#[derive(Clone, Debug)]
pub(super) struct Part {
    /// The data runs of a value outside the record.
    pub(super) runs: Range<usize>,
    pub(super) lowest: u64,
}

impl Attribute {
    pub(super) fn resident(kind: u32, name: Vec<u8>, value: Vec<u8>) -> Self {
        Self {
            kind,
            name,
            flags: 0,
            indexed: u8::from(kind == kind::FILE_NAME),
            body: Body::Resident(value),
        }
    }

    pub(super) fn is(&self, kind: u32, name: &[u8]) -> bool {
        self.kind == kind && self.name == name
    }

    pub(super) fn value(&self) -> Option<&[u8]> {
        match &self.body {
            Body::Resident(value) => Some(value),
            Body::Mapped(_) => None,
        }
    }

    pub(super) fn size(&self) -> u64 {
        match &self.body {
            Body::Resident(value) => wide(value.len()),
            Body::Mapped(mapped) => mapped.size,
        }
    }

    /// The bytes that the value needs on the volume.
    pub(super) fn allocated(&self, cluster_size: u64) -> u64 {
        match &self.body {
            Body::Resident(value) => wide(value.len().next_multiple_of(8)),
            Body::Mapped(mapped) => mapped.runs.allocated() * cluster_size,
        }
    }

    pub(super) fn whole(&self) -> Part {
        let count = match &self.body {
            Body::Resident(_) => 0,
            Body::Mapped(mapped) => mapped.runs.list().len(),
        };
        Part {
            runs: 0..count,
            lowest: 0,
        }
    }

    /// Whether the header also has the size without the holes.
    fn has_stored_size(&self, part: &Part) -> bool {
        part.lowest == 0 && self.flags & (COMPRESSED | SPARSE) != 0
    }

    /// The bytes before the value or before the data runs.
    pub(super) fn header_size(&self, part: &Part) -> usize {
        let header = match &self.body {
            Body::Resident(_) => RESIDENT_HEADER,
            Body::Mapped(_) if self.has_stored_size(part) => MAPPED_HEADER + 8,
            Body::Mapped(_) => MAPPED_HEADER,
        };
        (header + self.name.len()).next_multiple_of(8)
    }

    /// The bytes that the whole attribute needs in a record.
    pub(super) fn record_size(&self) -> usize {
        let part = self.whole();
        let body = match &self.body {
            Body::Resident(value) => value.len(),
            Body::Mapped(mapped) => {
                let mut encoder = PairEncoder::default();
                let mut size = 1;
                for run in mapped.runs.list() {
                    size += encoder.size(*run);
                    encoder.skip(*run);
                }
                size
            }
        };
        (self.header_size(&part) + body).next_multiple_of(8)
    }

    /// The longest part from the run `first` that fits into `space` bytes.
    pub(super) fn part_that_fits(&self, first: usize, lowest: u64, space: usize) -> Option<Part> {
        let Body::Mapped(mapped) = &self.body else {
            return None;
        };
        let mut part = Part {
            runs: first..first,
            lowest,
        };
        let mut size = self.header_size(&part) + 1;
        let mut encoder = PairEncoder::default();
        let mut vcn = lowest;
        for (index, run) in mapped.runs.list().iter().enumerate().skip(first) {
            size += encoder.size(*run);
            if size.next_multiple_of(8) > space {
                break;
            }
            encoder.skip(*run);
            vcn += run.length;
            // A compression unit is never in two records.
            if vcn.is_multiple_of(mapped.unit_clusters()) || index + 1 == mapped.runs.list().len() {
                part.runs.end = index + 1;
            }
        }
        (!part.runs.is_empty()).then_some(part)
    }

    /// The number of clusters in a part.
    pub(super) fn part_length(&self, part: &Part) -> u64 {
        match &self.body {
            Body::Resident(_) => 0,
            Body::Mapped(mapped) => {
                let runs = mapped.runs.list()[part.runs.clone()].iter();
                runs.map(|run| run.length).sum()
            }
        }
    }

    /// Adds the bytes of a part to a record.
    pub(super) fn encode(
        &self,
        part: &Part,
        instance: u16,
        cluster_size: u64,
        record: &mut Vec<u8>,
    ) -> Result<()> {
        let start = record.len();
        let header = self.header_size(part);
        record.try_reserve(header)?;
        record.resize(start + header, 0);
        let bytes = &mut record[start..];
        put(bytes, 0, &self.kind.to_le_bytes());
        bytes[9] = u8::try_from(self.name.len() / 2).map_err(|_| NtfsError::InvalidName)?;
        put(bytes, 12, &self.flags.to_le_bytes());
        put(bytes, 14, &instance.to_le_bytes());
        match &self.body {
            Body::Resident(value) => {
                put(bytes, 10, &short(RESIDENT_HEADER).to_le_bytes());
                put(bytes, RESIDENT_HEADER, &self.name);
                put(bytes, 16, &long(value.len()).to_le_bytes());
                put(bytes, 20, &short(header).to_le_bytes());
                bytes[22] = self.indexed;
                append(record, value)?;
            }
            Body::Mapped(mapped) => {
                let name_offset = if self.has_stored_size(part) {
                    MAPPED_HEADER + 8
                } else {
                    MAPPED_HEADER
                };
                bytes[8] = 1;
                put(bytes, 10, &short(name_offset).to_le_bytes());
                put(bytes, name_offset, &self.name);
                put(bytes, 16, &part.lowest.to_le_bytes());
                let next = part.lowest + self.part_length(part);
                put(bytes, 24, &next.wrapping_sub(1).to_le_bytes());
                put(bytes, 32, &short(header).to_le_bytes());
                bytes[34] = mapped.unit;
                if part.lowest == 0 {
                    let allocated = mapped.runs.length() * cluster_size;
                    put(bytes, 40, &allocated.to_le_bytes());
                    put(bytes, 48, &mapped.size.to_le_bytes());
                    put(bytes, 56, &mapped.initialized.to_le_bytes());
                }
                if self.has_stored_size(part) {
                    let stored = mapped.runs.allocated() * cluster_size;
                    put(bytes, 64, &stored.to_le_bytes());
                }
                let mut encoder = PairEncoder::default();
                for run in &mapped.runs.list()[part.runs.clone()] {
                    encoder.push(*run, record)?;
                }
                append(record, &[0])?;
            }
        }
        let end = record.len().next_multiple_of(8);
        record.try_reserve(8)?;
        record.resize(end, 0);
        put(record, start + 4, &long(end - start).to_le_bytes());
        Ok(())
    }
}

/// An attribute in the bytes of a record.
#[derive(Clone, Copy, Debug)]
pub(super) struct RawAttribute<'r> {
    pub(super) kind: u32,
    pub(super) name: &'r [u8],
    pub(super) flags: u16,
    pub(super) instance: u16,
    pub(super) indexed: u8,
    pub(super) body: RawBody<'r>,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum RawBody<'r> {
    Resident(&'r [u8]),
    Mapped {
        lowest: u64,
        pairs: &'r [u8],
        unit: u8,
        size: u64,
        initialized: u64,
    },
}

/// Walks over the attributes of a record. An invalid one gives `None`.
pub(super) fn raw_attributes(record: &[u8]) -> impl Iterator<Item = Option<RawAttribute<'_>>> {
    let used = offset32(record, 24).and_then(|used| record.get(..used));
    let mut rest = used
        .zip(offset16(record, 20))
        .and_then(|(used, start)| used.get(start..));
    let mut is_done = false;
    core::iter::from_fn(move || {
        if is_done {
            return None;
        }
        let parsed = rest.and_then(|bytes| {
            if u32_at(bytes, 0)? == kind::END {
                return Some(None);
            }
            let length = offset32(bytes, 4)?;
            let attribute = parse(bytes.get(..length)?)?;
            rest = bytes.get(length..);
            Some(Some(attribute))
        });
        is_done = !matches!(parsed, Some(Some(_)));
        match parsed {
            Some(Some(attribute)) => Some(Some(attribute)),
            Some(None) => None,
            None => Some(None),
        }
    })
}

fn parse(bytes: &[u8]) -> Option<RawAttribute<'_>> {
    if bytes.len() < RESIDENT_HEADER {
        return None;
    }
    let name_length = usize::from(bytes[9]) * 2;
    let name = if name_length == 0 {
        &[]
    } else {
        let start = offset16(bytes, 10)?;
        bytes.get(start..start + name_length)?
    };
    let body = if bytes[8] == 0 {
        let (start, length) = (offset16(bytes, 20)?, offset32(bytes, 16)?);
        RawBody::Resident(bytes.get(start..start.checked_add(length)?)?)
    } else {
        let size = u64_at(bytes, 48)?;
        RawBody::Mapped {
            lowest: u64_at(bytes, 16)?,
            pairs: bytes.get(offset16(bytes, 32)?..)?,
            unit: bytes[34],
            size,
            initialized: u64_at(bytes, 56)?.min(size),
        }
    };
    Some(RawAttribute {
        kind: u32_at(bytes, 0)?,
        name,
        flags: u16_at(bytes, 12)?,
        instance: u16_at(bytes, 14)?,
        indexed: bytes[22],
        body,
    })
}

/// Whether Windows permits a value of this type outside the record.
pub(super) fn can_leave_record(kind: u32) -> bool {
    matches!(
        kind,
        kind::DATA
            | kind::EA
            | kind::REPARSE_POINT
            | kind::SECURITY_DESCRIPTOR
            | kind::LOGGED_UTILITY_STREAM
            | kind::BITMAP
    )
}

const _: () = {
    assert!(NtfsAttributeType::Data as u32 == kind::DATA);
    assert!(NtfsAttributeType::ReparsePoint as u32 == kind::REPARSE_POINT);
};
