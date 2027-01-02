//! Writes the records of the databases.

/// A number with its length before it.
fn number(out: &mut Vec<u8>, value: u64) {
    let bytes = value.to_be_bytes();
    let digits = &bytes[value.leading_zeros() as usize / 8..];
    out.push(u8::try_from(digits.len()).expect("at most 8"));
    out.extend_from_slice(digits);
}

fn text(out: &mut Vec<u8>, value: &str) {
    if value.is_empty() {
        out.extend([0, 0]);
        return;
    }
    let units: Vec<u16> = value.encode_utf16().chain([0]).collect();
    out.extend(
        u16::try_from(units.len())
            .expect("a short text")
            .to_be_bytes(),
    );
    out.extend(units.iter().flat_map(|unit| unit.to_be_bytes()));
}

fn log2(out: &mut Vec<u8>, value: u32) {
    assert!(value.is_power_of_two());
    out.push(u8::try_from(value.trailing_zeros()).expect("below 32"));
}

pub const SIMPLE: u8 = 1;
pub const MIRROR: u8 = 2;
pub const PARITY: u8 = 3;

pub const NONE: u32 = u32::MAX;

/// A record of a database.
#[derive(Clone, Debug)]
pub struct Record {
    pub kind: u8,
    pub version: u8,
    pub flags: u16,
    pub fields: Vec<u8>,
}

impl Record {
    const fn new(kind: u8, version: u8, fields: Vec<u8>) -> Self {
        Self {
            kind,
            version,
            flags: 0,
            fields,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Geometry {
    pub resiliency: u8,
    pub thin: bool,
    pub columns: u32,
    pub copies: u32,
    pub tolerance: u32,
    pub groups: u32,
    pub chunk: u32,
    /// The bytes of an extent.
    pub allocation: u64,
    pub fault_domain: u8,
    pub nested_fault_domain: u8,
}

impl Geometry {
    fn head(&self, out: &mut Vec<u8>) {
        out.push(if self.thin { 1 } else { 2 });
        number(out, self.allocation);
        // The media and the smallest fault domain.
        out.extend([0, 1, self.nested_fault_domain, self.fault_domain, 0]);
        number(out, 0);
        out.push(self.resiliency);
        for value in [self.tolerance, self.copies, self.groups, self.columns] {
            number(out, u64::from(value));
        }
        log2(out, self.chunk);
    }

    pub fn data_columns(&self) -> u32 {
        if self.resiliency == PARITY {
            self.columns - self.tolerance
        } else {
            self.columns
        }
    }
}

#[derive(Clone, Debug)]
pub struct Space {
    pub id: u32,
    pub guid: [u8; 16],
    pub name: String,
    pub usage: u8,
    pub length: u64,
    pub state_slot: u32,
    pub geometry: Geometry,
    pub write_cache: u64,
    pub read_cache: u64,
    pub parent: u32,
    pub source: u32,
}

impl Space {
    /// The version of Windows 11.
    pub fn record(&self) -> Record {
        let mut out = Vec::new();
        number(&mut out, u64::from(self.id));
        number(&mut out, 7);
        out.extend(self.guid);
        text(&mut out, &self.name);
        text(&mut out, "");
        out.extend([0, 0, self.usage]);
        number(&mut out, self.length);
        number(&mut out, u64::from(self.state_slot));
        self.geometry.head(&mut out);
        for value in [self.write_cache, 0, self.read_cache] {
            number(&mut out, value);
        }
        // The security descriptor.
        out.extend([0, 2, 0xAA, 0xBB]);
        for value in [1, self.parent, self.source, 0, 0, 0] {
            number(&mut out, u64::from(value));
        }
        Record::new(3, 17, out)
    }

    /// The version 5, which counts in units of 256 MiB and counts the copies as
    /// columns.
    pub fn old_record(&self) -> Record {
        let geometry = &self.geometry;
        let mut out = Vec::new();
        number(&mut out, u64::from(self.id));
        number(&mut out, 7);
        out.extend(self.guid);
        text(&mut out, &self.name);
        text(&mut out, "");
        out.extend([0, 0, self.usage]);
        number(&mut out, self.length >> 28);
        number(&mut out, u64::from(self.state_slot));
        out.push(if geometry.thin { 1 } else { 2 });
        number(&mut out, geometry.allocation);
        out.push(geometry.fault_domain - 1);
        number(&mut out, 0);
        out.push(geometry.resiliency);
        let columns = geometry.columns * geometry.copies;
        for value in [
            geometry.tolerance,
            geometry.copies,
            geometry.groups,
            columns,
        ] {
            number(&mut out, u64::from(value));
        }
        log2(&mut out, geometry.chunk);
        number(&mut out, self.write_cache);
        out.extend([0, 0]);
        number(&mut out, u64::from(self.parent));
        Record::new(3, 5, out)
    }
}

#[derive(Clone, Debug)]
pub struct Tier {
    pub id: u32,
    pub space: u32,
    pub geometry: Geometry,
    pub ranges: Vec<(u64, u64)>,
}

impl Tier {
    pub fn record(&self) -> Record {
        let mut out = Vec::new();
        number(&mut out, u64::from(self.id));
        number(&mut out, 7);
        out.extend([0x77; 16]);
        text(&mut out, "a tier");
        text(&mut out, "");
        out.extend([0, 0, 1]);
        self.geometry.head(&mut out);
        number(&mut out, 0);
        number(&mut out, u64::from(self.space));
        out.extend(u32::try_from(self.ranges.len()).expect("few").to_be_bytes());
        for (start, length) in &self.ranges {
            out.extend(start.to_be_bytes());
            out.extend(length.to_be_bytes());
        }
        Record::new(6, 5, out)
    }
}

/// The positions and the length count in slabs.
#[derive(Clone, Copy, Debug)]
pub struct Extent {
    pub flags: u16,
    pub length: u64,
    pub owner: u32,
    pub offset: u64,
    pub column: u32,
    pub copy: u32,
    pub replacement: u32,
    pub disk: u32,
    pub place: u64,
}

impl Extent {
    pub const NOT_COMPLETE: u16 = 1;
    pub const OF_TIER: u16 = 4;

    pub fn record(&self) -> Record {
        let mut out = Vec::new();
        number(&mut out, 0);
        number(&mut out, 7);
        out.extend(self.flags.to_be_bytes());
        number(&mut out, self.length);
        number(&mut out, u64::from(self.owner));
        number(&mut out, self.offset);
        for value in [self.column, self.copy, self.replacement, self.disk] {
            number(&mut out, u64::from(value));
        }
        number(&mut out, self.place);
        Record::new(4, 6, out)
    }
}

#[derive(Clone, Debug)]
pub struct DiskRecord {
    pub id: u32,
    pub guid: [u8; 16],
    pub has_database: bool,
    pub data_length: u64,
    pub data_offset: u64,
}

impl DiskRecord {
    pub fn record(&self) -> Record {
        let mut out = Vec::new();
        number(&mut out, u64::from(self.id));
        number(&mut out, 7);
        out.extend(self.guid);
        text(&mut out, &format!("Disk {}", self.id));
        text(&mut out, "");
        out.extend([0, if self.has_database { 2 } else { 0 }, 1]);
        for value in ["Msft", "Virtual Disk", "", ""] {
            text(&mut out, value);
        }
        out.extend([15, 1]);
        out.extend([0; 32]);
        for value in [
            self.data_length + 0x10_0000,
            self.data_length,
            self.data_offset,
        ] {
            number(&mut out, value);
        }
        Record::new(2, 8, out)
    }

    /// The version 5, which counts in units of 256 MiB.
    pub fn old_record(&self) -> Record {
        let mut out = Vec::new();
        number(&mut out, u64::from(self.id));
        number(&mut out, 7);
        out.extend(self.guid);
        text(&mut out, "");
        text(&mut out, "");
        out.extend([0, if self.has_database { 2 } else { 0 }, 1, 0]);
        number(&mut out, self.data_length >> 28);
        number(&mut out, self.data_length >> 28);
        Record::new(2, 5, out)
    }
}

pub fn pool_record(guid: [u8; 16], sector_size: u32, slab: u64) -> Record {
    let mut out = Vec::new();
    number(&mut out, 0);
    number(&mut out, 7);
    out.extend(guid);
    text(&mut out, "Pöol");
    text(&mut out, "");
    out.extend([0, 0, 29]);
    log2(&mut out, sector_size);
    log2(&mut out, 4096);
    out.extend([70, 0, 0]);
    out.extend(slab.to_be_bytes());
    out.push(2);
    number(&mut out, u64::MAX);
    out.extend([0, 1, 0, 1, 2]);
    for value in [u64::MAX, 0, 0] {
        number(&mut out, value);
    }
    out.extend([0, 0]);
    for template in 1..=3 {
        out.push(template);
        for value in [1, 2, 1, u64::from(NONE)] {
            number(&mut out, value);
        }
        log2(&mut out, 0x4_0000);
    }
    Record::new(1, 16, out)
}

/// The version 5 of the pool, without a slab size.
pub fn old_pool_record(guid: [u8; 16]) -> Record {
    let mut out = Vec::new();
    number(&mut out, 0);
    number(&mut out, 7);
    out.extend(guid);
    text(&mut out, "Old");
    text(&mut out, "");
    out.extend([0, 0, 5]);
    log2(&mut out, 4096);
    log2(&mut out, 4096);
    out.extend([70, 0, 2]);
    number(&mut out, 1 << 28);
    out.extend([0, 2]);
    number(&mut out, u64::MAX);
    out.extend([0, 0]);
    for template in 1..=3 {
        out.push(template);
        for value in [1, 2, u64::from(NONE)] {
            number(&mut out, value);
        }
        log2(&mut out, 0x4_0000);
    }
    Record::new(1, 5, out)
}

/// The state of a column. 1 is good, and 3 is out of date.
#[derive(Clone, Copy, Debug)]
pub struct Column {
    pub offset: u64,
    pub number: u32,
    pub copy: u32,
    pub state: u8,
}

impl Column {
    pub fn record(&self) -> Record {
        let mut out = Vec::new();
        number(&mut out, 0);
        number(&mut out, 7);
        number(&mut out, self.offset);
        number(&mut out, u64::from(self.number));
        number(&mut out, u64::from(self.copy));
        number(&mut out, 7);
        out.extend([self.state, 1]);
        Record::new(5, 5, out)
    }
}

pub fn holders(disks: &[[u8; 16]]) -> Record {
    let mut out = Vec::new();
    number(&mut out, 0);
    number(&mut out, 1);
    number(&mut out, disks.len() as u64);
    out.extend(disks.concat());
    Record::new(7, 1, out)
}

/// Writes a header of 512 bytes with its checksum.
pub fn seal(header: &mut [u8]) {
    header[0x0C..0x10].fill(0);
    let checksum = crc32(&header[..512]);
    header[0x0C..0x10].copy_from_slice(&checksum.to_be_bytes());
}

/// The CRC-32 of zlib, one bit after the other.
pub fn crc32(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(u32::MAX, |state, byte| {
        (0..8).fold(state ^ u32::from(*byte), |state, _| {
            state >> 1 ^ if state & 1 == 1 { 0xEDB8_8320 } else { 0 }
        })
    })
}

/// A database with a status and a sequence.
#[derive(Clone, Debug)]
pub struct Store {
    pub owner: [u8; 16],
    /// The blocks that the region has space for.
    pub blocks: u32,
    pub status: u16,
    pub sequences: [u64; 2],
    pub records: Vec<Record>,
}

impl Store {
    pub fn bytes(&self) -> Vec<u8> {
        let mut blocks = Vec::new();
        let mut number = 8_u32;
        for record in &self.records {
            let mut bytes = vec![record.kind, record.version, 0, 0];
            bytes.extend(record.flags.to_be_bytes());
            let length = u16::try_from(record.fields.len()).expect("a short record");
            bytes.extend(length.to_be_bytes());
            bytes.extend(&record.fields);
            // The id of a record is the number of its first block. Before each
            // record, there is a free block.
            blocks.extend(block(number, 0, 0, 0, &[]));
            number += 1;
            let id = number;
            let count = u16::try_from(bytes.len().div_ceil(48)).expect("a short record");
            for (index, part) in (0..).zip(bytes.chunks(48)) {
                blocks.extend(block(number, id, index, count, part));
                number += 1;
            }
        }
        assert!(number <= self.blocks);
        let mut bytes = vec![0; 512];
        bytes[..12].copy_from_slice(b"SDBC    \0\x01\x02\0");
        bytes[0x10..0x20].copy_from_slice(&self.owner);
        bytes[0x20..0x24].copy_from_slice(&self.blocks.to_be_bytes());
        bytes[0x24..0x28].copy_from_slice(&64_u32.to_be_bytes());
        bytes[0x28..0x2C].copy_from_slice(&number.to_be_bytes());
        bytes[0x30..0x32].copy_from_slice(&self.status.to_be_bytes());
        for (place, sequence) in [0x38, 0x40].into_iter().zip(self.sequences) {
            bytes[place..place + 8].copy_from_slice(&sequence.to_be_bytes());
        }
        seal(&mut bytes);
        bytes.extend(blocks);
        bytes
    }
}

fn block(number: u32, record: u32, index: u16, count: u16, part: &[u8]) -> [u8; 64] {
    let mut block = [0; 64];
    block[..4].copy_from_slice(b"SDBB");
    block[4..8].copy_from_slice(&number.to_be_bytes());
    block[8..12].copy_from_slice(&record.to_be_bytes());
    block[12..14].copy_from_slice(&index.to_be_bytes());
    block[14..16].copy_from_slice(&count.to_be_bytes());
    block[16..16 + part.len()].copy_from_slice(part);
    block
}
