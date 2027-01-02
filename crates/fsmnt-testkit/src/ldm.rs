//! Dynamic disks of Windows, from the description of the format.

/// The length of a sector.
pub const SECTOR: usize = 512;
/// The bytes of a mebibyte.
pub const MIB: usize = 1 << 20;

/// The sectors of a synthetic disk.
pub const DISK_SECTORS: usize = 8192;
/// The start of the public region of an MBR disk and of a GPT disk, in sectors.
pub const MBR_DATA: u64 = 63;
/// The start of the public region of a GPT disk, in sectors.
pub const GPT_DATA: u64 = 2112;

const PRIVATE_SECTORS: usize = 2048;
const MBR_PRIVATE: usize = DISK_SECTORS - PRIVATE_SECTORS;
const GPT_PRIVATE: usize = 34;
/// The sector of the database in the private region, and its length.
pub const DATABASE: usize = 17;
const DATABASE_SECTORS: usize = 1481;
/// The length of a slot of the database.
pub const SLOT: usize = 128;

const GROUP: u8 = 0xD6;

/// A record of the database.
pub type Record = Vec<u8>;

/// Writes a number with its length before it.
fn number(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let digits = &bytes[value.leading_zeros() as usize / 8..];
    let mut field = vec![u8::try_from(digits.len()).expect("at most 8")];
    field.extend_from_slice(digits);
    field
}

fn text(value: &str) -> Vec<u8> {
    let mut field = vec![u8::try_from(value.len()).expect("a short text")];
    field.extend_from_slice(value.as_bytes());
    field
}

/// Returns the GUID of a disk or a volume.
#[must_use]
pub fn guid(seed: u8) -> [u8; 16] {
    [seed; 16]
}

/// Returns a GUID as text.
#[must_use]
pub fn guid_text(seed: u8) -> String {
    let pair = format!("{seed:02x}");
    [4, 2, 2, 2, 6].map(|count| pair.repeat(count)).join("-")
}

fn record(flags: u8, kind: u8, fields: &[Vec<u8>]) -> Record {
    let fields = fields.concat();
    let length = u32::try_from(fields.len()).expect("a short record");
    let mut record = vec![0, 0, flags, kind];
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(&fields);
    record
}

/// Sets the update status: 1 for a record that goes, 2 for a record that comes.
#[must_use]
pub fn with_status(mut record: Record, status: u8) -> Record {
    record[1] = status;
    record
}

/// Makes the record of a volume with `components` components.
///
/// # Panics
///
/// Panics if a value is too large for its field.
#[must_use]
pub fn volume(id: u64, kind: &str, components: u64, sectors: u64) -> Record {
    let seed = u8::try_from(id).expect("a small id");
    let mut state = b"ACTIVE".to_vec();
    state.resize(14, 0);
    record(
        0x02,
        0x51,
        &[
            number(id),
            text(&format!("Volume{id}")),
            text(kind),
            text("8000000000000000"),
            state,
            vec![3],
            number(5),
            vec![0, 0, 0, 0x11],
            number(components),
            vec![0; 16],
            number(sectors),
            vec![0; 4],
            vec![7],
            guid(seed).to_vec(),
            text("E:"),
        ],
    )
}

/// `stripe` is the number of sectors in a chunk, and the number of columns.
#[must_use]
pub fn component(
    id: u64,
    volume: u64,
    layout: u8,
    partitions: u64,
    stripe: Option<(u64, u64)>,
) -> Record {
    component_in_state("ACTIVE", id, volume, layout, partitions, stripe)
}

/// Does the same as [`component`] for another state than `ACTIVE`.
#[must_use]
pub fn component_in_state(
    state: &str,
    id: u64,
    volume: u64,
    layout: u8,
    partitions: u64,
    stripe: Option<(u64, u64)>,
) -> Record {
    let mut fields = vec![
        number(id),
        text(&format!("Volume{volume}-{id}")),
        text(state),
        vec![layout],
        vec![0; 4],
        number(partitions),
        vec![0; 16],
        number(volume),
        number(0),
    ];
    if let Some((chunk, columns)) = stripe {
        fields.extend([number(chunk), number(columns)]);
    }
    record(if stripe.is_some() { 0x10 } else { 0 }, 0x32, &fields)
}

/// A partition on a disk.
#[derive(Debug, Clone, Copy)]
pub struct Part {
    /// The identifier of the partition.
    pub id: u64,
    /// The component that it belongs to.
    pub component: u64,
    /// The identifier of its disk.
    pub disk: u64,
    /// The first sector in the public region.
    pub start: u64,
    /// The sector of the column that it starts at.
    pub column_offset: u64,
    /// The number of sectors.
    pub sectors: u64,
    /// The index of its column.
    pub column: u64,
}

impl Part {
    /// Returns the record of the partition.
    #[must_use]
    pub fn record(self) -> Record {
        let mut fields = vec![
            number(self.id),
            text(&format!("Disk{}-{}", self.disk, self.id)),
            vec![0; 12],
            self.start.to_be_bytes().to_vec(),
            self.column_offset.to_be_bytes().to_vec(),
            number(self.sectors),
            number(self.component),
            number(self.disk),
        ];
        // As Windows does, leave the index of the first column out.
        if self.column > 0 {
            fields.push(number(self.column));
        }
        record(if self.column > 0 { 0x08 } else { 0 }, 0x33, &fields)
    }
}

/// A disk record of revision 3. The name of its device makes it too long for a slot.
///
/// # Panics
///
/// Panics if a value is too large for its field.
#[must_use]
pub fn disk3(id: u64) -> Record {
    let seed = u8::try_from(id).expect("a small id");
    record(
        0,
        0x34,
        &[
            number(id),
            text(&format!("Disk{id}")),
            text(&guid_text(seed)),
            text("SCSI\\DISK&VEN_RED_HAT&PROD_VIRTIO&REV_0001\\4&1618751F&0&0"),
            vec![0; 12],
        ],
    )
}

/// Makes a disk record of revision 4.
#[must_use]
pub fn disk4(id: u64) -> Record {
    disk4_with_flags(id, 0)
}

/// Does the same as [`disk4`], with flags.
///
/// # Panics
///
/// Panics if a value is too large for its field.
#[must_use]
pub fn disk4_with_flags(id: u64, flags: u32) -> Record {
    let seed = u8::try_from(id).expect("a small id");
    record(
        0,
        0x44,
        &[
            number(id),
            text(&format!("Disk{id}")),
            guid(seed).to_vec(),
            vec![0; 16],
            text(""),
            flags.to_be_bytes().to_vec(),
            vec![0; 8],
        ],
    )
}

/// Makes the record of a group in revision 3.
#[must_use]
pub fn group3() -> Record {
    record(
        0,
        0x35,
        &[
            number(1),
            text("TEST-Dg0"),
            text(&guid_text(GROUP)),
            vec![0; 12],
        ],
    )
}

/// Makes the record of a group in revision 4.
#[must_use]
pub fn group4() -> Record {
    record(
        0,
        0x45,
        &[
            number(1),
            text("TEST-Dg0"),
            guid(GROUP).to_vec(),
            vec![0; 28],
        ],
    )
}

/// The database of a group.
#[derive(Debug, Clone)]
pub struct Group {
    /// The records, in the order of their numbers.
    pub records: Vec<Record>,
    /// The update status of the database.
    pub status: u8,
    /// The numbers of the last transaction with a commit, and of the open one.
    pub sequences: [u64; 2],
    /// The records with a commit, and the ones after the open change.
    pub counts: [[u32; 4]; 2],
}

impl Group {
    /// Makes a database without an open change.
    #[must_use]
    pub fn new(records: Vec<Record>) -> Self {
        let mut counts = [0; 4];
        for record in &records {
            if let Some(count) = counts.get_mut(usize::from(record[3] & 0x0F) - 1) {
                *count += 1;
            }
        }
        Self {
            records,
            status: 1,
            sequences: [9, 9],
            counts: [counts, counts],
        }
    }

    /// Returns the bytes of the database.
    ///
    /// # Panics
    ///
    /// Panics if a value is too large for its field.
    #[must_use]
    pub fn database(&self) -> Vec<u8> {
        let mut bytes = vec![0; DATABASE_SECTORS * SECTOR];
        bytes[..4].copy_from_slice(b"VMDB");
        let slots = u32::try_from(bytes.len() / SLOT).expect("a small database");
        put(&mut bytes, 0x04, &slots.to_be_bytes());
        put(&mut bytes, 0x08, &[0, 0, 0, 128]);
        put(&mut bytes, 0x0C, &[0, 0, 2, 0]);
        put(&mut bytes, 0x10, &[0, self.status, 0, 4, 0, 10]);
        put(&mut bytes, 0x16, b"TEST-Dg0");
        put(&mut bytes, 0x35, guid_text(GROUP).as_bytes());
        for (index, sequence) in self.sequences.iter().enumerate() {
            put(&mut bytes, 0x75 + 8 * index, &sequence.to_be_bytes());
        }
        for (offset, counts) in [0x85, 0xA1].into_iter().zip(self.counts) {
            for (index, count) in counts.iter().enumerate() {
                put(&mut bytes, offset + 4 * index, &count.to_be_bytes());
            }
        }
        // The last slots of the records come first, so no record is in one piece.
        let mut slots = Vec::new();
        for (record, number) in self.records.iter().zip(1_u32..) {
            let parts: Vec<&[u8]> = record.chunks(SLOT - 16).collect();
            for (index, part) in parts.iter().enumerate() {
                let mut slot = b"VBLK\0\0\0\0".to_vec();
                slot.extend_from_slice(&number.to_be_bytes());
                for value in [index, parts.len()] {
                    let value = u16::try_from(value).expect("a few slots");
                    slot.extend_from_slice(&value.to_be_bytes());
                }
                slot.extend_from_slice(part);
                slots.push((parts.len() - index, slot));
            }
        }
        slots.sort_by_key(|(from_end, _)| *from_end);
        for (index, slot) in bytes
            .as_chunks_mut::<SLOT>()
            .0
            .iter_mut()
            .skip(4)
            .enumerate()
        {
            slot[..4].copy_from_slice(b"VBLK");
            if let Some((_, content)) = slots.get(index) {
                slot[..content.len()].copy_from_slice(content);
            }
        }
        bytes
    }

    /// Returns an MBR disk of the group with the GUID of `seed`.
    #[must_use]
    pub fn mbr_disk(&self, seed: u8) -> Vec<u8> {
        let mut disk = vec![0; DISK_SECTORS * SECTOR];
        disk[0x1BE + 4] = 0x42;
        put(&mut disk, 510, &[0x55, 0xAA]);
        let data = (MBR_DATA, MBR_PRIVATE as u64 - MBR_DATA);
        let header = private_header(seed, data, MBR_PRIVATE as u64);
        for sector in [6, MBR_PRIVATE + 1856, MBR_PRIVATE + 2047] {
            put(&mut disk, sector * SECTOR, &header);
        }
        self.private_region(&mut disk, MBR_PRIVATE);
        disk
    }

    /// Returns a GPT disk of the group with the GUID of `seed`.
    #[must_use]
    pub fn gpt_disk(&self, seed: u8) -> Vec<u8> {
        let mut disk = vec![0; DISK_SECTORS * SECTOR];
        disk[0x1BE + 4] = 0xEE;
        put(&mut disk, 510, &[0x55, 0xAA]);
        put(&mut disk, SECTOR, b"EFI PART");
        put(&mut disk, SECTOR + 72, &2_u64.to_le_bytes());
        put(&mut disk, SECTOR + 80, &128_u32.to_le_bytes());
        put(&mut disk, SECTOR + 84, &128_u32.to_le_bytes());
        let entry = 2 * SECTOR + 128;
        put(&mut disk, entry, &METADATA_TYPE);
        put(&mut disk, entry + 32, &(GPT_PRIVATE as u64).to_le_bytes());
        let last = (GPT_PRIVATE + PRIVATE_SECTORS - 1) as u64;
        put(&mut disk, entry + 40, &last.to_le_bytes());
        let data = (GPT_DATA, DISK_SECTORS as u64 - 34 - GPT_DATA);
        let header = private_header(seed, data, GPT_PRIVATE as u64);
        for sector in [1856, 2047] {
            put(&mut disk, (GPT_PRIVATE + sector) * SECTOR, &header);
        }
        self.private_region(&mut disk, GPT_PRIVATE);
        disk
    }

    fn private_region(&self, disk: &mut [u8], start: usize) {
        let mut contents = vec![0; SECTOR];
        put(&mut contents, 0, b"TOCBLOCK");
        put(&mut contents, 0x0C, &5_u64.to_be_bytes());
        for (offset, name, region) in [
            (0x24, "config", [DATABASE, DATABASE_SECTORS]),
            (0x46, "log", [DATABASE + DATABASE_SECTORS, 224]),
        ] {
            put(&mut contents, offset, name.as_bytes());
            put(
                &mut contents,
                offset + 10,
                &(region[0] as u64).to_be_bytes(),
            );
            put(
                &mut contents,
                offset + 18,
                &(region[1] as u64).to_be_bytes(),
            );
        }
        seal(&mut contents);
        for sector in [2, 2045] {
            put(disk, (start + sector) * SECTOR, &contents);
        }
        put(disk, (start + DATABASE) * SECTOR, &self.database());
    }
}

const METADATA_TYPE: [u8; 16] = [
    0xAA, 0xC8, 0x08, 0x58, 0x8F, 0x7E, 0xE0, 0x42, 0x85, 0xD2, 0xE1, 0xE9, 0x04, 0x34, 0xCF, 0xB3,
];

fn private_header(seed: u8, data: (u64, u64), private: u64) -> Vec<u8> {
    let mut header = vec![0; SECTOR];
    put(&mut header, 0, b"PRIVHEAD");
    put(&mut header, 0x0C, &[0, 2, 0, 12]);
    put(&mut header, 0x18, &5_u64.to_be_bytes());
    put(&mut header, 0x30, guid_text(seed).as_bytes());
    put(&mut header, 0xB0, guid_text(GROUP).as_bytes());
    put(&mut header, 0xF0, b"TEST-Dg0");
    put(&mut header, 0x10F, &512_u32.to_be_bytes());
    let sectors = PRIVATE_SECTORS as u64;
    for (index, value) in [data.0, data.1, private, sectors, 2, 2045]
        .into_iter()
        .enumerate()
    {
        put(&mut header, 0x11B + 8 * index, &value.to_be_bytes());
    }
    seal(&mut header);
    header
}

/// Writes the checksum of a header.
pub fn seal(block: &mut [u8]) {
    put(block, 8, &[0; 4]);
    let sum: u32 = block[..SECTOR].iter().map(|&byte| u32::from(byte)).sum();
    put(block, 8, &sum.to_be_bytes());
}

/// Writes `value` at `offset`.
pub fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

/// The offset of the database on an MBR disk.
pub const MBR_DATABASE: usize = (MBR_PRIVATE + DATABASE) * SECTOR;
/// The offsets of the tables of contents on an MBR disk.
pub const MBR_CONTENTS: [usize; 2] = [(MBR_PRIVATE + 2) * SECTOR, (MBR_PRIVATE + 2045) * SECTOR];
/// The offsets of the private headers on an MBR disk.
pub const MBR_HEADERS: [usize; 3] = [
    6 * SECTOR,
    (MBR_PRIVATE + 1856) * SECTOR,
    (MBR_PRIVATE + 2047) * SECTOR,
];
