//! Writes the logs of the valid data table and of the write-back cache.

use super::record::crc32;

/// The places on a hidden disk.
pub const SLOTS: u64 = 0x2000;
/// The bytes of a slot.
pub const SLOT: usize = 4096;
const SLOT_LENGTH: u32 = 4096;
/// The number of slots.
pub const SLOT_COUNT: u32 = 16;
/// The place of the first checkpoint.
pub const CHECKPOINTS: u64 = SLOTS + SLOT as u64 * SLOT_COUNT as u64;
/// The space for one of the two checkpoints.
pub const CHECKPOINT: u32 = 0x4000;
/// The offset of the first line of a cache.
pub const LINES: u64 = 0x2_0000;

/// The signature of the table of the valid data.
pub const VALID_DATA: [u8; 8] = *b"SPVDT\0\0\0";
/// The signature of the write-back cache.
pub const CACHE: [u8; 8] = *b"SPCACHE\0";

/// The table of the regions of a mirror that Windows wrote.
///
/// # Panics
///
/// Panics if there are more regions than a number of 32 bits can count.
#[must_use]
pub fn dirty_regions(generation: u64, regions: &[u64]) -> Vec<u8> {
    let count = u32::try_from(regions.len()).expect("few regions");
    let mut table = b"SPACEDRT".to_vec();
    table.extend(generation.to_le_bytes());
    table.extend(count.to_le_bytes());
    table.extend([0; 4]);
    table.extend(regions.iter().flat_map(|region| region.to_le_bytes()));
    let checksum = crc32(&table);
    table[0x14..0x18].copy_from_slice(&checksum.to_le_bytes());
    table
}

/// Returns a GUID as the logs store it, with three little-endian numbers at the start.
#[must_use]
pub fn mixed_endian(guid: [u8; 16]) -> [u8; 16] {
    let order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];
    order.map(|index: usize| guid[index])
}

fn unit(signature: [u8; 8], owner: [u8; 16], covered: u32, flags: u32, sequence: u64) -> Vec<u8> {
    let mut unit = signature.to_vec();
    unit.extend(mixed_endian(owner));
    for value in [1, covered, flags, 0] {
        unit.extend(value.to_le_bytes());
    }
    unit.extend(sequence.to_le_bytes());
    unit
}

/// Writes the checksum over the first `covered` bytes.
pub fn seal(unit: &mut [u8], covered: usize) {
    unit[0x24..0x28].fill(0);
    let checksum = crc32(&unit[..covered]);
    unit[0x24..0x28].copy_from_slice(&checksum.to_le_bytes());
}

/// Returns the header of a log. `values` are the numbers that depend on its kind.
#[must_use]
pub fn header(signature: [u8; 8], owner: [u8; 16], values: (u64, u32, u32)) -> Vec<u8> {
    let mut header = unit(signature, owner, 0x60, 0, 1);
    header.extend(SLOTS.to_le_bytes());
    header.extend(SLOT_LENGTH.to_le_bytes());
    header.extend(SLOT_COUNT.to_le_bytes());
    header.extend(CHECKPOINTS.to_le_bytes());
    header.extend(CHECKPOINT.to_le_bytes());
    header.extend(2_u32.to_le_bytes());
    header.extend(values.0.to_le_bytes());
    header.extend(values.1.to_le_bytes());
    header.extend(values.2.to_le_bytes());
    seal(&mut header, 0x60);
    header
}

fn count(changes: &[Vec<u8>]) -> [u8; 4] {
    u32::try_from(changes.len())
        .expect("few changes")
        .to_le_bytes()
}

/// Returns a slot with changes.
#[must_use]
pub fn slot(owner: [u8; 16], sequence: u64, changes: &[Vec<u8>]) -> Vec<u8> {
    let mut slot = unit(*b"SPSLOT\0\0", owner, SLOT_LENGTH, 0, sequence);
    slot.extend(count(changes));
    slot.extend([0; 4]);
    slot.extend(changes.concat());
    slot.resize(SLOT, 0);
    seal(&mut slot, SLOT);
    slot
}

/// The slot that tells that the cache is in use.
#[must_use]
pub fn marker(owner: [u8; 16], sequence: u64) -> Vec<u8> {
    let mut slot = unit(*b"SPSLOT\0\0", owner, SLOT_LENGTH, 1, sequence);
    slot.extend([1, 0, 0, 0, 0, 0, 0, 0, 8, 0, 0, 0, 1, 0, 0, 0]);
    slot.resize(SLOT, 0);
    seal(&mut slot, SLOT);
    slot
}

/// Returns a checkpoint. The log continues with the slot `next`.
///
/// # Panics
///
/// Panics if the changes are longer than 4 GiB.
#[must_use]
pub fn checkpoint(owner: [u8; 16], sequence: u64, next: u32, changes: &[Vec<u8>]) -> Vec<u8> {
    let bytes = changes.concat();
    let length = u32::try_from(bytes.len()).expect("few changes");
    let mut checkpoint = unit(*b"SPCHECK\0", owner, 0x50, 1, sequence);
    checkpoint.extend(crc32(&bytes).to_le_bytes());
    checkpoint.extend((length + 0x200).to_le_bytes());
    checkpoint.extend(next.to_le_bytes());
    checkpoint.extend([0; 4]);
    checkpoint.extend(0x200_u64.to_le_bytes());
    checkpoint.extend(length.to_le_bytes());
    checkpoint.extend(count(changes));
    seal(&mut checkpoint, 0x50);
    checkpoint.resize(0x200, 0);
    checkpoint.extend(bytes);
    checkpoint
}

/// Encodes which units are set as lengths.
///
/// # Panics
///
/// Panics if a run has more than 65535 units.
#[must_use]
pub fn lengths(units: &[bool]) -> Vec<u8> {
    let runs = units.chunk_by(|left, right| left == right);
    runs.flat_map(|run| {
        let length = u16::try_from(run.len()).expect("a short run");
        (length | u16::from(run[0]) << 15).to_le_bytes()
    })
    .collect()
}

fn padded(mut change: Vec<u8>) -> Vec<u8> {
    change.resize(change.len().next_multiple_of(8), 0);
    change
}

/// A change of the valid data table.
///
/// # Panics
///
/// Panics if the data is longer than 64 KiB.
#[must_use]
pub fn stripes(offset: u64, encoding: u16, data: &[u8]) -> Vec<u8> {
    let mut change = offset.to_le_bytes().to_vec();
    change.extend(encoding.to_le_bytes());
    change.extend(u16::try_from(data.len()).expect("short").to_le_bytes());
    change.extend(data);
    padded(change)
}

/// A change of a line of the cache.
///
/// # Panics
///
/// Panics if the data is longer than 64 KiB.
#[must_use]
pub fn line(offset: u64, number: u32, encoding: u16, data: &[u8]) -> Vec<u8> {
    let mut change = offset.to_le_bytes().to_vec();
    change.extend(number.to_le_bytes());
    change.extend(encoding.to_le_bytes());
    change.extend(u16::try_from(data.len()).expect("short").to_le_bytes());
    change.extend(data);
    padded(change)
}
