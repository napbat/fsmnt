//! Unit tests for VHDX layers in memory, without a file.

use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use super::format::{
    BAT_REGION_GUID, FILE_PARAMETERS_GUID, LOGICAL_SECTOR_SIZE_GUID, METADATA_REGION_GUID,
    PARENT_LOCATOR_GUID, PHYSICAL_SECTOR_SIZE_GUID, VHDX_LOCATOR_TYPE_GUID, VIRTUAL_DISK_ID_GUID,
    VIRTUAL_DISK_SIZE_GUID, checksum,
};
use super::*;
use crate::{ImageReader, ParentPathKind, VirtualDisk};

const MEGABYTE: usize = 1024 * 1024;
const SECTOR: usize = 512;
const DISK: usize = 8 * SECTOR;
const PARENT: Guid = Guid([0x71; 16]);

fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

fn put_u32(bytes: &mut [u8], offset: usize, value: usize) {
    let value = u32::try_from(value).expect("test value");
    put(bytes, offset, &value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], offset: usize, value: usize) {
    put(bytes, offset, &to_u64(value).to_le_bytes());
}

fn finish(bytes: &mut [u8]) {
    let sum = checksum(bytes, 4);
    put(bytes, 4, &sum.to_le_bytes());
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// A locator with the absolute path before the relative one.
fn locator() -> Vec<u8> {
    let pairs = [
        ("parent_linkage", format!("{{{PARENT}}}")),
        ("absolute_win32_path", r"C:\base.vhdx".to_string()),
        ("relative_path", r".\base.vhdx".to_string()),
    ];
    let mut bytes = vec![0; 20 + 12 * pairs.len()];
    put(&mut bytes, 0, &VHDX_LOCATOR_TYPE_GUID.0);
    bytes[18] = 3;
    for (index, (key, value)) in pairs.iter().enumerate() {
        for (field, text) in [(0, utf16(key)), (1, utf16(value))] {
            let start = bytes.len();
            put_u32(&mut bytes, 20 + 12 * index + 4 * field, start);
            let length = u16::try_from(text.len()).expect("a short text");
            put(
                &mut bytes,
                20 + 12 * index + 8 + 2 * field,
                &length.to_le_bytes(),
            );
            bytes.extend(text);
        }
    }
    bytes
}

/// A disk with one block. The block holds the sectors in `present`, and the bytes
/// of each are 0xAA.
fn image(guid: Guid, is_differencing: bool, present: u8) -> Vec<u8> {
    let mut image = vec![0; 6 * MEGABYTE];
    put(&mut image, 0, &SIGNATURE);
    for (sequence, offset) in [(1, 64 * 1024), (2, 128 * 1024)] {
        let header = &mut image[offset..offset + 4096];
        put(header, 0, b"head");
        header[8] = sequence;
        put(header, 32, &guid.0);
        header[66] = 1;
        finish(header);
    }

    let table = &mut image[192 * 1024..256 * 1024];
    put(table, 0, b"regi");
    table[8] = 2;
    for (entry, guid, offset) in [
        (16, BAT_REGION_GUID, 3 * MEGABYTE),
        (48, METADATA_REGION_GUID, 2 * MEGABYTE),
    ] {
        put(table, entry, &guid.0);
        put_u64(table, entry + 16, offset);
        put_u32(table, entry + 24, MEGABYTE);
        table[entry + 28] = 1;
    }
    finish(table);

    let metadata = &mut image[2 * MEGABYTE..3 * MEGABYTE];
    put(metadata, 0, b"metadata");
    let mut parameters = vec![0; 8];
    put_u32(&mut parameters, 0, MEGABYTE);
    parameters[4] = if is_differencing { 2 } else { 0 };
    let sector = 512_u32.to_le_bytes().to_vec();
    let mut items = vec![
        (FILE_PARAMETERS_GUID, 4, parameters),
        (
            VIRTUAL_DISK_SIZE_GUID,
            6,
            to_u64(DISK).to_le_bytes().to_vec(),
        ),
        (VIRTUAL_DISK_ID_GUID, 6, vec![1; 16]),
        (LOGICAL_SECTOR_SIZE_GUID, 6, sector.clone()),
        (PHYSICAL_SECTOR_SIZE_GUID, 6, sector),
    ];
    if is_differencing {
        items.push((PARENT_LOCATOR_GUID, 4, locator()));
    }
    metadata[10] = u8::try_from(items.len()).expect("few items");
    let mut start = 64 * 1024;
    for (index, (guid, flags, item)) in items.iter().enumerate() {
        let entry = 32 + 32 * index;
        put(metadata, entry, &guid.0);
        put_u32(metadata, entry + 16, start);
        put_u32(metadata, entry + 20, item.len());
        metadata[entry + 24] = *flags;
        put(metadata, start, item);
        start += item.len();
    }

    let state = if is_differencing { 7 } else { 6 };
    put_u64(&mut image, 3 * MEGABYTE, (4 << 20) | state);
    put_u64(&mut image, 3 * MEGABYTE + 4096 * 8, (5 << 20) | 6);
    for sector in 0..8 {
        if present & (1 << sector) != 0 {
            image[4 * MEGABYTE + sector * SECTOR..][..SECTOR].fill(0xaa);
        }
    }
    image[5 * MEGABYTE] = present;
    image
}

#[test]
fn a_disk_opens_from_a_reader() {
    let image = image(PARENT, false, 0b1000_0001);
    let reader = ImageReader::from_reader(image).expect("open");
    assert_eq!(reader.format(), ImageFormat::Vhdx);
    assert_eq!(reader.len(), to_u64(DISK));
    let mut read = vec![0xff; DISK];
    reader.read_exact_at(0, &mut read).expect("read");
    let mut expected = vec![0; DISK];
    expected[..SECTOR].fill(0xaa);
    expected[7 * SECTOR..].fill(0xaa);
    assert!(read == expected);
}

#[test]
fn a_differencing_disk_takes_the_other_sectors_from_its_parent() {
    let open = |image| VhdxLayer::open(image).expect("open");
    let child = open(image(Guid([0x72; 16]), true, 0b0000_0110));
    let paths = child.parent_paths().expect("it needs a parent");
    assert_eq!(
        paths.iter().map(|path| path.kind).collect::<Vec<_>>(),
        [ParentPathKind::Relative, ParentPathKind::Absolute]
    );

    let stranger = VirtualDisk::new(open(image(Guid([0x73; 16]), false, 0))).expect("whole");
    assert!(!child.accepts_parent(stranger.layer()));
    let parent = VirtualDisk::new(open(image(PARENT, false, 0b1000_0010))).expect("whole");
    let disk = VirtualDisk::with_parent(child, parent).expect("chain");
    let mut read = vec![0; DISK];
    disk.read_exact_at(0, &mut read).expect("read");
    let held: Vec<bool> = read
        .chunks(SECTOR)
        .map(|sector| sector[0] == 0xaa)
        .collect();
    assert_eq!(held, [false, true, true, false, false, false, false, true]);

    let alone = ImageReader::from_reader(image(Guid([0x72; 16]), true, 0));
    assert!(
        matches!(alone, Err(ImageError::ParentRequired)),
        "{alone:?}"
    );
}

#[test]
fn a_block_over_the_metadata_is_an_error() {
    let mut image = image(PARENT, false, 0);
    put_u64(&mut image, 3 * MEGABYTE, (2 << 20) | 6);
    let disk = ImageReader::from_reader(image).expect("open");
    let error = disk.read_at(0, &mut [0; 16]);
    assert!(error.is_err(), "{error:?}");
}
