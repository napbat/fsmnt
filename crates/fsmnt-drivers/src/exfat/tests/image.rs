//! Builds a minimal but structurally valid exFAT volume in memory.
//!
//! Layout (512-byte sectors and 512-byte clusters, 103 sectors):
//!
//! | Region        | Location                                    |
//! |---------------|---------------------------------------------|
//! | Boot sector   | sector 0                                    |
//! | FAT           | sector 1                                    |
//! | Cluster heap  | sector 3 onwards (cluster 2 = first)        |
//! | Root dir      | cluster 2                                   |
//! | Bitmap        | cluster 3                                   |
//! | Up-case table | cluster 4                                   |
//! | `hello.txt`   | cluster 5                                   |
//! | `subdir`      | cluster 6, holding `inner.txt`              |
//! | `inner.txt`   | cluster 7                                   |
//!
//! The up-case table is the identity mapping, so name matching is
//! effectively case-sensitive here; the case-insensitivity of a real
//! volume comes from its own table and is the parser's concern.

use alloc::vec;
use alloc::vec::Vec;

use fs_exfat::{
    DIR_ENTRY_SIZE, ENTRY_TYPE_BITMAP, ENTRY_TYPE_FILE, ENTRY_TYPE_NAME, ENTRY_TYPE_STREAM,
    ENTRY_TYPE_UPCASE, ExFatFileAttributes, compute_name_hash, compute_upcase_checksum,
};

pub const BYTES_PER_SECTOR: usize = 512;
pub const CLUSTER_SIZE: usize = 512;
pub const CLUSTER_HEAP_OFFSET: usize = 3 * BYTES_PER_SECTOR;
pub const CLUSTER_COUNT: u32 = 100;
const TOTAL_SECTORS: usize = 103;

const ROOT_CLUSTER: u32 = 2;
const BITMAP_CLUSTER: u32 = 3;
const UPCASE_CLUSTER: u32 = 4;
pub const HELLO_CLUSTER: u32 = 5;
const SUBDIR_CLUSTER: u32 = 6;
const INNER_CLUSTER: u32 = 7;
/// Clusters 2..=7, the ones the bitmap marks as allocated.
const ALLOCATED_CLUSTERS: u8 = 0b0011_1111;

pub const HELLO_TEXT: &[u8] = b"Hello, exFAT!";
pub const INNER_TEXT: &[u8] = b"inner";

/// DOS packed date for 2023-06-15.
pub const DATE: u16 = ((2023 - 1980) << 9) | (6 << 5) | 15;
/// DOS packed time for 12:00:00.
pub const TIME: u16 = 12 << 11;

/// The identity up-case table, in the on-disk compressed form:
/// a `0xFFFF` marker, a skip of 65535 entries, then U+FFFF
/// mapping to itself.
const UPCASE_DATA: &[u8] = &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];

/// End-of-chain marker for a FAT entry.
const FAT_EOC: u32 = 0xFFFF_FFFF;

/// Byte offset of `cluster` within the image.
fn cluster_offset(cluster: u32) -> usize {
    let index = usize::try_from(cluster).expect("cluster fits in usize");
    CLUSTER_HEAP_OFFSET + (index - 2) * CLUSTER_SIZE
}

/// The entry-set checksum: a rotate-right-with-carry accumulator
/// over every byte of the set except the checksum field itself.
fn set_checksum(entries: &[u8]) -> u16 {
    let mut checksum: u16 = 0;
    for (i, &byte) in entries.iter().enumerate() {
        if i == 2 || i == 3 {
            continue;
        }
        let carry: u16 = if checksum & 1 == 0 { 0 } else { 0x8000 };
        checksum = carry
            .wrapping_add(checksum >> 1)
            .wrapping_add(u16::from(byte));
    }
    checksum
}

fn write_boot_sector(image: &mut [u8]) {
    image[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    image[3..11].copy_from_slice(b"EXFAT   ");
    // 0x0B..0x40 must stay zero.
    let volume_length = u64::try_from(TOTAL_SECTORS).expect("sector count fits in u64");
    image[0x48..0x50].copy_from_slice(&volume_length.to_le_bytes());
    image[0x50..0x54].copy_from_slice(&1u32.to_le_bytes()); // FAT offset
    image[0x54..0x58].copy_from_slice(&1u32.to_le_bytes()); // FAT length
    image[0x58..0x5C].copy_from_slice(&3u32.to_le_bytes()); // heap offset
    image[0x5C..0x60].copy_from_slice(&CLUSTER_COUNT.to_le_bytes());
    image[0x60..0x64].copy_from_slice(&ROOT_CLUSTER.to_le_bytes());
    image[0x64..0x68].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // serial
    image[0x68..0x6A].copy_from_slice(&0x0100u16.to_le_bytes()); // revision 1.0
    image[0x6C] = 9; // bytes-per-sector shift
    image[0x6D] = 0; // sectors-per-cluster shift
    image[0x6E] = 1; // number of FATs
    image[0x6F] = 0x80; // drive select
    image[0x70] = 50; // percent in use
    image[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
    // The VBR checksum sectors are left zero: the parser records
    // the mismatch but still opens the volume.
}

fn set_fat_entry(image: &mut [u8], cluster: u32, value: u32) {
    let index = usize::try_from(cluster).expect("cluster fits in usize");
    let offset = BYTES_PER_SECTOR + index * 4;
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn write_bitmap_entry(image: &mut [u8], offset: usize, length: u64) {
    image[offset] = ENTRY_TYPE_BITMAP;
    image[offset + 1] = 0; // the first (and only) bitmap
    image[offset + 20..offset + 24].copy_from_slice(&BITMAP_CLUSTER.to_le_bytes());
    image[offset + 24..offset + 32].copy_from_slice(&length.to_le_bytes());
}

fn write_upcase_entry(image: &mut [u8], offset: usize) {
    let length = u64::try_from(UPCASE_DATA.len()).expect("table length fits in u64");
    image[offset] = ENTRY_TYPE_UPCASE;
    image[offset + 4..offset + 8]
        .copy_from_slice(&compute_upcase_checksum(UPCASE_DATA).to_le_bytes());
    image[offset + 20..offset + 24].copy_from_slice(&UPCASE_CLUSTER.to_le_bytes());
    image[offset + 24..offset + 32].copy_from_slice(&length.to_le_bytes());
}

/// One file or directory to place in a directory's dirent blocks.
struct EntrySpec<'a> {
    name: &'a str,
    first_cluster: u32,
    data_length: u64,
    attributes: ExFatFileAttributes,
}

/// Writes a three-entry set (file + stream extension + name).
fn write_entry_set(image: &mut [u8], offset: usize, spec: &EntrySpec<'_>) {
    let name: Vec<u16> = spec.name.encode_utf16().collect();
    assert!(name.len() <= 15, "test names fit one file-name entry");

    let mut raw = [0u8; 3 * DIR_ENTRY_SIZE];
    raw[0] = ENTRY_TYPE_FILE;
    raw[1] = 2; // two secondary entries follow
    raw[4..6].copy_from_slice(&spec.attributes.bits().to_le_bytes());
    raw[8..10].copy_from_slice(&TIME.to_le_bytes()); // create time
    raw[10..12].copy_from_slice(&DATE.to_le_bytes()); // create date
    raw[12..14].copy_from_slice(&TIME.to_le_bytes()); // modify time
    raw[14..16].copy_from_slice(&DATE.to_le_bytes()); // modify date
    raw[16..18].copy_from_slice(&TIME.to_le_bytes()); // access time
    raw[18..20].copy_from_slice(&DATE.to_le_bytes()); // access date

    raw[32] = ENTRY_TYPE_STREAM;
    raw[33] = 0x01; // AllocationPossible; the FAT chain is in use
    raw[35] = u8::try_from(name.len()).expect("name length fits in u8");
    raw[36..38].copy_from_slice(&compute_name_hash(&name).to_le_bytes());
    raw[40..48].copy_from_slice(&spec.data_length.to_le_bytes()); // valid length
    raw[52..56].copy_from_slice(&spec.first_cluster.to_le_bytes());
    raw[56..64].copy_from_slice(&spec.data_length.to_le_bytes());

    raw[64] = ENTRY_TYPE_NAME;
    for (i, &unit) in name.iter().enumerate() {
        raw[66 + i * 2..68 + i * 2].copy_from_slice(&unit.to_le_bytes());
    }

    let checksum = set_checksum(&raw);
    raw[2..4].copy_from_slice(&checksum.to_le_bytes());
    image[offset..offset + raw.len()].copy_from_slice(&raw);
}

/// Builds the image described in the module docs.
pub fn build() -> Vec<u8> {
    let mut image = vec![0u8; TOTAL_SECTORS * BYTES_PER_SECTOR];
    write_boot_sector(&mut image);

    // Every allocated cluster is a one-cluster chain.
    for cluster in 0..=INNER_CLUSTER {
        set_fat_entry(&mut image, cluster, FAT_EOC);
    }

    let root = cluster_offset(ROOT_CLUSTER);
    let bitmap_length = u64::from(CLUSTER_COUNT).div_ceil(8);
    write_bitmap_entry(&mut image, root, bitmap_length);
    write_upcase_entry(&mut image, root + DIR_ENTRY_SIZE);
    write_entry_set(
        &mut image,
        root + 2 * DIR_ENTRY_SIZE,
        &EntrySpec {
            name: "hello.txt",
            first_cluster: HELLO_CLUSTER,
            data_length: HELLO_TEXT.len() as u64,
            attributes: ExFatFileAttributes::ARCHIVE,
        },
    );
    write_entry_set(
        &mut image,
        root + 5 * DIR_ENTRY_SIZE,
        &EntrySpec {
            name: "subdir",
            first_cluster: SUBDIR_CLUSTER,
            data_length: CLUSTER_SIZE as u64,
            attributes: ExFatFileAttributes::DIRECTORY,
        },
    );

    write_entry_set(
        &mut image,
        cluster_offset(SUBDIR_CLUSTER),
        &EntrySpec {
            name: "inner.txt",
            first_cluster: INNER_CLUSTER,
            data_length: INNER_TEXT.len() as u64,
            attributes: ExFatFileAttributes::ARCHIVE
                | ExFatFileAttributes::READ_ONLY
                | ExFatFileAttributes::HIDDEN
                | ExFatFileAttributes::SYSTEM,
        },
    );

    image[cluster_offset(BITMAP_CLUSTER)] = ALLOCATED_CLUSTERS;

    let upcase = cluster_offset(UPCASE_CLUSTER);
    image[upcase..upcase + UPCASE_DATA.len()].copy_from_slice(UPCASE_DATA);

    let hello = cluster_offset(HELLO_CLUSTER);
    image[hello..hello + HELLO_TEXT.len()].copy_from_slice(HELLO_TEXT);

    let inner = cluster_offset(INNER_CLUSTER);
    image[inner..inner + INNER_TEXT.len()].copy_from_slice(INNER_TEXT);

    image
}
