//! Reads the recorded metadata of real pools (testdata/gen-fixtures.sh).
//!
//! A file has the pages of one disk that another program read or that changed. The
//! format is: `SSFIXT01`, the length of the disk, the number of pages, and for each
//! page its offset, its length and its bytes. The other pages read as zeros.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::Value;

use super::disk::Sparse;
use super::log;
use super::record::{Store, holders};
use super::{Opened, read_member};

/// The distance between a partition and its data area, and an extent of Windows 11.
const DATA: u64 = 0x2000_0000;
pub const SLAB: u64 = 0x1000_0000;
const STATE_SLOT: u64 = 4 << 20;

/// The disks of a pool, and what Windows told about it.
pub struct Fixture {
    pub name: String,
    pub manifest: Value,
    pub disks: Vec<Sparse>,
    /// The offset and the length of each page, for each disk.
    pages: Vec<Vec<(u64, usize)>>,
}

/// What a record of a virtual disk has that the tests need.
struct SpaceFields {
    guid: [u8; 16],
    slot: u32,
}

/// Returns the directories of all pools below `part`, or `None` if nobody made the
/// fixtures.
pub fn pools(part: &str) -> Option<Vec<PathBuf>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/testfs-pools");
    if !root.is_dir() {
        eprintln!("testdata/gen-fixtures.sh makes the fixtures of this test");
        return None;
    }
    let mut pools = Vec::new();
    let mut queue = vec![root.join(part)];
    while let Some(directory) = queue.pop() {
        for entry in fs::read_dir(&directory).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                queue.push(path);
            } else if path.ends_with("disk0.fixture") {
                pools.push(directory.clone());
            }
        }
    }
    pools.sort();
    assert_ne!(pools, [] as [PathBuf; 0]);
    Some(pools)
}

fn number<const N: usize>(bytes: &[u8], offset: usize) -> u64 {
    let digits = bytes[offset..offset + N].iter().rev();
    digits.fold(0, |value, digit| value << 8 | u64::from(*digit))
}

fn json(path: &Path) -> Value {
    let text = fs::read_to_string(path).expect("a text");
    serde_json::from_str(text.trim_start_matches('\u{FEFF}')).expect("valid JSON")
}

impl Fixture {
    pub fn read(directory: &Path) -> Self {
        let mut disks = Vec::new();
        let mut pages = Vec::new();
        while let Ok(bytes) = fs::read(directory.join(format!("disk{}.fixture", disks.len()))) {
            assert!(bytes.starts_with(b"SSFIXT01"));
            let mut disk = Sparse::new(number::<8>(&bytes, 8), sector_size(&bytes));
            let mut found = Vec::new();
            let mut position = 20;
            for _ in 0..number::<4>(&bytes, 16) {
                let offset = number::<8>(&bytes, position);
                let length = usize::try_from(number::<4>(&bytes, position + 8)).expect("a page");
                disk.write(offset, &bytes[position + 12..][..length]);
                found.push((offset, length));
                position += 12 + length;
            }
            // Most fixtures do not have the first sector.
            let mut mbr = [0; 512];
            mbr[450] = 0xEE;
            mbr[454] = 1;
            mbr[510..].copy_from_slice(&[0x55, 0xAA]);
            disk.write(0, &mbr);
            disks.push(disk);
            pages.push(found);
        }
        Self {
            name: directory
                .components()
                .rev()
                .take(2)
                .map(|part| part.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(" of "),
            manifest: json(&directory.join("manifest.json")),
            disks,
            pages,
        }
    }

    /// The start of the partition of a disk.
    fn partition(&self, disk: usize) -> Option<u64> {
        let mut pages = self.pages[disk].iter();
        pages
            .find(|(offset, _)| self.disks[disk].read(*offset, 8) == b"SPACEDB ")
            .map(|(offset, _)| *offset)
    }

    /// The offset of an extent, from the offset that Windows tells.
    pub fn place(&self, disk: usize, physical: u64) -> u64 {
        self.partition(disk).expect("a disk of a pool") + DATA + physical
    }

    /// Adds the state databases that the recorder left out: each one tells that all
    /// columns are good. They are at the start of the data area.
    pub fn add_states(&mut self) {
        let Some(spaces) = self.newest_spaces() else {
            return;
        };
        let guids: Vec<_> = (0..self.disks.len())
            .filter_map(|disk| {
                let header = self.disks[disk].read(self.partition(disk)?, 64);
                Some(header[0x30..0x40].try_into().expect("16 bytes"))
            })
            .collect();
        for space in spaces.iter().filter(|space| space.slot != u32::MAX) {
            let offset = DATA + u64::from(space.slot) * STATE_SLOT;
            let partitions: Vec<_> = (0..self.disks.len())
                .filter_map(|disk| Some((disk, self.partition(disk)? + offset)))
                .collect();
            let is_there =
                |&(disk, offset): &(usize, u64)| self.disks[disk].read(offset, 4) == b"SDBC";
            if partitions.iter().any(is_there) {
                continue;
            }
            let store = Store {
                owner: space.guid,
                blocks: 0x1_0000,
                status: 1,
                sequences: [1, 1],
                records: vec![holders(&guids)],
            };
            for (disk, offset) in partitions {
                self.disks[disk].write(offset, &store.bytes());
            }
        }
    }

    /// Replaces the logs by ones that tell that all stripes are valid and that the
    /// caches are empty. Most fixtures do not have all pages of the logs.
    pub fn reset_logs(&mut self) {
        for (disk, pages) in self.disks.iter_mut().zip(&self.pages) {
            for &(offset, length) in pages {
                let signature = disk.read(offset, 8);
                if signature == *b"SPSLOT\0\0" || signature == *b"SPCHECK\0" {
                    disk.write(offset, &vec![0; length]);
                }
            }
            for &(offset, _) in pages {
                let header = disk.read(offset, 96);
                let owner = header[8..24].try_into().expect("16 bytes");
                let owner = log::mixed_endian(owner);
                let slot = if header.starts_with(&log::CACHE) {
                    log::marker(owner, 1)
                } else if header.starts_with(&log::VALID_DATA) {
                    let group = number::<8>(&header, 0x50);
                    // A tier or a disk that grew can have more groups than the header.
                    let changes: Vec<_> = (0..number::<4>(&header, 0x5C))
                        .map(|index| log::stripes(index * group, 3, &[]))
                        .collect();
                    log::slot(owner, 1, &changes)
                } else {
                    continue;
                };
                disk.write(offset + number::<8>(&header, 0x30), &slot);
            }
        }
    }

    /// Reads the virtual disks of the newest database.
    fn newest_spaces(&self) -> Option<Vec<SpaceFields>> {
        let stores = (0..self.disks.len()).filter_map(|disk| {
            let start = self.partition(disk)? + 0x1000;
            let header = self.disks[disk].read(start, 512);
            let used = u32::from_be_bytes(header[0x28..0x2C].try_into().expect("4 bytes"));
            header.starts_with(b"SDBC").then(|| {
                let blocks = self.disks[disk].read(start, used as usize * 64);
                (header[0x40..0x48].to_vec(), blocks)
            })
        });
        let (_, blocks) = stores.max()?;
        let mut records = BTreeMap::<u32, BTreeMap<u16, &[u8]>>::new();
        for block in blocks.chunks(64).skip(8) {
            let id = u32::from_be_bytes(block[8..12].try_into().expect("4 bytes"));
            let index = u16::from_be_bytes([block[12], block[13]]);
            if id != 0 {
                records.entry(id).or_default().insert(index, &block[16..]);
            }
        }
        let records = records.values().map(|parts| {
            let parts: Vec<_> = parts.values().copied().collect();
            parts.concat()
        });
        Some(
            records
                .filter(|record| record[0] == 3)
                .map(|record| SpaceFields::parse(&record[8..]))
                .collect(),
        )
    }

    /// Reads the metadata, and returns the index of each disk that has some.
    pub fn open(self) -> (Opened, Vec<usize>) {
        let mut indexes = Vec::new();
        let mut opened = Opened {
            disks: Vec::new(),
            members: Vec::new(),
        };
        for (index, disk) in self.disks.into_iter().enumerate() {
            let member = read_member(&disk);
            if let Some(member) = member.unwrap_or_else(|error| panic!("{}: {error}", self.name)) {
                indexes.push(index);
                opened.members.push(member);
                opened.disks.push(Arc::new(disk));
            }
        }
        (opened, indexes)
    }
}

/// Finds the sector size from the place of the partition table.
fn sector_size(bytes: &[u8]) -> u32 {
    let first = bytes.windows(8).position(|part| part == b"EFI PART");
    let first = first.expect("a partition table");
    // It is at the start of its page, or in the page with the start of the disk.
    if number::<8>(bytes, first - 12) == 4096 || first == 32 + 4096 {
        4096
    } else {
        512
    }
}

impl SpaceFields {
    fn parse(mut fields: &[u8]) -> Self {
        let mut take = |count: usize| {
            let (field, rest) = fields.split_at(count);
            fields = rest;
            field
        };
        let skip_number = |take: &mut dyn FnMut(usize) -> Vec<u8>| {
            let length = take(1)[0];
            let digits = take(usize::from(length));
            digits
                .iter()
                .fold(0_u64, |value, digit| value << 8 | u64::from(*digit))
        };
        let mut take = |count: usize| take(count).to_vec();
        skip_number(&mut take);
        skip_number(&mut take);
        let guid = take(16).try_into().expect("16 bytes");
        for _ in 0..2 {
            let length = take(2);
            take(usize::from(u16::from_be_bytes([length[0], length[1]])) * 2);
        }
        take(3);
        skip_number(&mut take);
        let slot = skip_number(&mut take);
        Self {
            guid,
            slot: u32::try_from(slot).expect("32 bits"),
        }
    }
}
