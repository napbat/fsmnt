use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_testkit::Cursor;

use super::*;
use crate::io::NoProgress;

const BLOCK: usize = 4096;
const DIRECTORY: u32 = 12;

/// A volume whose blocks are directory blocks. Each one has an entry, whose
/// inode number is the block number.
fn volume(blocks: u32) -> (Ext, Vec<u8>) {
    let ext = Ext {
        blocks_count: u64::from(blocks),
        ..Ext::single_group_for_test()
    };
    let mut disk = Vec::new();
    for block in 0..blocks {
        disk.extend_from_slice(&block.to_le_bytes());
        disk.extend_from_slice(&4096_u16.to_le_bytes());
        disk.extend_from_slice(&[1, 0, b'f']);
        disk.resize((block as usize + 1) * BLOCK, 0);
    }
    (ext, disk)
}

/// The record of an inode whose `i_block` starts with `root`.
fn directory(ext: &Ext, blocks: usize, flags: InodeFlags, root: &[u32]) -> Vec<u8> {
    let size = u32::try_from(blocks * BLOCK).expect("fits");
    let mut record = vec![0; usize::from(ext.inode_size)];
    record[..2].copy_from_slice(&0x41ED_u16.to_le_bytes());
    record[0x04..0x08].copy_from_slice(&size.to_le_bytes());
    record[0x20..0x24].copy_from_slice(&flags.bits().to_le_bytes());
    for (word, value) in record[0x28..0x64]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(root)
    {
        word.copy_from_slice(&value.to_le_bytes());
    }
    record
}

/// The inode numbers of the entries in order, and whether the directory is
/// damaged.
fn scan(ext: &Ext, disk: Vec<u8>, record: &[u8], times: usize) -> (Vec<u32>, usize) {
    let length = u64::try_from(disk.len()).expect("fits");
    let mut fs = Cursor::new(disk);
    let mut directories = ext.directory_scan(length);
    for _ in 0..times {
        directories
            .add(ext.parse_inode(DIRECTORY, record).expect("an inode"))
            .expect("memory");
    }
    let mut found = Vec::new();
    let damaged = directories
        .locate(&mut fs)
        .expect("memory")
        .for_each(&mut fs, &mut NoProgress, |entry| {
            assert_eq!((entry.directory, entry.name), (DIRECTORY, &b"f"[..]));
            found.push(entry.inode_number);
        })
        .expect("a scan");
    (found, damaged.len())
}

const MAGIC: u32 = 0xF30A;

#[test]
fn extents_are_read_in_the_order_of_the_disk_and_a_hole_is_damage() {
    let (ext, disk) = volume(40);
    // Blocks 0 and 1 at 30, and block 2 at 20.
    let root = [MAGIC | 2 << 16, 4, 0, 0, 2, 30, 2, 1, 20];
    let record = directory(&ext, 3, InodeFlags::EXTENTS_FL, &root);
    assert_eq!(
        scan(&ext, disk.clone(), &record, 1),
        ([20, 30, 31].into(), 0)
    );
    // The same with a hole before the last block.
    let root = [MAGIC | 2 << 16, 4, 0, 0, 2, 30, 3, 1, 20];
    let record = directory(&ext, 4, InodeFlags::EXTENTS_FL, &root);
    assert_eq!(scan(&ext, disk, &record, 1), ([20, 30, 31].into(), 1));
}

#[test]
fn a_damaged_extent_tree_ends() {
    let (ext, mut disk) = volume(40);
    // The child of the root is its own child.
    let node = [MAGIC | 1 << 16, (1 << 16) + 340, 0, 0, 7, 0];
    for (word, value) in disk[7 * BLOCK..]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(node)
    {
        word.copy_from_slice(&value.to_le_bytes());
    }
    let root = [MAGIC | 1 << 16, 1 << 16 | 4, 0, 0, 7, 0];
    let record = directory(&ext, 4, InodeFlags::EXTENTS_FL, &root);
    assert_eq!(scan(&ext, disk.clone(), &record, 1), (Vec::new(), 1));
    // Extents that go back.
    let root = [MAGIC | 2 << 16, 4, 0, 0, 2, 30, 1, 1, 20];
    let record = directory(&ext, 3, InodeFlags::EXTENTS_FL, &root);
    assert_eq!(scan(&ext, disk, &record, 1), ([30, 31].into(), 1));
}

#[test]
fn directories_cannot_have_more_blocks_than_the_volume() {
    let (ext, disk) = volume(40);
    let root = [MAGIC | 1 << 16, 4, 0, 0, 30, 5];
    let record = directory(&ext, 30, InodeFlags::EXTENTS_FL, &root);
    let (found, damaged) = scan(&ext, disk, &record, 1000);
    assert_eq!((found.len(), damaged), (30, 999));
}

#[test]
fn a_block_map_has_indirect_blocks() {
    let (ext, mut disk) = volume(40);
    // Block 13 is a hole of the indirect list.
    for (word, value) in disk[38 * BLOCK..]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([25_u32, 0, 26])
    {
        word.copy_from_slice(&value.to_le_bytes());
    }
    disk[38 * BLOCK + 12..39 * BLOCK].fill(0);
    let root: Vec<u32> = (1..=12).chain([38]).collect();
    let record = directory(&ext, 13, InodeFlags::empty(), &root);
    let expected: Vec<u32> = (1..=12).chain([25]).collect();
    assert_eq!(scan(&ext, disk.clone(), &record, 1), (expected.clone(), 0));
    let record = directory(&ext, 15, InodeFlags::empty(), &root);
    let expected = expected.into_iter().chain([26]).collect();
    assert_eq!(scan(&ext, disk, &record, 1), (expected, 1));
}

#[test]
fn the_scan_finds_the_names_of_each_directory() {
    for name in ["ext2.img", "ext4.img", "ext4-fscrypt.img"] {
        if !crate::test_support::fixture_available(name) {
            continue;
        }
        let mut fs = crate::test_support::load_image(name);
        let ext = Ext::new(&mut fs).expect("open");
        let length = ext.size();
        let mut numbers = Vec::new();
        let mut directories = ext.directory_scan(length);
        let unreadable = ext
            .inode_scan(length)
            .expect("memory")
            .for_each(&mut fs, &mut NoProgress, |inode| {
                if inode.is_directory() {
                    numbers.push(inode.inode_number());
                    directories.add(inode).expect("memory");
                }
            })
            .expect("a scan");
        assert_eq!(unreadable, 0, "{name}");

        let mut found: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
        let damaged = directories
            .locate(&mut fs)
            .expect("memory")
            .for_each(&mut fs, &mut NoProgress, |entry| {
                found
                    .entry(entry.directory)
                    .or_default()
                    .push(entry.name.to_vec());
            })
            .expect("a scan");
        assert!(damaged.is_empty(), "{name}: {damaged:?}");

        for number in numbers {
            let mut expected = Vec::new();
            let mut directory = ext.directory_at(number);
            let mut entries = directory.raw_entries(&mut fs).expect("a directory");
            while let Some(entry) = entries.try_next(&mut fs).expect("an entry") {
                expected.push(entry.name_nokey_encoded().expect("memory"));
            }
            expected.sort();
            let mut names = found.remove(&number).unwrap_or_default();
            names.sort();
            assert_eq!(names, expected, "{name}: {number}");
        }
    }
}
