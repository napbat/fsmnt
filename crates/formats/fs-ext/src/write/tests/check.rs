//! Checks the structures of a whole volume against each other, as `e2fsck`
//! does.

use std::collections::BTreeMap;

use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_testkit::Cursor;

use crate::block_group::{SystemBlocks, allocation_units_in_group};
use crate::extent::{ExtentAllocation, collect_tagged_extent_blocks_into};
use crate::inode::InodeFlags;
use crate::orphan::walk_indirect_map;
use crate::{ChecksumState, Ext, ExtInode};
use fsmnt_parser_core::bytes::le_u32;

type Source = Cursor<Vec<u8>>;

/// The blocks that an inode uses, without the one for its attributes.
fn blocks_of(ext: &Ext, fs: &mut Source, inode: &ExtInode<'_>) -> Vec<u64> {
    let (number, map) = (inode.inode_number(), inode.i_block());
    let mut blocks = Vec::new();
    if !inode.maps_blocks() {
        return blocks;
    }
    if inode.flags().contains(InodeFlags::EXTENTS_FL) {
        let mut tagged = Vec::new();
        collect_tagged_extent_blocks_into(ext, fs, number, inode.generation(), &map, &mut tagged)
            .unwrap();
        for allocation in tagged {
            match allocation {
                ExtentAllocation::Data {
                    physical_start,
                    block_len,
                    ..
                } => blocks.extend(physical_start..physical_start + u64::from(block_len)),
                ExtentAllocation::IndexBlock(block) => blocks.push(block),
            }
        }
    } else {
        for run in walk_indirect_map(ext, fs, number, &map, 0)
            .unwrap()
            .freed_runs
        {
            blocks.extend(run.physical_start..run.physical_start + u64::from(run.block_len));
        }
    }
    blocks
}

fn bitmap(ext: &Ext, image: &[u8], block: u64) -> Vec<u8> {
    let size = ext.block_size() as usize;
    image[usize::try_from(block).unwrap() * size..][..size].to_vec()
}

/// Counts the names of each inode, and checks that `..` leads to the parent.
fn names(ext: &Ext, fs: &mut Source) -> BTreeMap<u32, u16> {
    let mut links = BTreeMap::from([(2, 2)]);
    let mut queue = vec![2];
    while let Some(directory) = queue.pop() {
        let mut children = Vec::new();
        let mut entries = ext.directory_at(directory).raw_entries(fs).unwrap();
        while let Some(entry) = entries.try_next(fs).unwrap() {
            let name = entry.name_bytes().to_vec();
            children.push((entry.inode_number(), entry.file_type(), name));
        }
        for (child, file_type, name) in children {
            let found = ext.directory_at(directory).lookup(fs, &name).unwrap();
            assert_eq!(
                found.inode_number, child,
                "the index leads to another entry"
            );
            let inode = ext.inode(fs, child).unwrap();
            let expected = if ext.has_filetype() {
                super::super::directory::entry_type(inode.mode())
            } else {
                0
            };
            assert_eq!(file_type, expected, "the type in an entry");
            *links.entry(child).or_insert(0) += 1;
            if inode.is_directory() {
                *links.get_mut(&child).unwrap() += 1;
                *links.get_mut(&directory).unwrap() += 1;
                queue.push(child);
                let mut file = [0; 24];
                if !inode.flags().contains(InodeFlags::INLINE_DATA_FL) {
                    let stream = inode.open_data_stream().unwrap().into_positioned();
                    stream.read_at(ext, fs, 0, &mut file).unwrap();
                    assert_eq!((le_u32(&file, 0), le_u32(&file, 12)), (child, directory));
                }
            }
        }
    }
    links
}

/// Panics if the volume has an error.
pub(super) fn check(image: &[u8]) {
    let mut fs = Cursor::new(image.to_vec());
    let ext = Ext::new(&mut fs).unwrap();
    assert_ne!(ext.superblock_checksum(), ChecksumState::Invalid);
    assert!(
        ext.group_checksums()
            .all(|state| state != ChecksumState::Invalid)
    );
    let superblock = &image[1024..2048];
    assert_eq!(superblock[0x3A] & 3, 1, "the state of the volume");
    assert_eq!(le_u32(superblock, 0xE8), 0, "the list of orphans");
    assert_eq!(u64::from(le_u32(superblock, 0x0C)), ext.free_blocks());
    assert_eq!(u64::from(le_u32(superblock, 0x10)), ext.free_inodes());

    let links = names(&ext, &mut fs);
    let mut users: BTreeMap<u64, u32> = BTreeMap::new();
    let mut directories = vec![0; ext.group_count() as usize];
    for (group, descriptor) in (0..ext.group_count()).zip(&ext.group_descs) {
        let has_bitmap = descriptor.flags & 1 == 0;
        let bits = bitmap(&ext, image, descriptor.inode_bitmap);
        let mut free = 0;
        for index in 0..ext.inodes_per_group() {
            let number = group * ext.inodes_per_group() + index + 1;
            let used = has_bitmap && bits[index as usize / 8] & (1 << (index % 8)) != 0;
            free += u32::from(!used);
            let inode = ext.inode(&mut fs, number).unwrap();
            let is_file = number == 2 || number >= ext.first_inode();
            if !used || is_file {
                let expected = links.get(&number).copied().unwrap_or(0);
                assert_eq!(inode.links_count(), expected, "the links of inode {number}");
                assert_eq!(used, expected > 0, "the bitmap bit of inode {number}");
            }
            if inode.links_count() == 0 {
                continue;
            }
            assert_ne!(inode.checksum_state(), ChecksumState::Invalid);
            if inode.is_directory() {
                directories[group as usize] += 1;
            }
            let mut blocks = blocks_of(&ext, &mut fs, &inode);
            if inode.xattr_block_number() != 0 {
                blocks.push(inode.xattr_block_number());
            }
            let bytes = blocks.len() as u64 * u64::from(ext.block_size());
            if !inode.flags().contains(InodeFlags::INLINE_DATA_FL) {
                assert_eq!(
                    inode.allocated_bytes(),
                    Some(bytes),
                    "the blocks of {number}"
                );
            }
            for block in blocks {
                assert!(
                    users.insert(block, number).is_none(),
                    "block {block} belongs to two files"
                );
            }
        }
        assert_eq!(descriptor.free_inodes_count, free, "free inodes of {group}");
    }
    let system = SystemBlocks::new(&ext, []).unwrap();
    for (group, descriptor) in (0..ext.group_count()).zip(&ext.group_descs) {
        let first =
            u64::from(ext.first_data_block) + u64::from(group) * u64::from(ext.blocks_per_group);
        let bits = bitmap(&ext, image, descriptor.block_bitmap);
        let mut free = 0;
        for index in 0..allocation_units_in_group(&ext, group) {
            let block = first + index;
            let used = users.contains_key(&block) || system.first_in(block, 1).is_some();
            free += u32::from(!used);
            if descriptor.flags & 2 == 0 {
                let bit = bits[usize::try_from(index / 8).unwrap()] & (1 << (index % 8)) != 0;
                assert_eq!(bit, used, "the bitmap bit of block {block}");
            }
        }
        assert_eq!(descriptor.free_blocks_count, free, "free blocks of {group}");
        assert_eq!(descriptor.used_dirs_count, directories[group as usize]);
    }
}
