//! Makes small empty volumes, as `mke2fs` does.

use crate::checksum::{
    compute_bitmap_csum, compute_group_descriptor_csum_crc16, compute_group_descriptor_csum_crc32c,
    compute_inode_csum, compute_superblock_csum, crc32c_update,
};
use crate::feature_flags::{CompatFeatures, IncompatFeatures, RoCompatFeatures};
use crate::orphan::mutator::{DirEntryBytes, stamp_dir_tail, write_dir_entry_at};

const UUID: [u8; 16] = *b"a volume in test";
const INODES: u32 = 128;
const JOURNAL_BLOCKS: u32 = 1024;
const TIME: u32 = 1_600_000_000;
const SUPERBLOCK: usize = 1024;

/// The features of a volume.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is a feature that a volume can have"
)]
pub(super) struct Layout {
    pub(super) block_size: u32,
    pub(super) groups: u32,
    pub(super) blocks_per_group: u32,
    pub(super) inode_size: u32,
    pub(super) journal: bool,
    pub(super) extents: bool,
    pub(super) checksums: bool,
    /// The older checksums of the groups only.
    pub(super) group_checksums: bool,
    pub(super) is_64bit: bool,
    pub(super) filetype: bool,
}

/// A volume for each combination of features that the writer treats in another
/// way.
pub(super) const LAYOUTS: [Layout; 6] = [EXT2, EXT3, EXT4, OLD_EXT4, NO_JOURNAL, LARGE_BLOCKS];

pub(super) const EXT2: Layout = Layout {
    block_size: 1024,
    groups: 3,
    blocks_per_group: 2048,
    inode_size: 128,
    journal: false,
    extents: false,
    checksums: false,
    group_checksums: false,
    is_64bit: false,
    filetype: false,
};
pub(super) const EXT3: Layout = Layout {
    journal: true,
    inode_size: 256,
    filetype: true,
    ..EXT2
};
pub(super) const EXT4: Layout = Layout {
    extents: true,
    checksums: true,
    is_64bit: true,
    ..EXT3
};
pub(super) const OLD_EXT4: Layout = Layout {
    checksums: false,
    group_checksums: true,
    is_64bit: false,
    ..EXT4
};
pub(super) const NO_JOURNAL: Layout = Layout {
    journal: false,
    ..EXT4
};
pub(super) const LARGE_BLOCKS: Layout = Layout {
    block_size: 4096,
    ..EXT4
};

struct Image {
    layout: Layout,
    bytes: Vec<u8>,
    /// The used blocks and inodes of each group.
    used: Vec<(Vec<bool>, Vec<bool>)>,
    next: u32,
    seed: u32,
}

fn put(bytes: &mut [u8], offset: usize, value: &[u8]) {
    bytes[offset..offset + value.len()].copy_from_slice(value);
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    put(bytes, offset, &value.to_le_bytes());
}

fn put16(bytes: &mut [u8], offset: usize, value: u32) {
    put(bytes, offset, &u16::try_from(value).unwrap().to_le_bytes());
}

impl Layout {
    const fn first_block(self) -> u32 {
        if self.block_size == 1024 { 1 } else { 0 }
    }

    const fn blocks(self) -> u32 {
        self.first_block() + self.groups * self.blocks_per_group
    }

    const fn descriptor_size(self) -> u32 {
        if self.is_64bit { 64 } else { 32 }
    }

    const fn has_superblock(group: u32) -> bool {
        matches!(group, 0 | 1 | 3)
    }

    /// The first blocks of the block bitmap, the inode bitmap, the inode table
    /// and the free space of a group.
    fn group(self, group: u32) -> [u32; 4] {
        let mut start = self.first_block() + group * self.blocks_per_group;
        if Self::has_superblock(group) {
            start += 2;
        }
        let table = (INODES * self.inode_size).div_ceil(self.block_size);
        [start, start + 1, start + 2, start + 2 + table]
    }

    /// Makes the volume.
    pub(super) fn format(self) -> Vec<u8> {
        let size = self.blocks() as usize * self.block_size as usize;
        let mut image = Image {
            layout: self,
            bytes: vec![0; size],
            used: Vec::new(),
            next: 0,
            seed: crc32c_update(!0, &UUID),
        };
        for group in 0..self.groups {
            let free = self.group(group)[3] - self.first_block() - group * self.blocks_per_group;
            let blocks = (0..self.blocks_per_group).map(|block| block < free);
            let inodes = (0..INODES).map(|inode| group == 0 && inode < 11);
            image.used.push((blocks.collect(), inodes.collect()));
        }
        image.next = self.group(0)[3];
        image.directory(2, &[(2, "."), (2, ".."), (11, "lost+found")], 3);
        image.directory(11, &[(11, "."), (2, "..")], 2);
        if self.journal {
            image.journal();
        }
        image.finish();
        image.bytes
    }
}

impl Image {
    fn block(&mut self, block: u32) -> &mut [u8] {
        let size = self.layout.block_size as usize;
        &mut self.bytes[block as usize * size..][..size]
    }

    /// Takes blocks that are next to each other.
    fn take(&mut self, count: u32) -> u32 {
        let first = self.next;
        self.next += count;
        for block in first..self.next {
            let block = block - self.layout.first_block();
            let group = (block / self.layout.blocks_per_group) as usize;
            let index = (block % self.layout.blocks_per_group) as usize;
            self.used[group].0[index] = true;
        }
        first
    }

    fn inode(&mut self, number: u32, edit: impl FnOnce(&mut [u8])) {
        let size = self.layout.inode_size as usize;
        let table = self.layout.group(0)[2] as usize * self.layout.block_size as usize;
        let seed = self.seed;
        let has_checksums = self.layout.checksums;
        let bytes = &mut self.bytes[table + (number as usize - 1) * size..][..size];
        for time in [0x08, 0x0C, 0x10] {
            put32(bytes, time, TIME);
        }
        if size > 128 {
            put16(bytes, 0x80, 32);
        }
        edit(bytes);
        if has_checksums {
            let (low, high) = compute_inode_csum(seed, number, 0, bytes, size > 128);
            put(bytes, 0x7C, &low.to_le_bytes());
            put(bytes, 0x82, &high.to_le_bytes());
        }
    }

    /// Maps blocks that are next to each other to the start of an inode.
    fn map(&mut self, number: u32, first: u32, count: u32, mode: u32, links: u32) {
        let layout = self.layout;
        let sectors = layout.block_size / 512;
        let size = count * layout.block_size;
        let mut all = count;
        let mut map = [0; 60];
        if layout.extents {
            put(&mut map, 0, &[0x0A, 0xF3, 1, 0, 4, 0]);
            put16(&mut map, 16, count);
            put32(&mut map, 20, first);
        } else {
            let per_block = layout.block_size / 4;
            for index in 0..count.min(12) {
                put32(&mut map, index as usize * 4, first + index);
            }
            let mut double = 0;
            for (index, start) in (12..count).step_by(per_block as usize).enumerate() {
                let pointers = self.take(1);
                all += 1;
                for index in start..count.min(start + per_block) {
                    put32(
                        self.block(pointers),
                        (index - start) as usize * 4,
                        first + index,
                    );
                }
                if index == 0 {
                    put32(&mut map, 48, pointers);
                    continue;
                }
                if double == 0 {
                    double = self.take(1);
                    all += 1;
                    put32(&mut map, 52, double);
                }
                put32(self.block(double), (index - 1) * 4, pointers);
            }
        }
        self.inode(number, |bytes| {
            put16(bytes, 0, mode);
            put32(bytes, 4, size);
            put16(bytes, 0x1A, links);
            put32(bytes, 0x1C, all * sectors);
            put32(bytes, 0x20, if layout.extents { 0x8_0000 } else { 0 });
            put(bytes, 0x28, &map);
        });
    }

    fn directory(&mut self, number: u32, entries: &[(u32, &str)], links: u32) {
        let block = self.take(1);
        let layout = self.layout;
        let seed = layout.checksums.then_some(self.seed);
        let bytes = self.block(block);
        let end = bytes.len() - if seed.is_some() { 12 } else { 0 };
        let mut offset = 0;
        for (index, &(inode, name)) in entries.iter().enumerate() {
            let length = if index + 1 == entries.len() {
                end - offset
            } else {
                (8 + name.len()).next_multiple_of(4)
            };
            let entry = DirEntryBytes {
                inode,
                name: name.as_bytes(),
                file_type: if layout.filetype { 2 } else { 0 },
            };
            let record = u16::try_from(length).unwrap();
            write_dir_entry_at(bytes, offset, entry, record, layout.filetype);
            offset += length;
        }
        stamp_dir_tail(seed, number, 0, bytes);
        self.map(number, block, 1, 0x41ED, links);
    }

    fn journal(&mut self) {
        // The second group has the space for it in one piece.
        let after = self.next;
        self.next = self.layout.group(1)[3];
        let first = self.take(JOURNAL_BLOCKS);
        let block_size = self.layout.block_size;
        let bytes = self.block(first);
        for (index, value) in [0xC03B_3998, 4, 0, block_size, JOURNAL_BLOCKS, 1, 1, 0]
            .into_iter()
            .enumerate()
        {
            put(bytes, index * 4, &value.to_be_bytes());
        }
        put(bytes, 0x30, &UUID);
        bytes[0x43] = 1;
        self.map(8, first, JOURNAL_BLOCKS, 0x8180, 1);
        self.next = after;
    }

    fn finish(&mut self) {
        let layout = self.layout;
        let (mut free_blocks, mut free_inodes) = (0, 0);
        let mut descriptors = vec![0; layout.block_size as usize];
        for group in 0..layout.groups {
            let [block_bitmap, inode_bitmap, table, _] = layout.group(group);
            let (blocks, inodes) = self.used[group as usize].clone();
            let size = layout.descriptor_size() as usize;
            let descriptor = &mut descriptors[group as usize * size..][..size];
            let count =
                |used: &[bool]| u32::try_from(used.iter().filter(|&&used| !used).count()).unwrap();
            let free = (count(&blocks), count(&inodes));
            free_blocks += free.0;
            free_inodes += free.1;
            put32(descriptor, 0x00, block_bitmap);
            put32(descriptor, 0x04, inode_bitmap);
            put32(descriptor, 0x08, table);
            put16(descriptor, 0x0C, free.0);
            put16(descriptor, 0x0E, free.1);
            put16(descriptor, 0x10, if group == 0 { 2 } else { 0 });
            for (place, used, low, high) in [
                (block_bitmap, &blocks, 0x18, 0x38),
                (inode_bitmap, &inodes, 0x1A, 0x3A),
            ] {
                let seed = self.seed;
                let bitmap = self.block(place);
                bitmap.fill(0xFF);
                for (index, &used) in used.iter().enumerate() {
                    if !used {
                        bitmap[index / 8] &= !(1 << (index % 8));
                    }
                }
                if layout.checksums {
                    let sums = compute_bitmap_csum(seed, &bitmap[..used.len() / 8]);
                    put(descriptor, low, &sums.0.to_le_bytes());
                    if size == 64 {
                        put(descriptor, high, &sums.1.to_le_bytes());
                    }
                }
            }
            if layout.checksums || layout.group_checksums {
                // The inode tables are empty, and the last group was never in
                // use.
                let is_last = group + 1 == layout.groups;
                put16(descriptor, 0x12, if is_last { 7 } else { 4 });
                let unused = if group == 0 { INODES - 11 } else { INODES };
                put16(descriptor, 0x1C, unused);
                let sum = if layout.checksums {
                    compute_group_descriptor_csum_crc32c(self.seed, group, descriptor)
                } else {
                    compute_group_descriptor_csum_crc16(&UUID, group, descriptor)
                };
                put(descriptor, 0x1E, &sum.to_le_bytes());
            }
        }
        for group in (0..layout.groups).filter(|&group| Layout::has_superblock(group)) {
            let superblock = self.superblock(group, free_blocks, free_inodes);
            let first = layout.first_block() + group * layout.blocks_per_group;
            self.block(first + 1).copy_from_slice(&descriptors);
            let offset = if group == 0 {
                SUPERBLOCK
            } else {
                first as usize * layout.block_size as usize
            };
            put(&mut self.bytes, offset, &superblock);
        }
    }

    fn superblock(&self, group: u32, free_blocks: u32, free_inodes: u32) -> [u8; 1024] {
        let layout = self.layout;
        let mut bytes = [0; 1024];
        let log = layout.block_size.ilog2() - 10;
        for (offset, value) in [
            (0x00, INODES * layout.groups),
            (0x04, layout.blocks()),
            (0x0C, free_blocks),
            (0x10, free_inodes),
            (0x14, layout.first_block()),
            (0x18, log),
            (0x1C, log),
            (0x20, layout.blocks_per_group),
            (0x24, layout.blocks_per_group),
            (0x28, INODES),
            (0x30, TIME),
            (0x40, TIME),
            (0x4C, 1),
            (0x54, 11),
            (0x108, TIME),
        ] {
            put32(&mut bytes, offset, value);
        }
        put16(&mut bytes, 0x36, 0xFFFF);
        put16(&mut bytes, 0x38, 0xEF53);
        put16(&mut bytes, 0x3A, 1);
        put16(&mut bytes, 0x3C, 1);
        put16(&mut bytes, 0x58, layout.inode_size);
        put16(&mut bytes, 0x5A, group);
        let mut compat = CompatFeatures::EXT_ATTR | CompatFeatures::DIR_INDEX;
        let mut incompat = IncompatFeatures::empty();
        let mut ro_compat = RoCompatFeatures::SPARSE_SUPER;
        if layout.journal {
            compat |= CompatFeatures::HAS_JOURNAL;
            put32(&mut bytes, 0xE0, 8);
        }
        incompat.set(IncompatFeatures::FILETYPE, layout.filetype);
        incompat.set(IncompatFeatures::EXTENTS, layout.extents);
        incompat.set(IncompatFeatures::_64BIT, layout.is_64bit);
        ro_compat.set(RoCompatFeatures::METADATA_CSUM, layout.checksums);
        ro_compat.set(RoCompatFeatures::GDT_CSUM, layout.group_checksums);
        ro_compat.set(RoCompatFeatures::HUGE_FILE, layout.extents);
        ro_compat.set(RoCompatFeatures::DIR_NLINK, layout.extents);
        ro_compat.set(RoCompatFeatures::EXTRA_ISIZE, layout.inode_size > 128);
        put32(&mut bytes, 0x5C, compat.bits());
        put32(&mut bytes, 0x60, incompat.bits());
        put32(&mut bytes, 0x64, ro_compat.bits());
        put(&mut bytes, 0x68, &UUID);
        put(&mut bytes, 0xEC, b"some hash secret");
        bytes[0xFC] = 1;
        if layout.is_64bit {
            put16(&mut bytes, 0xFE, 64);
        }
        if layout.inode_size > 128 {
            put16(&mut bytes, 0x15C, 32);
            put16(&mut bytes, 0x15E, 32);
        }
        // The bytes of a name have a sign in the hash.
        put32(&mut bytes, 0x160, 1);
        if layout.checksums {
            bytes[0x175] = 1;
            let sum = compute_superblock_csum(&bytes);
            put32(&mut bytes, 0x3FC, sum);
        }
        bytes
    }
}
