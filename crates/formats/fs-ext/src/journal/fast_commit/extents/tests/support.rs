//! Fixtures, tree builders, and readers of finalized blocks.

use super::*;

pub(super) const EXTENT_MAGIC: u16 = 0xF30A;
pub(super) const TEST_INUM: u32 = 12;

pub(super) fn fixture_mutator() -> (
    &'static Ext,
    fsmnt_testkit::Cursor<Vec<u8>>,
    Mutator<'static>,
) {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let ext = Box::leak(Box::new(ext));
    let mutator = Mutator::new(ext, &sb_host_block).expect("the mutator");
    (ext, cursor, mutator)
}

pub(super) fn fixture_mutator_with_first_data_block(
    first_data_block: u32,
) -> (
    &'static Ext,
    fsmnt_testkit::Cursor<Vec<u8>>,
    Mutator<'static>,
) {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let mut ext = Ext::new(&mut cursor).expect("open ext4.img");
    ext.first_data_block = first_data_block;
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let ext = Box::leak(Box::new(ext));
    let mutator = Mutator::new(ext, &sb_host_block).expect("the mutator");
    (ext, cursor, mutator)
}

pub(super) fn fixture_bigalloc_mutator(
    blocks_per_cluster: u32,
) -> (
    &'static Ext,
    fsmnt_testkit::Cursor<Vec<u8>>,
    Mutator<'static>,
) {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let mut ext = Ext::new(&mut cursor).expect("open ext4.img");
    ext.ro_compat
        .insert(crate::feature_flags::RoCompatFeatures::BIGALLOC);
    ext.blocks_per_cluster = blocks_per_cluster;
    ext.cluster_size = ext.block_size * blocks_per_cluster;
    ext.clusters_per_group = ext.blocks_per_group / blocks_per_cluster;
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let ext = Box::leak(Box::new(ext));
    let mutator = Mutator::new(ext, &sb_host_block).expect("the mutator");
    (ext, cursor, mutator)
}

pub(super) fn assert_del_range_applied_needs_shrink(
    outcome: &ExtentSurgeryOutcome,
    expected_end_block_exclusive: u32,
) {
    assert_eq!(
        shrink_end_block_exclusive(outcome),
        expected_end_block_exclusive
    );
}

pub(super) fn shrink_end_block_exclusive(outcome: &ExtentSurgeryOutcome) -> u32 {
    let ExtentSurgeryOutcome::AppliedNeedsShrink {
        end_block_exclusive,
    } = outcome
    else {
        panic!("unexpected outcome: {outcome:?}");
    };
    *end_block_exclusive
}

pub(super) fn raw_extent(ee_block: u32, ee_len: u16, ee_pblk: u64, unwritten: bool) -> RawExtent {
    RawExtent {
        ee_block,
        ee_len,
        ee_pblk,
        unwritten,
    }
}

pub(super) fn leaf_root(extents: &[RawExtent], max: u16) -> [u8; 60] {
    let mut root = [0u8; 60];
    root[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    root[2..4].copy_from_slice(
        &(u16::try_from(extents.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    root[4..6].copy_from_slice(&max.to_le_bytes());
    for (idx, extent) in extents.iter().enumerate() {
        write_extent_record(&mut root, 12 + idx * 12, *extent);
    }
    root
}

pub(super) fn index_root(entries: &[(u32, u64)], max: u16, depth: u16) -> [u8; 60] {
    let mut root = [0u8; 60];
    root[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    root[2..4].copy_from_slice(
        &(u16::try_from(entries.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    root[4..6].copy_from_slice(&max.to_le_bytes());
    root[6..8].copy_from_slice(&depth.to_le_bytes());
    for (idx, &(logical, child)) in entries.iter().enumerate() {
        write_index_record(&mut root, 12 + idx * 12, logical, child);
    }
    root
}

pub(super) fn leaf_block_bytes(ext: &Ext, extents: &[RawExtent], max: u16, depth: u16) -> Vec<u8> {
    let mut block = vec![0u8; ext.block_size() as usize];
    block[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    block[2..4].copy_from_slice(
        &(u16::try_from(extents.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    block[4..6].copy_from_slice(&max.to_le_bytes());
    block[6..8].copy_from_slice(&depth.to_le_bytes());
    for (idx, extent) in extents.iter().enumerate() {
        write_extent_record(&mut block, 12 + idx * 12, *extent);
    }
    block
}

pub(super) fn index_block_bytes(
    ext: &Ext,
    entries: &[(u32, u64)],
    max: u16,
    depth: u16,
) -> Vec<u8> {
    let mut block = vec![0u8; ext.block_size() as usize];
    block[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    block[2..4].copy_from_slice(
        &(u16::try_from(entries.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    block[4..6].copy_from_slice(&max.to_le_bytes());
    block[6..8].copy_from_slice(&depth.to_le_bytes());
    for (idx, &(logical, child)) in entries.iter().enumerate() {
        write_index_record(&mut block, 12 + idx * 12, logical, child);
    }
    block
}

pub(super) fn write_extent_record(buf: &mut [u8], offset: usize, extent: RawExtent) {
    buf[offset..offset + 4].copy_from_slice(&extent.ee_block.to_le_bytes());
    buf[offset + 4..offset + 6].copy_from_slice(&encoded_len(extent).to_le_bytes());
    buf[offset + 6..offset + 8].copy_from_slice(
        &(u16::try_from(extent.ee_pblk >> 32).expect("the test fixture value fits in u16"))
            .to_le_bytes(),
    );
    buf[offset + 8..offset + 12].copy_from_slice(
        &(u32::try_from(extent.ee_pblk).expect("the test fixture value fits in u32")).to_le_bytes(),
    );
}

pub(super) fn write_index_record(buf: &mut [u8], offset: usize, logical: u32, child: u64) {
    buf[offset..offset + 4].copy_from_slice(&logical.to_le_bytes());
    buf[offset + 4..offset + 8].copy_from_slice(
        &(u32::try_from(child).expect("the test fixture value fits in u32")).to_le_bytes(),
    );
    buf[offset + 8..offset + 10].copy_from_slice(
        &(u16::try_from(child >> 32).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
}

pub(super) fn encoded_len(extent: RawExtent) -> u16 {
    if extent.unwritten {
        extent.ee_len + 32768
    } else {
        extent.ee_len
    }
}

pub(super) fn stage_inode_root<T: crate::io::Read + crate::io::Seek>(
    ext: &Ext,
    cursor: &mut T,
    mutator: &mut Mutator<'_>,
    inum: u32,
    root: [u8; 60],
) {
    assert!(inum <= ext.inodes_count);
    mutator
        .patch_inode_scratch(cursor, inum, |inode_bytes| {
            inode_bytes[0x00..0x02].copy_from_slice(&0x81A4u16.to_le_bytes());
            let flags = u32::from_le_bytes(inode_bytes[0x20..0x24].try_into().unwrap())
                | crate::inode::InodeFlags::EXTENTS_FL.bits();
            inode_bytes[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
            inode_bytes[0x28..0x28 + 60].copy_from_slice(&root);
            Ok(())
        })
        .expect("stage inode root");
}

pub(super) fn stage_extent_block<T: crate::io::Read + crate::io::Seek>(
    ext: &Ext,
    cursor: &mut T,
    mutator: &mut Mutator<'_>,
    inum: u32,
    block: u64,
    content: impl AsRef<[u8]>,
) {
    let content = content.as_ref();
    assert_eq!(content.len(), ext.block_size() as usize);
    mutator
        .patch_extent_block(cursor, block, inum, 0, |block_bytes| {
            block_bytes.copy_from_slice(content);
            Ok(())
        })
        .expect("stage extent block");
}

pub(super) fn finalized_inode_extent_root<'a>(
    blocks: &'a SortedMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
) -> &'a [u8] {
    let inode_bytes = finalized_inode_bytes(blocks, ext, inum);
    &inode_bytes[0x28..0x28 + 60]
}

pub(super) fn finalized_inode_extent_records(
    blocks: &SortedMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
) -> Vec<(u32, u16, u64, bool)> {
    let inode_bytes = finalized_inode_bytes(blocks, ext, inum);
    let root = &inode_bytes[0x28..0x28 + 60];
    let entries = u16::from_le_bytes(root[2..4].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    for idx in 0..entries {
        let off = 12 + idx * 12;
        let ee_block = u32::from_le_bytes(root[off..off + 4].try_into().unwrap());
        let ee_len_raw = u16::from_le_bytes(root[off + 4..off + 6].try_into().unwrap());
        let unwritten = ee_len_raw > 32768;
        let ee_len = if unwritten {
            ee_len_raw - 32768
        } else {
            ee_len_raw
        };
        let hi = u16::from_le_bytes(root[off + 6..off + 8].try_into().unwrap());
        let lo = u32::from_le_bytes(root[off + 8..off + 12].try_into().unwrap());
        let pblk = (u64::from(hi) << 32) | u64::from(lo);
        out.push((ee_block, ee_len, pblk, unwritten));
    }
    out
}

pub(super) fn finalized_inode_bytes<'a>(
    blocks: &'a SortedMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
) -> &'a [u8] {
    let (block, offset, size) = inode_table_slot(ext, inum);
    let block_bytes = blocks.get(&block).expect("inode table block finalized");
    &block_bytes[offset..offset + size]
}

pub(super) fn inode_table_slot(ext: &Ext, inum: u32) -> (u64, usize, usize) {
    let group = (inum - 1) / ext.inodes_per_group;
    let index_in_group = u64::from((inum - 1) % ext.inodes_per_group);
    let inode_size = u64::from(ext.inode_size());
    let byte_in_table = index_in_group * inode_size;
    let block_size = u64::from(ext.block_size());
    let table_block = ext.group_descs[group as usize].inode_table;
    let block = table_block + byte_in_table / block_size;
    let offset =
        usize::try_from(byte_in_table % block_size).expect("the test fixture value fits in usize");
    (
        block,
        offset,
        usize::try_from(inode_size).expect("the test fixture value fits in usize"),
    )
}

pub(super) fn finalized_block_bitmap_bit(
    blocks: &SortedMap<u64, Box<[u8]>>,
    ext: &Ext,
    pblk: u64,
) -> bool {
    let group =
        usize::try_from((pblk - u64::from(ext.first_data_block)) / u64::from(ext.blocks_per_group))
            .expect("the test fixture value fits in usize");
    let bitmap_block = ext.group_descs[group].block_bitmap;
    let bitmap = blocks.get(&bitmap_block).expect("bitmap block finalized");
    let block_in_group = (pblk - u64::from(ext.first_data_block)) % u64::from(ext.blocks_per_group);
    let alloc_unit = block_in_group / u64::from(ext.blocks_per_cluster);
    let byte = (alloc_unit / 8) as usize;
    let bit = (alloc_unit % 8) as u8;
    bitmap[byte] & (1u8 << bit) != 0
}

pub(super) fn finalized_extent_block_records(
    blocks: &SortedMap<u64, Box<[u8]>>,
    block: u64,
) -> Vec<(u32, u16, u64, bool)> {
    let block_bytes = blocks.get(&block).expect("extent block finalized");
    decoded_extent_records(block_bytes)
}

pub(super) fn decoded_extent_records(node: &[u8]) -> Vec<(u32, u16, u64, bool)> {
    let entries = u16::from_le_bytes(node[2..4].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    for idx in 0..entries {
        let off = 12 + idx * 12;
        let ee_block = u32::from_le_bytes(node[off..off + 4].try_into().unwrap());
        let ee_len_raw = u16::from_le_bytes(node[off + 4..off + 6].try_into().unwrap());
        let unwritten = ee_len_raw > 32768;
        let ee_len = if unwritten {
            ee_len_raw - 32768
        } else {
            ee_len_raw
        };
        let hi = u16::from_le_bytes(node[off + 6..off + 8].try_into().unwrap());
        let lo = u32::from_le_bytes(node[off + 8..off + 12].try_into().unwrap());
        let pblk = (u64::from(hi) << 32) | u64::from(lo);
        out.push((ee_block, ee_len, pblk, unwritten));
    }
    out
}

pub(super) fn first_root_data_block<T: crate::io::Read + crate::io::Seek>(
    ext: &Ext,
    cursor: &mut T,
) -> u64 {
    let inode = ext.inode(cursor, 2).expect("root inode");
    let i_block = inode.i_block();
    crate::extent::resolve_extent(ext, cursor, 2, inode.generation(), &i_block, 0)
        .expect("resolve root extent")
        .expect("root extent")
        .physical_block
}

pub(super) fn read_sb_block<T: crate::io::Read + crate::io::Seek>(
    ext: &Ext,
    fs: &mut T,
) -> Box<[u8]> {
    let sb_host_block_num: u64 = u64::from(ext.block_size() <= 1024);
    let mut sb_bytes = vec![0u8; ext.block_size() as usize].into_boxed_slice();
    fs.seek(SeekFrom::Start(
        sb_host_block_num * u64::from(ext.block_size()),
    ))
    .expect("seek sb host");
    fs.read_exact(&mut sb_bytes).expect("read sb host");
    sb_bytes
}
