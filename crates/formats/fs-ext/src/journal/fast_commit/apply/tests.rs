//! Unit tests of the fast-commit apply pass.

mod add_range;
mod del_range;
mod finalize;
mod inode;
mod links;
mod transactions;

use crate::sorted_map::SortedMap;
use alloc::vec::Vec;

use fsmnt_parser_core::iter::FsTryIterator;

use super::*;
use crate::io::{Read, Seek, SeekFrom};
use crate::journal::FastCommitStopReason;
use crate::journal::fast_commit::extents::RawExtent;
use crate::journal::fast_commit::parse::scan_fc_region;
use crate::journal::fast_commit::test_support::{FcTxBuilder, fc_region};
use crate::journal::replay::BlockOverlay;

const BS: u32 = 4096;
const FC_FIRST: u32 = 100;
const TID: u32 = 100;
const EXTENT_MAGIC: u16 = 0xF30A;

fn classic_overlay_for_fixture(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
) -> BlockOverlay {
    let block_size = ext.block_size();
    let sb_host_block = u64::from(block_size <= 1024);
    cursor
        .seek(SeekFrom::Start(sb_host_block * u64::from(block_size)))
        .expect("seek sb host block");
    let mut sb_host_content = alloc::vec![0u8; block_size as usize];
    cursor
        .read_exact(&mut sb_host_content)
        .expect("read sb host block");
    BlockOverlay {
        block_size,
        blocks: SortedMap::new(),
        sb_host_block,
        sb_host_block_content: sb_host_content.into_boxed_slice(),
    }
}

fn fixture_ext() -> (crate::Ext, fsmnt_testkit::Cursor<Vec<u8>>) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ext4.img");
    let bytes = std::fs::read(path).expect("read ext4 fixture");
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = crate::Ext::open_lenient(&mut cursor).expect("open ext4 fixture");
    (ext, cursor)
}

fn raw_inode_from_overlay(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    overlay: &BlockOverlay,
    inum: u32,
) -> Vec<u8> {
    let group = (inum - 1) / ext.inodes_per_group;
    let index = (inum - 1) % ext.inodes_per_group;
    let table_block = ext.group_descs[group as usize].inode_table;
    let byte_offset =
        table_block * u64::from(ext.block_size()) + u64::from(index) * u64::from(ext.inode_size());
    let mut reader = compose_reader(cursor, overlay);
    reader
        .seek(SeekFrom::Start(byte_offset))
        .expect("seek raw inode");
    let mut bytes = alloc::vec![0u8; usize::from(ext.inode_size())];
    reader.read_exact(&mut bytes).expect("read raw inode");
    bytes
}

fn inode_byte_offset(ext: &crate::Ext, inum: u32, inode_relative_offset: usize) -> usize {
    let group = (inum - 1) / ext.inodes_per_group;
    let index = (inum - 1) % ext.inodes_per_group;
    let table_block = ext.group_descs[group as usize].inode_table;
    usize::try_from(table_block).expect("the test fixture value fits in usize")
        * ext.block_size() as usize
        + index as usize * usize::from(ext.inode_size())
        + inode_relative_offset
}

fn write_raw_inode_to_image(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    inum: u32,
    raw_inode: &[u8],
) {
    let offset = inode_byte_offset(ext, inum, 0);
    let len = usize::from(ext.inode_size());
    assert_eq!(raw_inode.len(), len);
    cursor.get_mut()[offset..offset + len].copy_from_slice(raw_inode);
}

fn set_inode_mode(raw_inode: &mut [u8], mode: u16) {
    raw_inode[0..2].copy_from_slice(&mode.to_le_bytes());
}

fn set_inode_size(raw_inode: &mut [u8], size: u64) {
    raw_inode[0x04..0x08].copy_from_slice(
        &(u32::try_from(size).expect("the test fixture value fits in u32")).to_le_bytes(),
    );
    raw_inode[0x6C..0x70].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
}

fn set_inode_extent_root(raw_inode: &mut [u8], root: [u8; 60]) {
    set_inode_mode(raw_inode, S_IFREG | 0o644);
    let flags = u32::from_le_bytes(raw_inode[0x20..0x24].try_into().unwrap())
        | crate::inode::InodeFlags::EXTENTS_FL.bits();
    raw_inode[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
    raw_inode[0x28..0x28 + 60].copy_from_slice(&root);
}

fn raw_extent(ee_block: u32, ee_len: u16, ee_pblk: u64, unwritten: bool) -> RawExtent {
    RawExtent {
        ee_block,
        ee_len,
        ee_pblk,
        unwritten,
    }
}

fn leaf_root(extents: &[RawExtent], max: u16) -> [u8; 60] {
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

fn write_extent_record(buf: &mut [u8], offset: usize, extent: RawExtent) {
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

fn encoded_len(extent: RawExtent) -> u16 {
    if extent.unwritten {
        extent.ee_len + 32768
    } else {
        extent.ee_len
    }
}

fn inode_extent_records(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    overlay: &BlockOverlay,
    inum: u32,
) -> Vec<(u32, u16, u64, bool)> {
    let inode = raw_inode_from_overlay(ext, cursor, overlay, inum);
    decoded_extent_records(&inode[0x28..0x28 + 60])
}

fn decoded_extent_records(node: &[u8]) -> Vec<(u32, u16, u64, bool)> {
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
        out.push((
            ee_block,
            ee_len,
            (u64::from(hi) << 32) | u64::from(lo),
            unwritten,
        ));
    }
    out
}

fn overlay_block_bitmap_bit(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    overlay: &BlockOverlay,
    pblk: u64,
) -> bool {
    let group =
        usize::try_from((pblk - u64::from(ext.first_data_block)) / u64::from(ext.blocks_per_group))
            .expect("the test fixture value fits in usize");
    let bitmap_block = ext.group_descs[group].block_bitmap;
    let bitmap = if let Some(block) = overlay.blocks.get(&bitmap_block) {
        block.to_vec()
    } else {
        let mut bytes = alloc::vec![0u8; ext.block_size() as usize];
        cursor
            .seek(SeekFrom::Start(bitmap_block * u64::from(ext.block_size())))
            .expect("seek bitmap");
        cursor.read_exact(&mut bytes).expect("read bitmap");
        bytes
    };
    let block_in_group = (pblk - u64::from(ext.first_data_block)) % u64::from(ext.blocks_per_group);
    let alloc_unit = block_in_group / u64::from(ext.blocks_per_cluster);
    let byte = (alloc_unit / 8) as usize;
    let bit = (alloc_unit % 8) as u8;
    bitmap[byte] & (1u8 << bit) != 0
}

fn first_root_data_block<T: Read + Seek>(ext: &crate::Ext, cursor: &mut T) -> u64 {
    let inode = ext.inode(cursor, 2).expect("root inode");
    let i_block = inode.i_block();
    crate::extent::resolve_extent(ext, cursor, 2, inode.generation(), &i_block, 0)
        .expect("resolve root extent")
        .expect("root extent")
        .physical_block
}

fn apply_single_tx(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    tx: Vec<u8>,
) -> ApplyState {
    let composed = classic_overlay_for_fixture(ext, cursor);
    let blocks = fc_region(alloc::vec![tx], 4, BS);
    let block_refs: Vec<&[u8]> = blocks.iter().map(Vec::as_slice).collect();
    let scan = scan_fc_region(&block_refs, BS, FC_FIRST, TID);
    assert!(scan.stop.is_none());
    apply_pass(ext, cursor, composed, &block_refs, BS, FC_FIRST, &scan).expect("apply")
}
