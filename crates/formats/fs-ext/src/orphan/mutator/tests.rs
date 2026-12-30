//! Unit tests of the scratch-block mutator.

mod block_range;
mod dir_append;
mod dir_remove;
mod free_allocations;
mod group_desc;
mod inode_bitmap;
mod links_count;
mod scratch;
mod uninit_bitmap;

use super::*;

/// Walk the root inode's extent tree (logical block 0) and return the physical
/// block number of its first data block. The root directory inode (inum 2) always
/// has at least one allocated data block on a non-empty fixture.
///
/// Uses `crate::extent::resolve_extent` — the same walker used in `ExtFile` —
/// rather than hand-rolling iteration. Logical block 0 is sufficient because
/// the tests only need ONE confirmed-allocated physical block.
fn first_data_block_of_root<T: crate::io::Read + crate::io::Seek>(
    ext: &Ext,
    overlay: &mut T,
) -> Option<u64> {
    use crate::inode::InodeFlags;

    let root = ext.inode(overlay, 2).ok()?;
    // Root must use extents (EXTENTS_FL); inline data is not applicable.
    if !root.flags().contains(InodeFlags::EXTENTS_FL) {
        return None;
    }
    let resolved =
        crate::extent::resolve_extent(ext, overlay, 2, root.generation(), &root.i_block(), 0)
            .ok()??;
    Some(resolved.physical_block)
}

fn read_sb_block<T: crate::io::Read + crate::io::Seek>(ext: &Ext, fs: &mut T) -> Box<[u8]> {
    let sb_host_block_num: u64 = u64::from(ext.block_size() <= 1024);
    let mut sb_bytes = alloc::vec![0u8; ext.block_size() as usize].into_boxed_slice();
    fs.seek(crate::io::SeekFrom::Start(
        sb_host_block_num * u64::from(ext.block_size()),
    ))
    .expect("seek sb host");
    fs.read_exact(&mut sb_bytes).expect("read sb host");
    sb_bytes
}

fn dir_physical_block<T: crate::io::Read + crate::io::Seek>(
    ext: &Ext,
    fs: &mut T,
    inum: u32,
    logical_block: u32,
) -> crate::error::Result<u64> {
    let inode = ext.inode(fs, inum)?;
    let i_block = inode.i_block();
    if inode.flags().contains(crate::inode::InodeFlags::EXTENTS_FL) {
        let extent = crate::extent::resolve_extent(
            ext,
            fs,
            inum,
            inode.generation(),
            &i_block,
            logical_block,
        )?
        .ok_or(crate::error::ExtError::BlockOutOfRange {
            block: u64::from(logical_block),
        })?;
        Ok(extent.physical_block + u64::from(logical_block - extent.logical_block))
    } else {
        crate::block_map::resolve_block_map(ext, fs, &i_block, logical_block)?.ok_or(
            crate::error::ExtError::BlockOutOfRange {
                block: u64::from(logical_block),
            },
        )
    }
}

fn read_block<T: crate::io::Read + crate::io::Seek>(
    ext: &Ext,
    fs: &mut T,
    block: u64,
) -> alloc::vec::Vec<u8> {
    let mut buf = alloc::vec![0u8; ext.block_size() as usize];
    fs.seek(crate::io::SeekFrom::Start(
        block * u64::from(ext.block_size()),
    ))
    .expect("seek block");
    fs.read_exact(&mut buf).expect("read block");
    buf
}

fn dir_tail_bytes(block: &[u8]) -> Option<&[u8]> {
    if block.len() < 12 {
        return None;
    }
    let tail = &block[block.len() - 12..];
    let inode = u32::from_le_bytes(tail[0..4].try_into().unwrap());
    let rec_len = u16::from_le_bytes(tail[4..6].try_into().unwrap());
    (inode == 0 && rec_len == 12 && tail[6] == 0 && tail[7] == 0xDE).then_some(tail)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RawDirEntryForTest {
    inode: u32,
    file_type: u8,
}

fn find_raw_dir_entry(block: &[u8], name: &[u8]) -> Option<RawDirEntryForTest> {
    let usable_end = dir_tail_bytes(block).map_or(block.len(), |tail| block.len() - tail.len());
    let mut offset = 0usize;
    while offset + 8 <= usable_end {
        let inode = u32::from_le_bytes(block[offset..offset + 4].try_into().unwrap());
        let rec_len = u16::from_le_bytes(block[offset + 4..offset + 6].try_into().unwrap());
        if rec_len < 8 || rec_len % 4 != 0 {
            return None;
        }
        let name_len = usize::from(block[offset + 6]);
        let file_type = block[offset + 7];
        let next = offset + usize::from(rec_len);
        if next > usable_end || offset + 8 + name_len > next {
            return None;
        }
        if inode != 0 && &block[offset + 8..offset + 8 + name_len] == name {
            return Some(RawDirEntryForTest { inode, file_type });
        }
        offset = next;
    }
    None
}

fn set_inode_flags_in_image(
    image: &mut [u8],
    ext: &Ext,
    inum: u32,
    flags: crate::inode::InodeFlags,
) {
    let (inode_block, inode_offset, _inode_size) =
        Mutator::inode_table_slot_for_test(ext, inum).expect("locate inode");
    let flags_offset = usize::try_from(inode_block).expect("the test fixture value fits in usize")
        * ext.block_size() as usize
        + inode_offset
        + 0x20;
    let existing = u32::from_le_bytes(image[flags_offset..flags_offset + 4].try_into().unwrap());
    image[flags_offset..flags_offset + 4].copy_from_slice(&(existing | flags.bits()).to_le_bytes());
}

fn decode_bg_free_blocks_count(gdt_block_bytes: &[u8], ext: &Ext, group: u32) -> u32 {
    let byte_offset = (u64::from(group) * u64::from(ext.desc_size)) % u64::from(ext.block_size);
    let desc = &gdt_block_bytes[usize::try_from(byte_offset)
        .expect("the test fixture value fits in usize")
        ..usize::try_from(byte_offset).expect("the test fixture value fits in usize")
            + ext.desc_size as usize];
    let lo = u32::from(u16::from_le_bytes(desc[0x0C..0x0E].try_into().unwrap()));
    let hi = if ext.desc_size >= 64 {
        u32::from(u16::from_le_bytes(desc[0x2C..0x2E].try_into().unwrap()))
    } else {
        0
    };
    (hi << 16) | lo
}

fn decode_block_bitmap_bit(bitmap_bytes: &[u8], bit: u64) -> bool {
    let byte = (bit / 8) as usize;
    let mask = 1u8 << (bit % 8);
    bitmap_bytes[byte] & mask != 0
}
