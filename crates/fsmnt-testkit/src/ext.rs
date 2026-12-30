//! Synthetic ext4 volume builder for cross-crate integration tests.

/// Offset of the superblock.
pub const SUPERBLOCK_OFFSET: usize = 1024;

/// Offset of the first group descriptor.
pub const GROUP_DESCRIPTORS_OFFSET: usize = 2 * BLOCK_SIZE;

/// Inodes that each block group states.
pub const INODES_PER_GROUP: u32 = 8;

const BLOCK_SIZE: usize = 1024;
const BLOCKS_PER_GROUP: u32 = 8192;
const DESCRIPTOR_SIZE: usize = 64;
const INODE_SIZE: usize = 128;

/// Build the metadata of a volume whose block groups share one inode table.
///
/// The image ends after the inode table, and each inode in it is a linked
/// regular file. The volume has 1 KiB blocks and 64-byte group descriptors.
///
/// # Panics
///
/// Panics when the groups state more blocks or inodes than fit in 32 bits.
#[must_use]
pub fn shared_inode_table_image(group_count: u32) -> Vec<u8> {
    let groups = usize::try_from(group_count).expect("group count fits usize");
    let table_offset =
        GROUP_DESCRIPTORS_OFFSET + (groups * DESCRIPTOR_SIZE).next_multiple_of(BLOCK_SIZE);
    let table_block = u32::try_from(table_offset / BLOCK_SIZE).expect("table block fits u32");
    let blocks = group_count
        .checked_mul(BLOCKS_PER_GROUP)
        .and_then(|blocks| blocks.checked_add(1))
        .expect("block count fits u32");
    let inodes = group_count
        .checked_mul(INODES_PER_GROUP)
        .expect("inode count fits u32");

    let mut image = vec![0_u8; table_offset + BLOCK_SIZE];
    let mut put_u32 = |offset: usize, value: u32| {
        image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    for (field, value) in [
        (0x00, inodes),
        (0x04, blocks),
        (0x14, 1), // s_first_data_block
        (0x20, BLOCKS_PER_GROUP),
        (0x24, BLOCKS_PER_GROUP), // s_clusters_per_group
        (0x28, INODES_PER_GROUP),
        (0x38, 0x0001_EF53), // s_magic and a clean s_state
        (0x4C, 1),           // s_rev_level
        (0x54, 11),          // s_first_ino
        (0x58, 128),         // s_inode_size
        (0x60, 0x82),        // INCOMPAT_FILETYPE and INCOMPAT_64BIT
        (0xFC, 64 << 16),    // s_desc_size
    ] {
        put_u32(SUPERBLOCK_OFFSET + field, value);
    }
    for group in 0..groups {
        let descriptor = GROUP_DESCRIPTORS_OFFSET + group * DESCRIPTOR_SIZE;
        put_u32(descriptor + 0x08, table_block); // bg_inode_table_lo
    }
    for inode in (table_offset..table_offset + BLOCK_SIZE).step_by(INODE_SIZE) {
        put_u32(inode, 0o100_644); // i_mode
        put_u32(inode + 0x18, 1 << 16); // i_links_count
    }
    image
}
