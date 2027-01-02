//! Allocation in a group that has an uninitialized block bitmap.

use super::*;

const BLOCK_UNINIT: u16 = 0x0002;

fn ext_with_uninitialized_block_bitmap() -> Ext {
    Ext {
        inodes_count: 64,
        blocks_count: 128,
        block_size: 1024,
        group_count: 1,
        inodes_per_group: 4,
        inode_size: 128,
        first_data_block: 1,
        blocks_per_group: 64,
        blocks_per_cluster: 4,
        clusters_per_group: 16,
        desc_size: 32,
        group_descs: alloc::vec![crate::block_group::GroupDescriptor {
            inode_table: 8,
            block_bitmap: 5,
            inode_bitmap: 6,
            free_blocks_count: 0,
            free_inodes_count: 0,
            itable_unused: 0,
            used_dirs_count: 0,
            flags: BLOCK_UNINIT,
            checksum: crate::checksum::ChecksumState::Unknown,
        }],
        ..Ext::empty_for_test(
            crate::block_group::GdtLayout::from_parts(
                1,
                1024,
                64,
                32,
                0,
                false,
                false,
                false,
                [0, 0],
                1,
                0,
            )
            .expect("test layout"),
        )
    }
}

fn stale_uninitialized_bitmap_cursor() -> fsmnt_testkit::Cursor<alloc::vec::Vec<u8>> {
    let mut bytes = alloc::vec![0u8; 128 * 1024];
    bytes[2 * 1024 + 0x12..2 * 1024 + 0x14].copy_from_slice(&BLOCK_UNINIT.to_le_bytes());
    bytes[5 * 1024..6 * 1024].fill(0xFF);
    fsmnt_testkit::Cursor::new(bytes)
}

#[test]
fn mark_block_range_allocated_initializes_stale_uninit_block_bitmap() {
    let ext = ext_with_uninitialized_block_bitmap();
    let mut cursor = stale_uninitialized_bitmap_cursor();
    let sb_host_block = alloc::vec![
        0u8;
        usize::try_from(ext.block_size()).expect("the test block size fits in usize")
    ];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let changed = mutator
        .mark_block_range_allocated(&mut cursor, 9, 1)
        .expect("mark allocated in initialized uninit group");
    assert_eq!(
        changed, 1,
        "stale all-ones bitmap must be ignored for BLOCK_UNINIT"
    );

    let bitmap = &mutator
        .blocks
        .get(&5)
        .expect("block bitmap scratch")
        .content;
    assert!(decode_block_bitmap_bit(bitmap, 0), "super/GDT cluster");
    assert!(
        decode_block_bitmap_bit(bitmap, 1),
        "bitmap/inode-table cluster"
    );
    assert!(
        decode_block_bitmap_bit(bitmap, 2),
        "requested allocated data cluster"
    );
    assert!(
        !decode_block_bitmap_bit(bitmap, 3),
        "unrequested data cluster"
    );
    assert!(decode_block_bitmap_bit(bitmap, 16), "end-of-group padding");
}

#[test]
fn mark_block_range_allocated_initializes_uninit_group_once_per_mutator() {
    let ext = ext_with_uninitialized_block_bitmap();
    let mut cursor = stale_uninitialized_bitmap_cursor();
    let sb_host_block = alloc::vec![
        0u8;
        usize::try_from(ext.block_size()).expect("the test block size fits in usize")
    ];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let first_changed = mutator
        .mark_block_range_allocated(&mut cursor, 9, 1)
        .expect("mark first allocated unit");
    let second_changed = mutator
        .mark_block_range_allocated(&mut cursor, 13, 1)
        .expect("mark second allocated unit");
    assert_eq!(first_changed + second_changed, 2);

    let bitmap = &mutator
        .blocks
        .get(&5)
        .expect("block bitmap scratch")
        .content;
    assert!(decode_block_bitmap_bit(bitmap, 2), "first allocation bit");
    assert!(decode_block_bitmap_bit(bitmap, 3), "second allocation bit");

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let gdt_bytes = delta.blocks.get(&2).expect("gdt dirtied");
    assert_eq!(
        decode_bg_free_blocks_count(gdt_bytes, &ext, 0),
        12,
        "initialized free count 14 minus two allocated units"
    );
}
