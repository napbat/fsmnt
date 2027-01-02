//! `clear_inode_bitmap_bit`: bitmap bits and tallies.

use super::*;

#[test]
fn clear_inode_bitmap_bit_tallies_decrement_and_seeds_bitmap_scratch() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    mutator
        .clear_inode_bitmap_bit(&mut cursor, 2, false)
        .expect("clear root inode bitmap bit");

    let group = 0u32;
    let bitmap_block = ext.group_descs
        [usize::try_from(group).expect("the test group index fits in usize")]
    .inode_bitmap;
    assert!(mutator.blocks.contains_key(&bitmap_block));
    let tally = mutator.group_tallies.get(&group).expect("group 0 tally");
    assert_eq!(tally.inodes_freed, 1);
    assert_eq!(tally.dirs_freed, 0);
    assert_eq!(mutator.total_inodes_freed, 1);
}

#[test]
fn clear_inode_bitmap_bit_tallies_dir_when_was_dir_true() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    mutator
        .clear_inode_bitmap_bit(&mut cursor, 2, true)
        .expect("clear root dir inode bitmap bit");

    let tally = mutator.group_tallies.get(&0).expect("group 0 tally");
    assert_eq!(tally.dirs_freed, 1);
}

#[test]
fn clear_inode_bitmap_bit_is_idempotent_when_bit_already_clear() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    // The largest inode number on a clean fs is almost certainly free;
    // its bitmap bit is zero.
    let high = ext.inodes_count;
    mutator
        .clear_inode_bitmap_bit(&mut cursor, high, false)
        .expect("no-op when bit already clear");

    // Either no tally was created, or the existing tally shows zero decrements.
    let group = (high - 1) / ext.inodes_per_group;
    let inodes_freed = mutator
        .group_tallies
        .get(&group)
        .map_or(0, |t| t.inodes_freed);
    assert_eq!(inodes_freed, 0);
    assert_eq!(mutator.total_inodes_freed, 0);
}
