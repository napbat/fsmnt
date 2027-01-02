//! Scratch-block patches, block classes, and `finalize`.

use super::*;

#[test]
fn new_mutator_starts_with_empty_scratch() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    let mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");
    assert!(mutator.blocks.is_empty());
    assert!(mutator.group_tallies.is_empty());
    assert_eq!(mutator.total_clusters_freed, 0);
    assert_eq!(mutator.total_inodes_freed, 0);
    assert_eq!(mutator.superblock_bytes().len(), ext.block_size() as usize);
}

#[test]
fn patch_superblock_bytes_mutates_sb_host_scratch() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let mut sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    sb_host_block[0x1C] = 0xAA;
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");
    mutator
        .patch_superblock_bytes(|buf| {
            buf[0x1C] = 0xBB;
            Ok(())
        })
        .expect("patch sb");
    assert_eq!(mutator.superblock_bytes()[0x1C], 0xBB);
}

#[test]
fn patch_inode_scratch_seeds_from_overlay_and_records_mutation() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    mutator
        .patch_inode_scratch(&mut cursor, 2, |inode_bytes| {
            inode_bytes[0..2].copy_from_slice(&0u16.to_le_bytes());
            Ok(())
        })
        .expect("patch root inode");

    let (expected_block, _offset, _size) =
        Mutator::inode_table_slot_for_test(&ext, 2).expect("locate inode 2");
    let scratch = mutator
        .blocks
        .get(&expected_block)
        .expect("inode 2 table block present in scratch");
    assert!(matches!(scratch.class, BlockClass::InodeTable { .. }));
    assert!(scratch.mutated_inodes.contains(&2));
}

#[test]
fn patch_inode_scratch_second_patch_sees_first_patch() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    mutator
        .patch_inode_scratch(&mut cursor, 2, |bytes| {
            bytes[0x10..0x14].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
            Ok(())
        })
        .expect("first patch");

    let mut observed = 0u32;
    mutator
        .patch_inode_scratch(&mut cursor, 2, |bytes| {
            observed = u32::from_le_bytes(bytes[0x10..0x14].try_into().unwrap());
            Ok(())
        })
        .expect("second patch");

    assert_eq!(observed, 0xDEAD_BEEFu32);
}

#[test]
fn patch_xattr_block_records_xattr_block_class() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    // Pick any valid block — the mutator doesn't validate content here,
    // only seeds and records the class.
    let block: u64 = 100;
    mutator
        .patch_xattr_block(&mut cursor, block, |buf| {
            buf[0] ^= 0xFF;
            Ok(())
        })
        .expect("patch xattr block");

    let scratch = mutator.blocks.get(&block).expect("scratch present");
    assert!(matches!(scratch.class, BlockClass::XattrBlock));
}

#[test]
fn patch_directory_block_records_directory_block_class() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");

    // Root dir is at block 8 in the standard layout for ext4.img.
    let dir_block = 8u64;
    let parent_inum = 2u32;
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");
    mutator
        .patch_directory_block(&mut cursor, dir_block, parent_inum, |buf| {
            let _ = buf;
            Ok(())
        })
        .expect("patch dir block");

    let scratch = mutator.blocks.get(&dir_block).expect("scratch present");
    assert!(matches!(
        scratch.class,
        BlockClass::DirectoryBlock {
            block,
            parent_inum: 2,
        } if block == dir_block
    ));
}

#[test]
fn patch_extent_block_records_owner_inum_and_generation() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let block: u64 = 200;
    mutator
        .patch_extent_block(&mut cursor, block, 42, 0x1234_5678, |buf| {
            buf[0] ^= 0xFF;
            Ok(())
        })
        .expect("patch extent block");

    let scratch = mutator.blocks.get(&block).expect("scratch present");
    match scratch.class {
        BlockClass::ExtentBlock {
            owner_inode,
            owner_generation,
        } => {
            assert_eq!(owner_inode, 42);
            assert_eq!(owner_generation, 0x1234_5678);
        }
        _ => panic!("wrong class"),
    }
}

#[test]
fn patch_orphan_file_block_records_file_inum_and_generation() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let block: u64 = 300;
    mutator
        .patch_orphan_file_block(&mut cursor, block, 7, 0xCAFE_BABE, |buf| {
            buf[0] ^= 0xFF;
            Ok(())
        })
        .expect("patch orphan-file block");

    let scratch = mutator.blocks.get(&block).expect("scratch present");
    match scratch.class {
        BlockClass::OrphanFileBlock {
            file_inode,
            file_generation,
        } => {
            assert_eq!(file_inode, 7);
            assert_eq!(file_generation, 0xCAFE_BABE);
        }
        _ => panic!("wrong class"),
    }
}

#[test]
fn finalize_produces_delta_with_sb_host_override_when_sb_was_patched() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");

    // Seed sb_host_scratch from the actual on-disk sb-host block (block 0 for 4 KiB fs).
    let sb_host_block_num: u64 = u64::from(ext.block_size() <= 1024);
    let mut sb_bytes = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    cursor
        .seek(crate::io::SeekFrom::Start(
            sb_host_block_num * u64::from(ext.block_size()),
        ))
        .expect("seek sb host");
    cursor.read_exact(&mut sb_bytes).expect("read sb host");

    let mut mutator = Mutator::new(&ext, &sb_bytes).expect("the mutator");
    mutator
        .patch_superblock_bytes(|buf| {
            // Flip a harmless byte — triggers "sb was patched".
            buf[0x68] ^= 0xFF; // s_hash_seed[0] low byte
            Ok(())
        })
        .expect("patch sb");

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(delta.sb_host_override.is_some());
}

#[test]
fn finalize_preserves_sb_host_override_absent_when_no_sb_patches() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_bytes = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mutator = Mutator::new(&ext, &sb_bytes).expect("the mutator");
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    // No patches were made → override is None.
    assert!(delta.sb_host_override.is_none());
}
