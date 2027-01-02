//! `dir_remove_entry` in linear and indexed directories.

use super::*;

fn write_test_dir_entry(
    block: &mut [u8],
    offset: usize,
    inode: u32,
    rec_len: u16,
    name: &[u8],
    file_type: u8,
) {
    block[offset..offset + 4].copy_from_slice(&inode.to_le_bytes());
    block[offset + 4..offset + 6].copy_from_slice(&rec_len.to_le_bytes());
    block[offset + 6] = (name.len()).to_le_bytes()[0];
    block[offset + 7] = file_type;
    block[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
}

#[test]
fn dir_remove_entry_removes_from_linear_directory() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let parent_inum = 2u32;
    let dir_block = dir_physical_block(&ext, &mut cursor, parent_inum, 0)
        .expect("resolve root directory block");
    let original_dir_data = read_block(&ext, &mut cursor, dir_block);
    let original_tail = dir_tail_bytes(&original_dir_data).map(<[u8]>::to_vec);
    let target = find_raw_dir_entry(&original_dir_data, b"lost+found")
        .expect("fixture root has lost+found entry");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let outcome = mutator
        .dir_remove_entry(&mut cursor, parent_inum, target.inode, b"lost+found")
        .expect("remove directory entry");
    assert_eq!(outcome, DirReplayOutcome::Applied);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let dir_data = delta
        .blocks
        .get(&dir_block)
        .expect("directory block patched");
    assert_eq!(find_raw_dir_entry(dir_data, b"lost+found"), None);
    if let Some(original_tail) = original_tail {
        let tail = dir_tail_bytes(dir_data).expect("dir-tail still present");
        assert_eq!(
            &tail[..8],
            &original_tail[..8],
            "remove must preserve the directory checksum tail sentinel"
        );
        if let Some(seed) = ext.checksum_seed() {
            let parent = ext.inode(&mut cursor, parent_inum).expect("read parent");
            assert_eq!(
                crate::checksum::verify_dir_block(seed, parent_inum, parent.generation(), dir_data),
                crate::checksum::ChecksumState::Valid
            );
        }
    }
}

#[test]
fn dir_remove_entry_returns_skipped_target_missing_without_patching() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let outcome = mutator
        .dir_remove_entry(&mut cursor, 2, 99, b"missing-target")
        .expect("skip missing directory entry");
    assert_eq!(outcome, DirReplayOutcome::SkippedTargetMissing);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(
        delta.blocks.is_empty(),
        "missing target skip must not patch directory blocks"
    );
}

#[test]
fn dir_remove_entry_returns_skipped_when_name_matches_different_inode() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let dir_block =
        dir_physical_block(&ext, &mut cursor, 2, 0).expect("resolve root directory block");
    let original_dir_data = read_block(&ext, &mut cursor, dir_block);
    let target = find_raw_dir_entry(&original_dir_data, b"lost+found")
        .expect("fixture root has lost+found entry");
    let wrong_child = 99u32;
    assert_ne!(target.inode, wrong_child);
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let outcome = mutator
        .dir_remove_entry(&mut cursor, 2, wrong_child, b"lost+found")
        .expect("skip wrong child inode");
    assert_eq!(outcome, DirReplayOutcome::SkippedTargetMissing);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(
        delta.blocks.is_empty(),
        "wrong-inode name match must not patch directory blocks"
    );
}

#[test]
fn dir_remove_entry_returns_skipped_htree_for_indexed_directory() {
    let mut bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes.clone());
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let dir_block =
        dir_physical_block(&ext, &mut cursor, 2, 0).expect("resolve root directory block");
    set_inode_flags_in_image(&mut bytes, &ext, 2, crate::inode::InodeFlags::INDEX_FL);
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    let outcome = mutator
        .dir_remove_entry(&mut cursor, 2, 11, b"lost+found")
        .expect("skip htree directory");
    assert_eq!(outcome, DirReplayOutcome::SkippedHtree);
    assert!(
        !matches!(
            mutator.blocks.get(&dir_block).map(|scratch| scratch.class),
            Some(BlockClass::DirectoryBlock { .. })
        ),
        "htree skip must not patch a directory block"
    );

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(
        delta.blocks.is_empty(),
        "htree skip must not patch directory blocks"
    );
}

#[test]
fn dir_remove_entry_observes_parent_flags_from_inode_scratch() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let dir_block =
        dir_physical_block(&ext, &mut cursor, 2, 0).expect("resolve root directory block");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    mutator
        .patch_inode_scratch(&mut cursor, 2, |inode_bytes| {
            let flags_offset = 0x20;
            let existing = u32::from_le_bytes(
                inode_bytes[flags_offset..flags_offset + 4]
                    .try_into()
                    .unwrap(),
            );
            inode_bytes[flags_offset..flags_offset + 4].copy_from_slice(
                &(existing | crate::inode::InodeFlags::INDEX_FL.bits()).to_le_bytes(),
            );
            Ok(())
        })
        .expect("set root INDEX_FL in inode scratch");

    let outcome = mutator
        .dir_remove_entry(&mut cursor, 2, 11, b"lost+found")
        .expect("skip scratch-indexed directory");
    assert_eq!(outcome, DirReplayOutcome::SkippedHtree);
    assert!(
        !matches!(
            mutator.blocks.get(&dir_block).map(|scratch| scratch.class),
            Some(BlockClass::DirectoryBlock { .. })
        ),
        "htree skip must not patch a directory block"
    );
}

#[test]
fn dir_remove_entry_composes_with_append_before_finalize() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let parent_inum = 2u32;
    let dir_block = dir_physical_block(&ext, &mut cursor, parent_inum, 0)
        .expect("resolve root directory block");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    assert_eq!(
        mutator
            .dir_append_entry(&mut cursor, parent_inum, 99, b"temporary", 1)
            .expect("append entry"),
        DirReplayOutcome::Applied
    );
    assert_eq!(
        mutator
            .dir_remove_entry(&mut cursor, parent_inum, 99, b"temporary")
            .expect("remove appended entry"),
        DirReplayOutcome::Applied
    );

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let dir_data = delta
        .blocks
        .get(&dir_block)
        .expect("directory block patched");
    assert_eq!(find_raw_dir_entry(dir_data, b"temporary"), None);
}

#[test]
fn dir_remove_entry_clears_inode_for_head_entry_in_later_block() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let parent_inum = 2u32;
    let first_dir_block = dir_physical_block(&ext, &mut cursor, parent_inum, 0)
        .expect("resolve root directory block");
    let second_dir_block = first_dir_block + 1;
    let block_size = ext.block_size() as usize;
    let parent_generation = ext
        .inode(&mut cursor, parent_inum)
        .expect("read parent")
        .generation();
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    mutator
        .patch_inode_scratch(&mut cursor, parent_inum, |inode_bytes| {
            inode_bytes[0x04..0x08].copy_from_slice(&(ext.block_size() * 2).to_le_bytes());
            inode_bytes[0x6C..0x70].copy_from_slice(&0u32.to_le_bytes());
            let extent_len_offset = 0x28 + 12 + 4;
            inode_bytes[extent_len_offset..extent_len_offset + 2]
                .copy_from_slice(&2u16.to_le_bytes());
            Ok(())
        })
        .expect("extend root directory extent in scratch");
    mutator
        .patch_directory_block(&mut cursor, second_dir_block, parent_inum, |block| {
            block.fill(0);
            let tail_offset = block_size - 12;
            write_test_dir_entry(
                block,
                0,
                99,
                u16::try_from(tail_offset).expect("the test fixture value fits in u16"),
                b"block-head",
                1,
            );
            block[tail_offset + 4..tail_offset + 6].copy_from_slice(&12u16.to_le_bytes());
            block[tail_offset + 7] = 0xDE;
            refresh_dir_tail_checksum(ext.checksum_seed(), parent_inum, parent_generation, block);
            Ok(())
        })
        .expect("seed synthetic second directory block");

    let outcome = mutator
        .dir_remove_entry(&mut cursor, parent_inum, 99, b"block-head")
        .expect("remove head entry from later block");
    assert_eq!(outcome, DirReplayOutcome::Applied);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let dir_data = delta
        .blocks
        .get(&second_dir_block)
        .expect("second directory block patched");
    assert_eq!(
        u32::from_le_bytes(dir_data[0..4].try_into().unwrap()),
        0,
        "head-of-block removal must clear the current entry inode"
    );
    assert_eq!(
        u16::from_le_bytes(dir_data[4..6].try_into().unwrap()),
        u16::try_from(block_size - 12).expect("the test fixture value fits in u16"),
        "clear-current removal must preserve the entry rec_len"
    );
    assert_eq!(find_raw_dir_entry(dir_data, b"block-head"), None);
}

#[test]
fn dir_remove_entry_rejects_invalid_dir_tail_checksum() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    assert!(
        ext.has_metadata_csum(),
        "test fixture must use metadata checksums"
    );
    let parent_inum = 2u32;
    let dir_block = dir_physical_block(&ext, &mut cursor, parent_inum, 0)
        .expect("resolve root directory block");
    let original_dir_data = read_block(&ext, &mut cursor, dir_block);
    let target = find_raw_dir_entry(&original_dir_data, b"lost+found")
        .expect("fixture root has lost+found entry");
    let tail = dir_tail_bytes(&original_dir_data).expect("root dir has dir-tail");
    let tail_offset = original_dir_data.len() - tail.len();
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

    mutator
        .patch_directory_block(&mut cursor, dir_block, parent_inum, |block| {
            block[tail_offset + 8] ^= 0xFF;
            Ok(())
        })
        .expect("corrupt dir-tail checksum in scratch");

    match mutator.dir_remove_entry(&mut cursor, parent_inum, target.inode, b"lost+found") {
        Err(MutatorError::Ext(ExtError::InvalidDirectoryEntry { inode, offset })) => {
            assert_eq!(inode, parent_inum);
            assert_eq!(offset, tail_offset as u64);
        }
        other => panic!("expected structural directory error, got {other:?}"),
    }
}
