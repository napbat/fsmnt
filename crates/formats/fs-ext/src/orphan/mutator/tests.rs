use super::*;

#[test]
fn new_mutator_starts_with_empty_scratch() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    let mutator = Mutator::new(&ext, &sb_host_block);
    assert!(mutator.blocks.is_empty());
    assert!(mutator.group_tallies.is_empty());
    assert_eq!(mutator.total_clusters_freed, 0);
    assert_eq!(mutator.total_inodes_freed, 0);
    assert_eq!(mutator.sb_host_scratch.len(), ext.block_size() as usize);
}

#[test]
fn patch_superblock_bytes_mutates_sb_host_scratch() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let mut sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    sb_host_block[0x1C] = 0xAA;
    let mut mutator = Mutator::new(&ext, &sb_host_block);
    mutator
        .patch_superblock_bytes(|buf| {
            buf[0x1C] = 0xBB;
            Ok(())
        })
        .expect("patch sb");
    assert_eq!(mutator.sb_host_scratch[0x1C], 0xBB);
}

#[test]
fn patch_inode_scratch_seeds_from_overlay_and_records_mutation() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
fn adjust_links_count_applies_increment() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);
    let inum = 2u32;
    let pre = ext
        .inode(&mut cursor, inum)
        .expect("read inode")
        .links_count();

    let result = mutator
        .adjust_inode_links_count(&mut cursor, inum, 1)
        .expect("adjust link count");

    assert_eq!(
        result,
        LinkCountChange::Applied {
            from: pre,
            to: pre + 1,
        }
    );
    assert_eq!(
        scratch_inode_links_count(&mutator, &ext, inum),
        pre + 1,
        "scratch inode bytes must show the incremented count"
    );

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_links_count(&delta, &ext, inum),
        pre + 1,
        "finalized inode bytes must show the incremented count"
    );
}

#[test]
fn adjust_links_count_returns_underflow_without_modifying_bytes() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);
    let inum = 11u32;
    mutator
        .patch_inode_scratch(&mut cursor, inum, |bytes| {
            bytes[0x1A..0x1C].copy_from_slice(&0u16.to_le_bytes());
            Ok(())
        })
        .expect("seed zero link count");

    let result = mutator
        .adjust_inode_links_count(&mut cursor, inum, -1)
        .expect("adjust link count");

    assert_eq!(
        result,
        LinkCountChange::Underflow {
            from: 0,
            would_be_delta: -1,
        }
    );
    assert_eq!(
        scratch_inode_links_count(&mutator, &ext, inum),
        0,
        "underflow must leave scratch inode bytes unchanged"
    );

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_links_count(&delta, &ext, inum),
        0,
        "underflow must leave finalized inode bytes unchanged"
    );
}

#[test]
fn adjust_links_count_underflow_without_existing_scratch_does_not_patch_inode() {
    let mut bytes = crate::test_support::load_clean_ext4_image();
    let mut layout_cursor = fsmnt_testkit::Cursor::new(bytes.clone());
    let ext = Ext::open_lenient(&mut layout_cursor).expect("open ext4.img");
    let inum = 11u32;
    set_inode_links_count_in_image(&mut bytes, &ext, inum, 0);
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);
    let (inode_block, _inode_offset, _inode_size) =
        Mutator::inode_table_slot_for_test(&ext, inum).expect("locate inode");
    let original_block_count = mutator.blocks.len();

    let result = mutator
        .adjust_inode_links_count(&mut cursor, inum, -1)
        .expect("adjust link count");

    assert_eq!(
        result,
        LinkCountChange::Underflow {
            from: 0,
            would_be_delta: -1,
        }
    );
    assert_eq!(
        mutator.blocks.len(),
        original_block_count,
        "underflow without prior scratch must not create any scratch blocks"
    );
    assert!(
        !mutator.blocks.contains_key(&inode_block),
        "underflow must not create an inode-table scratch block"
    );
}

#[test]
fn adjust_links_count_returns_overflow_at_u16_max() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);
    let inum = 12u32;
    mutator
        .patch_inode_scratch(&mut cursor, inum, |bytes| {
            bytes[0x1A..0x1C].copy_from_slice(&u16::MAX.to_le_bytes());
            Ok(())
        })
        .expect("seed max link count");

    let result = mutator
        .adjust_inode_links_count(&mut cursor, inum, 1)
        .expect("adjust link count");

    assert_eq!(
        result,
        LinkCountChange::Overflow {
            from: u16::MAX,
            would_be_delta: 1,
        }
    );
    assert_eq!(
        scratch_inode_links_count(&mutator, &ext, inum),
        u16::MAX,
        "overflow must leave scratch inode bytes unchanged"
    );

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_links_count(&delta, &ext, inum),
        u16::MAX,
        "overflow must leave finalized inode bytes unchanged"
    );
}

#[test]
fn adjust_links_count_overflow_without_existing_scratch_does_not_patch_inode() {
    let mut bytes = crate::test_support::load_clean_ext4_image();
    let mut layout_cursor = fsmnt_testkit::Cursor::new(bytes.clone());
    let ext = Ext::open_lenient(&mut layout_cursor).expect("open ext4.img");
    let inum = 12u32;
    set_inode_links_count_in_image(&mut bytes, &ext, inum, u16::MAX);
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);
    let (inode_block, _inode_offset, _inode_size) =
        Mutator::inode_table_slot_for_test(&ext, inum).expect("locate inode");
    let original_block_count = mutator.blocks.len();

    let result = mutator
        .adjust_inode_links_count(&mut cursor, inum, 1)
        .expect("adjust link count");

    assert_eq!(
        result,
        LinkCountChange::Overflow {
            from: u16::MAX,
            would_be_delta: 1,
        }
    );
    assert_eq!(
        mutator.blocks.len(),
        original_block_count,
        "overflow without prior scratch must not create any scratch blocks"
    );
    assert!(
        !mutator.blocks.contains_key(&inode_block),
        "overflow must not create an inode-table scratch block"
    );
}

#[test]
fn patch_xattr_block_records_xattr_block_class() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);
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
fn dir_append_entry_appends_to_linear_directory() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let parent_inum = 2u32;
    let dir_block = dir_physical_block(&ext, &mut cursor, parent_inum, 0)
        .expect("resolve root directory block");
    let original_dir_data = read_block(&ext, &mut cursor, dir_block);
    let original_tail = dir_tail_bytes(&original_dir_data).map(<[u8]>::to_vec);
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let outcome = mutator
        .dir_append_entry(&mut cursor, parent_inum, 99, b"newfile", 1)
        .expect("append directory entry");
    assert_eq!(outcome, DirReplayOutcome::Applied);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let dir_data = delta
        .blocks
        .get(&dir_block)
        .expect("directory block patched");
    assert!(
        dir_data.windows(7).any(|window| window == b"newfile"),
        "patched directory block must contain the appended name"
    );
    assert_eq!(
        find_raw_dir_entry(dir_data, b"newfile").map(|entry| (entry.inode, entry.file_type)),
        Some((99, 1))
    );
    if let Some(original_tail) = original_tail {
        let tail = dir_tail_bytes(dir_data).expect("dir-tail still present");
        assert_eq!(
            &tail[..8],
            &original_tail[..8],
            "append must preserve the directory checksum tail sentinel"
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
fn dir_append_entry_composes_multiple_appends_before_finalize() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let parent_inum = 2u32;
    let dir_block = dir_physical_block(&ext, &mut cursor, parent_inum, 0)
        .expect("resolve root directory block");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    assert_eq!(
        mutator
            .dir_append_entry(&mut cursor, parent_inum, 99, b"first-new", 1)
            .expect("append first entry"),
        DirReplayOutcome::Applied
    );
    assert_eq!(
        mutator
            .dir_append_entry(&mut cursor, parent_inum, 100, b"second-new", 1)
            .expect("append second entry"),
        DirReplayOutcome::Applied
    );

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let dir_data = delta
        .blocks
        .get(&dir_block)
        .expect("directory block patched");
    assert_eq!(
        find_raw_dir_entry(dir_data, b"first-new").map(|entry| (entry.inode, entry.file_type)),
        Some((99, 1)),
        "second append must not overwrite the first appended entry"
    );
    assert_eq!(
        find_raw_dir_entry(dir_data, b"second-new").map(|entry| (entry.inode, entry.file_type)),
        Some((100, 1))
    );
}

#[test]
fn dir_append_entry_rejects_invalid_dir_tail_checksum() {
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
    let tail = dir_tail_bytes(&original_dir_data).expect("root dir has dir-tail");
    let tail_offset = original_dir_data.len() - tail.len();
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    mutator
        .patch_directory_block(&mut cursor, dir_block, parent_inum, |block| {
            block[tail_offset + 8] ^= 0xFF;
            Ok(())
        })
        .expect("corrupt dir-tail checksum in scratch");

    match mutator.dir_append_entry(&mut cursor, parent_inum, 99, b"newfile", 1) {
        Err(MutatorError::Ext(ExtError::InvalidDirectoryEntry { inode, offset })) => {
            assert_eq!(inode, parent_inum);
            assert_eq!(offset, tail_offset as u64);
        }
        other => panic!("expected structural directory error, got {other:?}"),
    }
}

#[test]
fn dir_append_entry_returns_skipped_htree_for_indexed_directory() {
    let mut bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes.clone());
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    set_inode_flags_in_image(&mut bytes, &ext, 2, crate::inode::InodeFlags::INDEX_FL);
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let outcome = mutator
        .dir_append_entry(&mut cursor, 2, 99, b"newfile", 1)
        .expect("skip htree directory");
    assert_eq!(outcome, DirReplayOutcome::SkippedHtree);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(
        delta.blocks.is_empty(),
        "htree skip must not patch directory blocks"
    );
}

#[test]
fn dir_append_entry_observes_parent_flags_from_inode_scratch() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let dir_block =
        dir_physical_block(&ext, &mut cursor, 2, 0).expect("resolve root directory block");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
        .dir_append_entry(&mut cursor, 2, 99, b"newfile", 1)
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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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

#[test]
fn patch_extent_block_records_owner_inum_and_generation() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; ext.block_size() as usize];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
fn clear_inode_bitmap_bit_tallies_decrement_and_seeds_bitmap_scratch() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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

#[test]
fn free_allocations_non_bigalloc_clears_bits_and_tallies() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");

    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let first_data_block = first_data_block_of_root(&ext, &mut cursor)
        .expect("root inode has at least one data block");

    let runs = [AllocationRun {
        physical_start: first_data_block,
        block_len: 1,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];
    mutator
        .free_allocations(&mut cursor, 2, &runs)
        .expect("free 1 block");

    assert_eq!(mutator.total_clusters_freed, 1);
    let group = u32::try_from(
        (first_data_block - u64::from(ext.first_data_block)) / u64::from(ext.blocks_per_group),
    )
    .expect("the test fixture value fits in u32");
    let tally = mutator.group_tallies.get(&group).expect("group tally");
    assert_eq!(tally.clusters_freed, 1);
}

#[test]
fn free_allocations_non_bigalloc_dedupes_and_is_idempotent() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let first_data_block = first_data_block_of_root(&ext, &mut cursor)
        .expect("root inode has at least one data block");

    let runs = [AllocationRun {
        physical_start: first_data_block,
        block_len: 1,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];
    mutator
        .free_allocations(&mut cursor, 2, &runs)
        .expect("first call");
    mutator
        .free_allocations(&mut cursor, 2, &runs)
        .expect("second call is idempotent");

    // Second call must not double-count.
    assert_eq!(mutator.total_clusters_freed, 1);
}

#[test]
fn free_allocations_bigalloc_detects_logical_cluster_overlap() {
    // Synthetic Ext with blocks_per_cluster = 4 → blocks 0..4 share cluster 0.
    let ext = Ext::dummy_for_test_bigalloc(4);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(ext, &sb_host_block);

    let mut dummy_overlay = fsmnt_testkit::Cursor::new(alloc::vec![0u8; 1 << 20]);

    // Two Data runs: physical block 0 from logical cluster 0,
    // physical block 1 from logical cluster 100. Both blocks live in
    // physical cluster 0 (since blocks_per_cluster=4 and first_data_block=0).
    let runs = [
        AllocationRun {
            physical_start: 0,
            block_len: 1,
            kind: AllocationKind::Data {
                logical_cluster_start: 0,
            },
        },
        AllocationRun {
            physical_start: 1,
            block_len: 1,
            kind: AllocationKind::Data {
                logical_cluster_start: 100,
            },
        },
    ];

    match mutator.free_allocations(&mut dummy_overlay, 42, &runs) {
        Err(MutatorError::BigallocClusterOverlap {
            inode,
            cluster,
            first_block,
            second_block,
        }) => {
            assert_eq!(inode, 42);
            assert_eq!(cluster, 0);
            assert_eq!(first_block, 0);
            assert_eq!(second_block, 1);
        }
        other => panic!("expected BigallocClusterOverlap, got {other:?}"),
    }
}

#[test]
fn free_allocations_bigalloc_same_logical_cluster_no_overlap() {
    // Two Data blocks in the same physical cluster, both from the same
    // logical cluster (legitimate bigalloc layout — should NOT trigger overlap).
    // No bitmap clear happens because group_descs is empty in the synthetic Ext;
    // the method bails on the GroupDescriptor lookup. We only want to verify
    // pass 1 didn't trip BigallocClusterOverlap.
    let ext = Ext::dummy_for_test_bigalloc(4);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(ext, &sb_host_block);

    let mut dummy_overlay = fsmnt_testkit::Cursor::new(alloc::vec![0u8; 1 << 20]);

    let runs = [
        AllocationRun {
            physical_start: 0,
            block_len: 1,
            kind: AllocationKind::Data {
                logical_cluster_start: 0,
            },
        },
        AllocationRun {
            physical_start: 1,
            block_len: 1,
            kind: AllocationKind::Data {
                logical_cluster_start: 0,
            },
        },
    ];

    // The error MUST NOT be BigallocClusterOverlap.
    let result = mutator.free_allocations(&mut dummy_overlay, 42, &runs);
    match result {
        Err(MutatorError::BigallocClusterOverlap { .. }) => {
            panic!("same-cluster same-logical-cluster runs must NOT overlap");
        }
        // Either pass 2 fails on empty descriptors or short-circuits cleanly.
        Err(MutatorError::Ext(_)) | Ok(()) => {}
    }
}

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

    let mut mutator = Mutator::new(&ext, &sb_bytes);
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
    let mutator = Mutator::new(&ext, &sb_bytes);
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    // No patches were made → override is None.
    assert!(delta.sb_host_override.is_none());
}

// physical_start = u64::MAX with block_len = 2 forces physical_start + off (off=1)
// to overflow u64, exercising the checked_add guard in Pass 1.
#[test]
fn free_allocations_rejects_overflow_physical_start_plus_len() {
    let ext = Ext::dummy_for_test_bigalloc(1);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(ext, &sb_host_block);
    let mut dummy = fsmnt_testkit::Cursor::new(alloc::vec![0u8; 1 << 20]);
    let runs = [AllocationRun {
        physical_start: u64::MAX,
        block_len: 2,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];
    match mutator.free_allocations(&mut dummy, 42, &runs) {
        Err(MutatorError::Ext(ExtError::BlockOutOfRange { .. })) => {}
        other => panic!("expected BlockOutOfRange, got {other:?}"),
    }
}

#[test]
fn free_allocations_rejects_physical_block_at_blocks_count() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let runs = [AllocationRun {
        physical_start: ext.blocks_count,
        block_len: 1,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];

    match mutator.free_allocations(&mut cursor, 42, &runs) {
        Err(MutatorError::Ext(ExtError::BlockOutOfRange { block })) => {
            assert_eq!(block, ext.blocks_count);
        }
        other => panic!("expected BlockOutOfRange at blocks_count, got {other:?}"),
    }
}

#[test]
fn mark_block_range_projection_formula_handles_unaligned_starts() {
    let cases = [
        (0, 4, 0, 4, 0, 1),
        (0, 4, 0, 8, 0, 2),
        (0, 4, 2, 4, 0, 2),
        (0, 4, 4, 4, 1, 1),
        (0, 4, 3, 1, 0, 1),
        (0, 8, 6, 4, 0, 2),
        (0, 1, 100, 50, 100, 50),
        (1, 1, 8192, 1, 8191, 1),
    ];

    for (first_data_block, ratio, pblk, block_len, expected_first, expected_count) in cases {
        let (first, count) =
            project_block_range_to_alloc_units(pblk, block_len, ratio, first_data_block)
                .expect("project");
        assert_eq!(
            first, expected_first,
            "first mismatch on {pblk}+{block_len}/{ratio} first_data_block={first_data_block}"
        );
        assert_eq!(
            count, expected_count,
            "count mismatch on {pblk}+{block_len}/{ratio} first_data_block={first_data_block}"
        );
    }

    assert!(matches!(
        project_block_range_to_alloc_units(0, 0, 1, 1),
        Err(MutatorError::Ext(ExtError::BlockOutOfRange { block: 0 }))
    ));
}

#[test]
fn mark_block_range_free_bigalloc_aligned_one_cluster_changes_one_unit() {
    let ext = synthetic_bigalloc_ext(1, 0, 16, false);
    let mut bytes = synthetic_overlay(&ext);
    set_synthetic_bitmap_bit(&mut bytes, &ext, 0, 0, true);
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let changed = mutator
        .mark_block_range_free(&mut cursor, 0, 4)
        .expect("mark cluster free");
    assert_eq!(changed, 1);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let bitmap = finalized_bitmap(&delta, &ext, 0);
    assert!(!decode_block_bitmap_bit(bitmap, 0));
    let gdt = finalized_gdt_block(&delta, &ext, 0);
    assert_eq!(decode_bg_free_blocks_count(gdt, &ext, 0), 11);
}

#[test]
fn mark_block_range_free_bigalloc_mid_cluster_start_changes_two_units() {
    let ext = synthetic_bigalloc_ext(1, 0, 16, false);
    let mut bytes = synthetic_overlay(&ext);
    set_synthetic_bitmap_bit(&mut bytes, &ext, 0, 0, true);
    set_synthetic_bitmap_bit(&mut bytes, &ext, 0, 1, true);
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let changed = mutator
        .mark_block_range_free(&mut cursor, 2, 4)
        .expect("mark unaligned range free");
    assert_eq!(changed, 2);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let bitmap = finalized_bitmap(&delta, &ext, 0);
    assert!(!decode_block_bitmap_bit(bitmap, 0));
    assert!(!decode_block_bitmap_bit(bitmap, 1));
    let gdt = finalized_gdt_block(&delta, &ext, 0);
    assert_eq!(decode_bg_free_blocks_count(gdt, &ext, 0), 12);
}

#[test]
fn mark_block_range_allocated_inside_already_allocated_cluster_changes_zero() {
    let ext = synthetic_bigalloc_ext(1, 0, 16, false);
    let mut bytes = synthetic_overlay(&ext);
    set_synthetic_bitmap_bit(&mut bytes, &ext, 0, 1, true);
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let changed = mutator
        .mark_block_range_allocated(&mut cursor, 5, 1)
        .expect("mark already allocated subrange");
    assert_eq!(changed, 0);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let bitmap = finalized_bitmap(&delta, &ext, 0);
    assert!(decode_block_bitmap_bit(bitmap, 1));
    let gdt = finalized_gdt_block(&delta, &ext, 0);
    assert_eq!(decode_bg_free_blocks_count(gdt, &ext, 0), 10);
}

#[test]
fn mark_block_range_bigalloc_count_direction_matches_alloc_vs_free() {
    let ext = synthetic_bigalloc_ext(1, 0, 16, false);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];

    let mut free_bytes = synthetic_overlay(&ext);
    set_synthetic_bitmap_bit(&mut free_bytes, &ext, 0, 0, true);
    let mut free_cursor = fsmnt_testkit::Cursor::new(free_bytes);
    let mut free_mutator = Mutator::new(&ext, &sb_host_block);
    assert_eq!(
        free_mutator
            .mark_block_range_free(&mut free_cursor, 0, 4)
            .expect("mark free"),
        1
    );
    let free_delta = free_mutator.finalize(&mut free_cursor).expect("finalize");
    assert_eq!(
        decode_bg_free_blocks_count(finalized_gdt_block(&free_delta, &ext, 0), &ext, 0),
        11
    );

    let alloc_bytes = synthetic_overlay(&ext);
    let mut alloc_cursor = fsmnt_testkit::Cursor::new(alloc_bytes);
    let mut alloc_mutator = Mutator::new(&ext, &sb_host_block);
    assert_eq!(
        alloc_mutator
            .mark_block_range_allocated(&mut alloc_cursor, 0, 4)
            .expect("mark allocated"),
        1
    );
    let alloc_delta = alloc_mutator.finalize(&mut alloc_cursor).expect("finalize");
    assert_eq!(
        decode_bg_free_blocks_count(finalized_gdt_block(&alloc_delta, &ext, 0), &ext, 0),
        9
    );
}

#[test]
fn mark_block_range_splits_bigalloc_range_across_group_boundary() {
    let ext = synthetic_bigalloc_ext(2, 1, 16, false);
    let mut bytes = synthetic_overlay(&ext);
    set_synthetic_bitmap_bit(&mut bytes, &ext, 0, 3, true);
    set_synthetic_bitmap_bit(&mut bytes, &ext, 1, 0, true);
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let changed = mutator
        .mark_block_range_free(&mut cursor, 13, 8)
        .expect("mark boundary-spanning range free");
    assert_eq!(changed, 2);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(!decode_block_bitmap_bit(
        finalized_bitmap(&delta, &ext, 0),
        3
    ));
    assert!(!decode_block_bitmap_bit(
        finalized_bitmap(&delta, &ext, 1),
        0
    ));
    let gdt = finalized_gdt_block(&delta, &ext, 0);
    assert_eq!(decode_bg_free_blocks_count(gdt, &ext, 0), 11);
    assert_eq!(decode_bg_free_blocks_count(gdt, &ext, 1), 11);
}

#[test]
fn mark_block_range_finalize_recomputes_bitmap_and_group_descriptor_checksums() {
    let ext = synthetic_bigalloc_ext(1, 0, 16, true);
    let seed = ext.checksum_seed.expect("metadata checksum seed");
    let mut bytes = synthetic_overlay(&ext);
    set_synthetic_bitmap_bit(&mut bytes, &ext, 0, 0, true);
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let sb_host_block = alloc::vec![0u8; usize::try_from(ext.block_size()).expect("the test block size fits in usize")];
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let changed = mutator
        .mark_block_range_free(&mut cursor, 0, 4)
        .expect("mark cluster free");
    assert_eq!(changed, 1);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let bitmap = finalized_bitmap(&delta, &ext, 0);
    let desc = finalized_group_desc(&delta, &ext, 0);
    let block_bitmap_csum_lo = read_desc_u16(desc, 0x18);
    let block_bitmap_csum_hi = read_desc_u16(desc, 0x38);

    assert_eq!(
        crate::checksum::verify_bitmap_csum(
            seed,
            bitmap,
            block_bitmap_csum_lo,
            Some(block_bitmap_csum_hi),
        ),
        crate::checksum::ChecksumState::Valid
    );
    assert_eq!(
        crate::checksum::verify_group_descriptor(seed, 0, desc),
        crate::checksum::ChecksumState::Valid
    );
}

#[test]
fn mark_block_range_free_clears_bitmap_bits_and_increments_gdp_count() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");

    let first_data_block = first_data_block_of_root(&ext, &mut cursor)
        .expect("root inode has at least one data block");
    let group = u32::try_from(first_data_block / u64::from(ext.blocks_per_group))
        .expect("the test fixture value fits in u32");
    let pre_count = ext.group_descs
        [usize::try_from(group).expect("the test group index fits in usize")]
    .free_blocks_count;
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let changed = mutator
        .mark_block_range_free(&mut cursor, first_data_block, 1)
        .expect("mark free");
    assert_eq!(changed, 1);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(
        delta.sb_host_override.is_none(),
        "fast-commit bitmap primitive must not alter superblock tallies"
    );

    let gdt_block = u64::from(ext.first_data_block)
        + 1
        + (u64::from(group) * u64::from(ext.desc_size)) / u64::from(ext.block_size);
    let gdt_bytes = delta.blocks.get(&gdt_block).expect("gdt dirtied");
    let updated_gdp_free = decode_bg_free_blocks_count(gdt_bytes, &ext, group);
    assert_eq!(updated_gdp_free, pre_count + 1);

    let bitmap_block = ext.group_descs
        [usize::try_from(group).expect("the test group index fits in usize")]
    .block_bitmap;
    let bitmap_bytes = delta.blocks.get(&bitmap_block).expect("bitmap dirtied");
    let bit_in_group = first_data_block - u64::from(group) * u64::from(ext.blocks_per_group);
    assert!(
        !decode_block_bitmap_bit(bitmap_bytes, bit_in_group),
        "bitmap bit for root data block must be cleared"
    );
}

#[test]
fn mark_block_range_allocated_already_allocated_unit_changes_zero() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");

    let first_data_block = first_data_block_of_root(&ext, &mut cursor)
        .expect("root inode has at least one data block");
    let group = u32::try_from(first_data_block / u64::from(ext.blocks_per_group))
        .expect("the test fixture value fits in u32");
    let pre_count = ext.group_descs
        [usize::try_from(group).expect("the test group index fits in usize")]
    .free_blocks_count;
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let changed = mutator
        .mark_block_range_allocated(&mut cursor, first_data_block, 1)
        .expect("mark allocated");
    assert_eq!(changed, 0);

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(delta.sb_host_override.is_none());
    let gdt_block = u64::from(ext.first_data_block)
        + 1
        + (u64::from(group) * u64::from(ext.desc_size)) / u64::from(ext.block_size);
    let gdt_bytes = delta.blocks.get(&gdt_block).expect("gdt dirtied");
    let updated_gdp_free = decode_bg_free_blocks_count(gdt_bytes, &ext, group);
    assert_eq!(updated_gdp_free, pre_count);
}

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
        gdt_layout: crate::block_group::GdtLayout::from_parts(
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
        blocks_per_group: 64,
        cluster_size: 4096,
        blocks_per_cluster: 4,
        clusters_per_group: 16,
        backup_bgs: [0, 0],
        desc_size: 32,
        incompat: crate::feature_flags::IncompatFeatures::empty(),
        ro_compat: crate::feature_flags::RoCompatFeatures::empty(),
        compat: crate::feature_flags::CompatFeatures::empty(),
        journal_inum: 0,
        journal_uuid: [0u8; 16],
        orphan_file_inum: 0,
        usr_quota_inum: 0,
        grp_quota_inum: 0,
        prj_quota_inum: 0,
        is_64bit: false,
        uuid: [0u8; 16],
        hash_seed: [0u32; 4],
        group_descs: alloc::vec![crate::block_group::GroupDescriptor {
            inode_table: 8,
            block_bitmap: 5,
            inode_bitmap: 6,
            free_blocks_count: 0,
            free_inodes_count: 0,
            flags: BLOCK_UNINIT,
            checksum: crate::checksum::ChecksumState::Unknown,
        }],
        checksum_seed: None,
        superblock_checksum: crate::checksum::ChecksumState::Unknown,
        encoding: 0,
        encoding_flags: 0,
        first_inode: 0,
        s_encrypt_pw_salt: [0u8; 16],
        s_encrypt_algos: [0u8; 4],
        mmp_block: 0,
        mmp_update_interval: 0,
        forensics: crate::superblock::ExtSuperblockForensics {
            mkfs_time_seconds: 0,
            mtime_seconds: 0,
            wtime_seconds: 0,
            lastcheck_seconds: 0,
            kbytes_written: 0,
            error_count: 0,
            mount_opts: [0u8; 64],
            first_error: None,
            last_error: None,
        },
        #[cfg(feature = "fscrypt")]
        fscrypt_keys: crate::fscrypt::FscryptKeystore::default(),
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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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
    let mut mutator = Mutator::new(&ext, &sb_host_block);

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

#[test]
fn free_allocations_finalize_updates_superblock_free_count() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::new(&mut cursor).expect("open ext4.img");
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");

    let first_data_block = first_data_block_of_root(&ext, &mut cursor)
        .expect("root inode has at least one data block");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let pre_sb_free = decode_sb_free_blocks_count(&sb_host_block, &ext);
    let mut mutator = Mutator::new(&ext, &sb_host_block);

    let runs = [AllocationRun {
        physical_start: first_data_block,
        block_len: 1,
        kind: AllocationKind::Data {
            logical_cluster_start: 0,
        },
    }];
    mutator
        .free_allocations(&mut cursor, 2, &runs)
        .expect("free allocation");

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let sb_override = delta
        .sb_host_override
        .expect("orphan free_allocations updates sb tallies");
    assert_eq!(
        decode_sb_free_blocks_count(&sb_override, &ext),
        pre_sb_free + 1
    );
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

fn scratch_inode_links_count(mutator: &Mutator<'_>, ext: &Ext, inum: u32) -> u16 {
    let (inode_block, inode_offset, inode_size) =
        Mutator::inode_table_slot_for_test(ext, inum).expect("locate inode");
    let scratch = mutator
        .blocks
        .get(&inode_block)
        .expect("inode table block present in scratch");
    read_le_u16(
        &scratch.content[inode_offset..inode_offset + inode_size],
        0x1A,
    )
}

fn finalized_inode_links_count(
    delta: &crate::orphan::plan::OrphanOverlayDelta,
    ext: &Ext,
    inum: u32,
) -> u16 {
    let (inode_block, inode_offset, inode_size) =
        Mutator::inode_table_slot_for_test(ext, inum).expect("locate inode");
    let block = delta
        .blocks
        .get(&inode_block)
        .expect("inode table block finalized");
    read_le_u16(&block[inode_offset..inode_offset + inode_size], 0x1A)
}

fn set_inode_links_count_in_image(image: &mut [u8], ext: &Ext, inum: u32, links_count: u16) {
    let (inode_block, inode_offset, _inode_size) =
        Mutator::inode_table_slot_for_test(ext, inum).expect("locate inode");
    let links_offset = usize::try_from(inode_block).expect("the test fixture value fits in usize")
        * ext.block_size() as usize
        + inode_offset
        + 0x1A;
    image[links_offset..links_offset + 2].copy_from_slice(&links_count.to_le_bytes());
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

fn synthetic_bigalloc_ext(
    group_count: u32,
    first_data_block: u32,
    blocks_per_group: u32,
    metadata_csum: bool,
) -> Ext {
    let desc_size = if metadata_csum { 64 } else { 32 };
    let mut ro_compat = crate::feature_flags::RoCompatFeatures::BIGALLOC;
    if metadata_csum {
        ro_compat |= crate::feature_flags::RoCompatFeatures::METADATA_CSUM;
    }
    let group_descs = (0..group_count)
        .map(|group| crate::block_group::GroupDescriptor {
            block_bitmap: 20 + u64::from(group) * 3,
            inode_bitmap: 21 + u64::from(group) * 3,
            inode_table: 22 + u64::from(group) * 3,
            free_blocks_count: 10,
            free_inodes_count: 0,
            flags: 0,
            checksum: crate::checksum::ChecksumState::Unknown,
        })
        .collect();

    Ext {
        inodes_count: 64,
        blocks_count: u64::from(first_data_block)
            .saturating_add(u64::from(group_count) * u64::from(blocks_per_group))
            .max(128),
        block_size: 1024,
        group_count,
        inodes_per_group: 4,
        inode_size: 128,
        first_data_block,
        gdt_layout: crate::block_group::GdtLayout::from_parts(
            first_data_block,
            1024,
            blocks_per_group,
            desc_size,
            0,
            false,
            false,
            false,
            [0, 0],
            group_count,
            0,
        )
        .expect("test layout"),
        blocks_per_group,
        cluster_size: 4096,
        blocks_per_cluster: 4,
        clusters_per_group: blocks_per_group / 4,
        backup_bgs: [0, 0],
        desc_size,
        incompat: crate::feature_flags::IncompatFeatures::empty(),
        ro_compat,
        compat: crate::feature_flags::CompatFeatures::empty(),
        journal_inum: 0,
        journal_uuid: [0u8; 16],
        orphan_file_inum: 0,
        usr_quota_inum: 0,
        grp_quota_inum: 0,
        prj_quota_inum: 0,
        is_64bit: metadata_csum,
        uuid: [0xA5u8; 16],
        hash_seed: [0u32; 4],
        group_descs,
        checksum_seed: metadata_csum.then_some(0x1234_5678),
        superblock_checksum: crate::checksum::ChecksumState::Unknown,
        encoding: 0,
        encoding_flags: 0,
        first_inode: 0,
        s_encrypt_pw_salt: [0u8; 16],
        s_encrypt_algos: [0u8; 4],
        mmp_block: 0,
        mmp_update_interval: 0,
        forensics: crate::superblock::ExtSuperblockForensics {
            mkfs_time_seconds: 0,
            mtime_seconds: 0,
            wtime_seconds: 0,
            lastcheck_seconds: 0,
            kbytes_written: 0,
            error_count: 0,
            mount_opts: [0u8; 64],
            first_error: None,
            last_error: None,
        },
        #[cfg(feature = "fscrypt")]
        fscrypt_keys: crate::fscrypt::FscryptKeystore::default(),
    }
}

fn synthetic_overlay(ext: &Ext) -> alloc::vec::Vec<u8> {
    let mut bytes = alloc::vec![0u8; usize::try_from(ext.blocks_count).expect("the test fixture value fits in usize") * ext.block_size() as usize];
    for group in 0..ext.group_count {
        let desc_offset = gdt_desc_byte_offset(ext, group);
        let desc = &mut bytes[desc_offset..desc_offset + usize::from(ext.desc_size)];
        let gdp = &ext.group_descs[group as usize];
        desc[0x00..0x04].copy_from_slice(
            &(u32::try_from(gdp.block_bitmap).expect("the test fixture value fits in u32"))
                .to_le_bytes(),
        );
        desc[0x04..0x08].copy_from_slice(
            &(u32::try_from(gdp.inode_bitmap).expect("the test fixture value fits in u32"))
                .to_le_bytes(),
        );
        desc[0x08..0x0C].copy_from_slice(
            &(u32::try_from(gdp.inode_table).expect("the test fixture value fits in u32"))
                .to_le_bytes(),
        );
        desc[0x0C..0x0E].copy_from_slice(
            &(u16::try_from(gdp.free_blocks_count).expect("the test fixture value fits in u16"))
                .to_le_bytes(),
        );
        desc[0x0E..0x10].copy_from_slice(
            &(u16::try_from(gdp.free_inodes_count).expect("the test fixture value fits in u16"))
                .to_le_bytes(),
        );
        desc[0x12..0x14].copy_from_slice(&gdp.flags.to_le_bytes());
        if ext.desc_size >= 64 {
            desc[0x2C..0x2E].copy_from_slice(&((gdp.free_blocks_count >> 16) as u16).to_le_bytes());
            desc[0x2E..0x30].copy_from_slice(&((gdp.free_inodes_count >> 16) as u16).to_le_bytes());
        }
    }
    bytes
}

fn set_synthetic_bitmap_bit(bytes: &mut [u8], ext: &Ext, group: u32, bit: u64, allocated: bool) {
    let block = ext.group_descs[group as usize].block_bitmap;
    let byte_offset = usize::try_from(block).expect("the test fixture value fits in usize")
        * ext.block_size() as usize
        + (bit / 8) as usize;
    let mask = 1u8 << (bit % 8);
    if allocated {
        bytes[byte_offset] |= mask;
    } else {
        bytes[byte_offset] &= !mask;
    }
}

fn finalized_gdt_block<'a>(
    delta: &'a crate::orphan::plan::OrphanOverlayDelta,
    ext: &Ext,
    group: u32,
) -> &'a [u8] {
    let gdt_block = u64::from(ext.first_data_block)
        + 1
        + (u64::from(group) * u64::from(ext.desc_size)) / u64::from(ext.block_size);
    delta.blocks.get(&gdt_block).expect("gdt dirtied")
}

fn finalized_group_desc<'a>(
    delta: &'a crate::orphan::plan::OrphanOverlayDelta,
    ext: &Ext,
    group: u32,
) -> &'a [u8] {
    let gdt = finalized_gdt_block(delta, ext, group);
    let offset =
        usize::try_from(u64::from(group) * u64::from(ext.desc_size) % u64::from(ext.block_size))
            .expect("the test fixture value fits in usize");
    &gdt[offset..offset + usize::from(ext.desc_size)]
}

fn finalized_bitmap<'a>(
    delta: &'a crate::orphan::plan::OrphanOverlayDelta,
    ext: &Ext,
    group: u32,
) -> &'a [u8] {
    let bitmap_block = ext.group_descs[group as usize].block_bitmap;
    delta.blocks.get(&bitmap_block).expect("bitmap dirtied")
}

fn gdt_desc_byte_offset(ext: &Ext, group: u32) -> usize {
    usize::try_from(
        (u64::from(ext.first_data_block) + 1) * u64::from(ext.block_size)
            + u64::from(group) * u64::from(ext.desc_size),
    )
    .expect("the test fixture value fits in usize")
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

fn decode_sb_free_blocks_count(sb_host_bytes: &[u8], ext: &Ext) -> u64 {
    let sb_offset = if ext.block_size() > 1024 { 1024 } else { 0 };
    let lo = u32::from_le_bytes(
        sb_host_bytes[sb_offset + 0x0C..sb_offset + 0x10]
            .try_into()
            .unwrap(),
    );
    let hi = if ext.is_64bit {
        u32::from_le_bytes(
            sb_host_bytes[sb_offset + 0x150..sb_offset + 0x154]
                .try_into()
                .unwrap(),
        )
    } else {
        0
    };
    (u64::from(hi) << 32) | u64::from(lo)
}

fn decode_block_bitmap_bit(bitmap_bytes: &[u8], bit: u64) -> bool {
    let byte = (bit / 8) as usize;
    let mask = 1u8 << (bit % 8);
    bitmap_bytes[byte] & mask != 0
}

#[test]
fn block_class_group_descriptor_carries_desc_block_nr() {
    // Constructing the variant requires the new field.
    let class = BlockClass::GroupDescriptor { desc_block_nr: 7 };
    if let BlockClass::GroupDescriptor { desc_block_nr } = class {
        assert_eq!(desc_block_nr, 7);
    } else {
        panic!("variant mismatch");
    }
}

#[test]
fn group_desc_slot_classical_unchanged() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = crate::Ext::new(&mut cursor).expect("open ext4.img");
    let sb_host = alloc::vec![0u8; ext.block_size() as usize];
    let mutator = Mutator::new(&ext, &sb_host);

    // Classical layout: gdt_block = first_data_block + 1 + group / desc_per_block.
    let (gdt_block, _, _) = mutator.group_desc_slot(0).expect("group 0 slot");
    let expected = u64::from(ext.first_data_block) + 1;
    assert_eq!(gdt_block, expected);
}

#[test]
fn descriptor_recompute_uses_block_class_metadata_not_arithmetic() {
    if !crate::test_support::fixture_available("ext4-meta-bg.img") {
        eprintln!("skipping: ext4-meta-bg.img fixture not generated");
        return;
    }
    let mut cursor = crate::test_support::load_image("ext4-meta-bg.img");
    let ext = crate::Ext::new(&mut cursor).expect("open ext4-meta-bg.img");
    let dpb = ext.gdt_layout.desc_per_block();
    let group = dpb; // first group of metagroup 1 — in the META_BG range.
    if group >= ext.group_count() {
        eprintln!("skipping: fixture too small");
        return;
    }

    let sb_host = alloc::vec![0u8; ext.block_size() as usize];
    let mut mutator = Mutator::new(&ext, &sb_host);

    // Mark a block in `group` free to dirty that group's GDT descriptor.
    let group_first =
        u64::from(ext.first_data_block) + u64::from(group) * u64::from(ext.blocks_per_group);
    mutator
        .mark_block_range_free(&mut cursor, group_first + 100, 1)
        .expect("mark free");

    let delta = mutator.finalize(&mut cursor).expect("finalize");

    // The META_BG GDT block for `group` must appear in the overlay.
    let expected_gdt_block = crate::block_group::descriptor_block_for_group(&ext.gdt_layout, group);
    let bytes = delta
        .blocks
        .get(&expected_gdt_block)
        .expect("META_BG GDT block must be patched");

    // The recomputed CRC for `group` must validate.
    let csum_seed = ext
        .checksum_seed()
        .expect("metadata_csum must be on for this fixture");
    let desc_idx = (group % dpb) as usize;
    let desc_size = usize::from(ext.desc_size);
    let off = desc_idx * desc_size;
    let state =
        crate::checksum::verify_group_descriptor(csum_seed, group, &bytes[off..off + desc_size]);
    assert!(
        matches!(state, crate::checksum::ChecksumState::Valid),
        "recomputed CRC must validate, got {state:?}"
    );
}

#[test]
fn group_desc_slot_meta_bg_pure_uses_descriptor_block_for_group() {
    if !crate::test_support::fixture_available("ext4-meta-bg.img") {
        eprintln!("skipping: ext4-meta-bg.img fixture not generated");
        return;
    }
    let mut cursor = crate::test_support::load_image("ext4-meta-bg.img");
    let ext = crate::Ext::new(&mut cursor).expect("open ext4-meta-bg.img");
    assert!(ext.is_meta_bg());

    let sb_host = alloc::vec![0u8; ext.block_size() as usize];
    let mutator = Mutator::new(&ext, &sb_host);

    // Pick a group in the META_BG range (any group in metagroup >= 1).
    let dpb = ext.gdt_layout.desc_per_block();
    let group_in_meta_bg = dpb; // first group of metagroup 1.
    if group_in_meta_bg >= ext.group_count() {
        eprintln!("skipping: fixture too small for META_BG range");
        return;
    }
    let (gdt_block, _, _) = mutator.group_desc_slot(group_in_meta_bg).expect("slot");

    // Expected via the new helper; must NOT match classical formula.
    let expected =
        crate::block_group::descriptor_block_for_group(&ext.gdt_layout, group_in_meta_bg);
    let classical =
        u64::from(ext.first_data_block) + 1 + u64::from(group_in_meta_bg) / u64::from(dpb);
    assert_eq!(gdt_block, expected);
    assert_ne!(
        gdt_block, classical,
        "META_BG block must not equal classical formula"
    );
}

#[test]
fn group_desc_slot_meta_bg_mixed() {
    if !crate::test_support::fixture_available("ext4-meta-bg.img") {
        eprintln!("skipping: ext4-meta-bg.img fixture not generated");
        return;
    }
    let mut bytes = crate::test_support::load_image("ext4-meta-bg.img").into_inner();

    // Patch s_first_meta_bg = 1 to enable mixed mode: groups in metagroup 0
    // use the classical GDT layout, groups >= dpb use the META_BG layout.
    let s_first_meta_bg_offset = 1024 + 0x104;
    bytes[s_first_meta_bg_offset..s_first_meta_bg_offset + 4].copy_from_slice(&1u32.to_le_bytes());
    let sb: &[u8; 1024] = (&bytes[1024..2048]).try_into().unwrap();
    let new_csum = crate::checksum::compute_superblock_csum(sb);
    bytes[1024 + 0x3FC..1024 + 0x400].copy_from_slice(&new_csum.to_le_bytes());

    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = crate::Ext::new(&mut cursor).expect("open mixed-mode patch");
    assert!(ext.is_meta_bg());
    assert_eq!(ext.gdt_layout.first_meta_bg(), 1);

    let sb_host = alloc::vec![0u8; ext.block_size() as usize];
    let mutator = Mutator::new(&ext, &sb_host);

    // Group 0 is in the classical prefix (desc_block_nr 0 < first_meta_bg=1).
    let (gdt_block_classical, _, _) = mutator.group_desc_slot(0).expect("slot 0");
    let expected_classical = crate::block_group::descriptor_block_for_group(&ext.gdt_layout, 0);
    assert_eq!(gdt_block_classical, expected_classical);

    // Group dpb is the first group in metagroup 1 (META_BG range).
    let dpb = ext.gdt_layout.desc_per_block();
    if dpb >= ext.group_count() {
        eprintln!("skipping mixed-mode META_BG branch: fixture too small");
        return;
    }
    let (gdt_block_meta_bg, _, _) = mutator.group_desc_slot(dpb).expect("slot dpb");
    let expected_meta_bg = crate::block_group::descriptor_block_for_group(&ext.gdt_layout, dpb);
    assert_eq!(gdt_block_meta_bg, expected_meta_bg);

    // Mixed-mode produces different GDT block addresses for the two groups.
    assert_ne!(
        gdt_block_classical, gdt_block_meta_bg,
        "mixed-mode classical and META_BG groups must resolve to different GDT blocks"
    );
}
