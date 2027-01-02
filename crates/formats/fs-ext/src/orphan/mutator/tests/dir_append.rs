//! `dir_append_entry` in linear and indexed directories.

use super::*;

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
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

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
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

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
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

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
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");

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
