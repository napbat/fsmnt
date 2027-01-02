//! `adjust_links_count`: increments, underflow, and overflow.

use super::*;

fn scratch_inode_links_count(mutator: &Mutator<'_>, ext: &Ext, inum: u32) -> u16 {
    let (inode_block, inode_offset, inode_size) =
        Mutator::inode_table_slot_for_test(ext, inum).expect("locate inode");
    let scratch = mutator
        .blocks
        .get(&inode_block)
        .expect("inode table block present in scratch");
    le_u16(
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
    le_u16(&block[inode_offset..inode_offset + inode_size], 0x1A)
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

#[test]
fn adjust_links_count_applies_increment() {
    let bytes = crate::test_support::load_clean_ext4_image();
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = Ext::open_lenient(&mut cursor).expect("open ext4.img");
    let sb_host_block = read_sb_block(&ext, &mut cursor);
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");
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
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");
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
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");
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
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");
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
    let mut mutator = Mutator::new(&ext, &sb_host_block).expect("the mutator");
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
