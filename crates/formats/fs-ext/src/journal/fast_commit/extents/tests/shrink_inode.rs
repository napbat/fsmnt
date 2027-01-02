//! `shrink_inode`: the inode size after a range delete.

use super::*;

fn stage_inode_size<T: crate::io::Read + crate::io::Seek>(
    cursor: &mut T,
    mutator: &mut Mutator<'_>,
    inum: u32,
    size: u64,
) {
    mutator
        .patch_inode_scratch(cursor, inum, |inode_bytes| {
            let size_bytes = size.to_le_bytes();
            inode_bytes[0x04..0x08].copy_from_slice(&size_bytes[..4]);
            inode_bytes[0x6C..0x70].copy_from_slice(&size_bytes[4..]);
            Ok(())
        })
        .expect("stage inode size");
}

fn finalized_inode_size(blocks: &SortedMap<u64, Box<[u8]>>, ext: &Ext, inum: u32) -> u64 {
    let inode_bytes = finalized_inode_bytes(blocks, ext, inum);
    let lo = u32::from_le_bytes(inode_bytes[0x04..0x08].try_into().unwrap());
    let hi = u32::from_le_bytes(inode_bytes[0x6C..0x70].try_into().unwrap());
    u64::from(lo) | (u64::from(hi) << 32)
}

#[test]
fn shrink_inode_lowers_i_size_when_extent_end_is_below() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 5, old_pblk, false)], 4),
    );
    stage_inode_size(
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        u64::from(ext.block_size()) * 8,
    );

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        let outcome = surgeon.del_range(TEST_INUM, 3, 4).expect("delete range");
        let end_block_exclusive = shrink_end_block_exclusive(&outcome);
        surgeon
            .shrink_inode(TEST_INUM, end_block_exclusive)
            .expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(0, 3, old_pblk, false)]
    );
    assert_eq!(
        finalized_inode_size(&delta.blocks, ext, TEST_INUM),
        u64::from(ext.block_size()) * 3
    );
}

#[test]
fn shrink_inode_all_extents_deleted_lowers_i_size_to_zero() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 2, old_pblk, false)], 4),
    );
    stage_inode_size(
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        u64::from(ext.block_size()) * 2,
    );

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        let outcome = surgeon.del_range(TEST_INUM, 0, 1).expect("delete range");
        let end_block_exclusive = shrink_end_block_exclusive(&outcome);
        assert_eq!(end_block_exclusive, 0);
        surgeon
            .shrink_inode(TEST_INUM, end_block_exclusive)
            .expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![]
    );
    assert_eq!(finalized_inode_size(&delta.blocks, ext, TEST_INUM), 0);
}

#[test]
fn shrink_inode_noop_does_not_create_inode_table_patch() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .shrink_inode(TEST_INUM, u32::MAX)
            .expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert!(
        delta.blocks.is_empty(),
        "no-op shrink must not stage an inode-table patch"
    );
}

#[test]
fn shrink_inode_truncates_high_i_size_bits() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 2, old_pblk, false)], 4),
    );
    stage_inode_size(&mut cursor, &mut mutator, TEST_INUM, 5 * 1024 * 1024 * 1024);

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.shrink_inode(TEST_INUM, 2).expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_size(&delta.blocks, ext, TEST_INUM),
        u64::from(ext.block_size()) * 2
    );
}

#[test]
fn shrink_inode_middle_delete_uses_furthest_extent_end() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    let original_size = u64::from(ext.block_size()) * 10;
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 10, old_pblk, false)], 4),
    );
    stage_inode_size(&mut cursor, &mut mutator, TEST_INUM, original_size);

    {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        let outcome = surgeon.del_range(TEST_INUM, 3, 4).expect("delete range");
        let end_block_exclusive = shrink_end_block_exclusive(&outcome);
        assert_eq!(end_block_exclusive, 10);
        surgeon
            .shrink_inode(TEST_INUM, end_block_exclusive)
            .expect("shrink inode");
    }

    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_inode_extent_records(&delta.blocks, ext, TEST_INUM),
        vec![(0, 3, old_pblk, false), (5, 5, old_pblk + 5, false)]
    );
    assert_eq!(
        finalized_inode_size(&delta.blocks, ext, TEST_INUM),
        original_size
    );
}
