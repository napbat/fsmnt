//! Rejection of extent trees that are corrupt.

use std::io::Write as _;

use super::*;

fn write_disk_block(
    ext: &Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    block: u64,
    content: &[u8],
) {
    assert_eq!(content.len(), ext.block_size() as usize);
    cursor
        .seek(SeekFrom::Start(block * u64::from(ext.block_size())))
        .expect("seek disk block");
    cursor.write_all(content).expect("write disk block");
}

#[test]
fn add_range_rejects_child_depth_mismatch() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let child_block = 202;
    let grandchild_block = 203;
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        grandchild_block,
        leaf_block_bytes(ext, &[], 4, 0),
    );
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        child_block,
        index_block_bytes(ext, &[(0, grandchild_block)], 4, 1),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, child_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 1, 100, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}

#[test]
fn add_range_rejects_overlapping_leaf_entries() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[raw_extent(10, 4, 110, false), raw_extent(12, 2, 120, false)],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(20, 1, 200, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}

#[test]
fn add_range_rejects_unsorted_leaf_entries() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[raw_extent(20, 1, 120, false), raw_extent(10, 1, 110, false)],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(30, 1, 130, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}

#[test]
fn add_range_maps_checksum_failure_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    assert!(
        ext.checksum_seed().is_some(),
        "ext4.img fixture must exercise metadata checksums"
    );
    let leaf_block = 206;
    write_disk_block(
        ext,
        &mut cursor,
        leaf_block,
        &leaf_block_bytes(ext, &[raw_extent(10, 2, 110, false)], 4, 0),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(10, 2, 110, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentBlockChecksumInvalid)
    ));
}

#[test]
fn add_range_maps_child_out_of_range_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, ext.blocks_count)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 1, 100, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::SiblingBlockOutOfRange)
    ));
}

#[test]
fn add_range_maps_malformed_root_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let mut root = leaf_root(&[], 4);
    root[0..2].copy_from_slice(&0xBEEFu16.to_le_bytes());
    stage_inode_root(ext, &mut cursor, &mut mutator, TEST_INUM, root);

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(0, 1, 100, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}

#[test]
fn del_range_maps_checksum_failure_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    assert!(
        ext.checksum_seed().is_some(),
        "ext4.img fixture must exercise metadata checksums"
    );
    let leaf_block = 215;
    write_disk_block(
        ext,
        &mut cursor,
        leaf_block,
        &leaf_block_bytes(ext, &[raw_extent(10, 2, 110, false)], 4, 0),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 10, 11).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentBlockChecksumInvalid)
    ));
}

#[test]
fn del_range_maps_child_out_of_range_to_failed_outcome() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, ext.blocks_count)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 0, 1).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::SiblingBlockOutOfRange)
    ));
}

#[test]
fn del_range_rejects_overlapping_leaf_entries() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[raw_extent(10, 4, 110, false), raw_extent(12, 2, 120, false)],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 11, 11).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::Failed(super::ExtentReplayReason::ExtentHeaderMalformed)
    ));
}
