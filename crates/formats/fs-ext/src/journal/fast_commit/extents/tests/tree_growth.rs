//! Leaf splits, index splits, and depth growth.

use super::*;

fn index_child(node: &[u8], idx: usize) -> u64 {
    let off = 12 + idx * 12;
    let lo = u32::from_le_bytes(node[off + 4..off + 8].try_into().unwrap());
    let hi = u16::from_le_bytes(node[off + 8..off + 10].try_into().unwrap());
    (u64::from(hi) << 32) | u64::from(lo)
}

fn index_root_first_child(root: &[u8]) -> u64 {
    index_child(root, 0)
}

fn index_root_second_child(root: &[u8]) -> u64 {
    index_child(root, 1)
}

fn verify_finalized_extent_block(
    blocks: &SortedMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
    block: u64,
) -> bool {
    let Some(seed) = ext.checksum_seed() else {
        return true;
    };
    let block_bytes = blocks.get(&block).expect("extent block finalized");
    crate::checksum::verify_extent_block(seed, inum, 0, block_bytes)
        == crate::checksum::ChecksumState::Valid
}

/// Walk the finalized extent tree (inode root + external blocks) and
/// collect every leaf extent record, sorted by logical block.
fn finalized_all_leaf_records<T: crate::io::Read + crate::io::Seek>(
    blocks: &SortedMap<u64, Box<[u8]>>,
    ext: &Ext,
    inum: u32,
    cursor: &mut T,
) -> Vec<(u32, u16, u64, bool)> {
    let root = finalized_inode_extent_root(blocks, ext, inum).to_vec();
    let mut out = Vec::new();
    collect_leaf_records(blocks, ext, &root, cursor, &mut out);
    out.sort_by_key(|record| record.0);
    out
}

fn collect_leaf_records<T: crate::io::Read + crate::io::Seek>(
    blocks: &SortedMap<u64, Box<[u8]>>,
    ext: &Ext,
    node: &[u8],
    cursor: &mut T,
    out: &mut Vec<(u32, u16, u64, bool)>,
) {
    let depth = u16::from_le_bytes(node[6..8].try_into().unwrap());
    let entries = u16::from_le_bytes(node[2..4].try_into().unwrap()) as usize;
    if depth == 0 {
        out.extend(decoded_extent_records(node));
        return;
    }
    for idx in 0..entries {
        let child = index_child(node, idx);
        let child_bytes = blocks.get(&child).cloned().unwrap_or_else(|| {
            let mut buf = vec![0u8; ext.block_size() as usize];
            cursor
                .seek(SeekFrom::Start(child * u64::from(ext.block_size())))
                .expect("seek child");
            cursor.read_exact(&mut buf).expect("read child");
            buf.into_boxed_slice()
        });
        collect_leaf_records(blocks, ext, &child_bytes, cursor, out);
    }
}

#[test]
fn add_range_grows_full_inode_root_into_index_root_with_new_leaf() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(
            &[
                raw_extent(0, 1, 100, false),
                raw_extent(10, 1, 110, false),
                raw_extent(20, 1, 120, false),
                raw_extent(30, 1, 130, false),
            ],
            4,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(40, 1, 200, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    assert_eq!(
        u16::from_le_bytes(root[6..8].try_into().unwrap()),
        1,
        "depth"
    );
    assert_eq!(
        u16::from_le_bytes(root[2..4].try_into().unwrap()),
        1,
        "entries"
    );
    let child = index_root_first_child(root);
    assert!(
        finalized_block_bitmap_bit(&delta.blocks, ext, child),
        "new leaf block bitmap bit set"
    );
    assert_eq!(
        finalized_extent_block_records(&delta.blocks, child),
        vec![
            (0, 1, 100, false),
            (10, 1, 110, false),
            (20, 1, 120, false),
            (30, 1, 130, false),
            (40, 1, 200, false),
        ]
    );
    assert!(
        verify_finalized_extent_block(&delta.blocks, ext, TEST_INUM, child),
        "new leaf checksum valid"
    );
}

#[test]
fn add_range_splits_full_external_leaf_when_parent_has_room() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let leaf_block = 220;
    mutator
        .mark_block_range_allocated(&mut cursor, leaf_block, 1)
        .expect("allocate leaf block");
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(
            ext,
            &[
                raw_extent(0, 1, 100, false),
                raw_extent(10, 1, 110, false),
                raw_extent(20, 1, 120, false),
                raw_extent(30, 1, 130, false),
            ],
            4,
            0,
        ),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(40, 1, 200, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    assert_eq!(
        u16::from_le_bytes(root[2..4].try_into().unwrap()),
        2,
        "entries"
    );
    let mut all = finalized_extent_block_records(&delta.blocks, leaf_block);
    let new_leaf = index_root_second_child(root);
    all.extend(finalized_extent_block_records(&delta.blocks, new_leaf));
    assert_eq!(
        all,
        vec![
            (0, 1, 100, false),
            (10, 1, 110, false),
            (20, 1, 120, false),
            (30, 1, 130, false),
            (40, 1, 200, false),
        ]
    );
    assert!(finalized_block_bitmap_bit(&delta.blocks, ext, new_leaf));
    assert!(verify_finalized_extent_block(
        &delta.blocks,
        ext,
        TEST_INUM,
        new_leaf
    ));
}

#[test]
fn add_range_splits_index_node_when_parent_index_also_full() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let leaves: [u64; 4] = [221, 222, 223, 224];
    let index_block = 225;
    for &block in &leaves {
        mutator
            .mark_block_range_allocated(&mut cursor, block, 1)
            .expect("allocate leaf");
    }
    mutator
        .mark_block_range_allocated(&mut cursor, index_block, 1)
        .expect("allocate index");
    for (idx, &block) in leaves.iter().enumerate() {
        let base = (u32::try_from(idx).expect("the test fixture value fits in u32")) * 10;
        stage_extent_block(
            ext,
            &mut cursor,
            &mut mutator,
            TEST_INUM,
            block,
            leaf_block_bytes(
                ext,
                &[
                    raw_extent(base, 1, 1000 + u64::from(base), false),
                    raw_extent(base + 2, 1, 1002 + u64::from(base), false),
                    raw_extent(base + 4, 1, 1004 + u64::from(base), false),
                    raw_extent(base + 6, 1, 1006 + u64::from(base), false),
                ],
                4,
                0,
            ),
        );
    }
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_block,
        index_block_bytes(
            ext,
            &[
                (0, leaves[0]),
                (10, leaves[1]),
                (20, leaves[2]),
                (30, leaves[3]),
            ],
            4,
            1,
        ),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, index_block)], 4, 2),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(1, 1, 1900, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_all_leaf_records(&delta.blocks, ext, TEST_INUM, &mut cursor);
    assert!(records.contains(&(1, 1, 1900, false)), "new extent present");
    assert_eq!(records.len(), 17, "16 original + 1 new extent");
    assert!(records.windows(2).all(|w| w[0].0 < w[1].0), "sorted");
}

#[test]
fn add_range_leaf_split_is_cluster_aligned_under_bigalloc() {
    let (ext, mut cursor, mut mutator) = fixture_bigalloc_mutator(4);
    let leaf_block = 228;
    // Free a low cluster so the metadata-block allocator finds a slot
    // within the bigalloc fixture's cluster-bitmap window.
    mutator
        .mark_block_range_free(&mut cursor, 400, 4)
        .expect("free cluster");
    mutator
        .mark_block_range_allocated(&mut cursor, leaf_block, 1)
        .expect("allocate leaf");
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(
            ext,
            &[
                raw_extent(0, 1, 100, false),
                raw_extent(10, 1, 200, false),
                raw_extent(20, 1, 300, false),
                raw_extent(30, 1, 400, false),
            ],
            4,
            0,
        ),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(40, 1, 500, false))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let root = finalized_inode_extent_root(&delta.blocks, ext, TEST_INUM);
    let new_leaf = index_root_second_child(root);
    assert!(
        new_leaf.is_multiple_of(u64::from(ext.blocks_per_cluster)),
        "allocated metadata block must be cluster-aligned: {new_leaf}"
    );
}

#[test]
fn add_range_returns_requires_metadata_allocation_when_depth_would_exceed_max() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    // depth-5 inline root index -> depth-4..depth-1 external index nodes,
    // each full (4 entries), down to a full leaf. A leaf split must cascade
    // up through every full index node and try to grow the depth-5 root,
    // which would push depth to 6.
    let leaf_block = 240u64;
    let spine: [u64; 4] = [241, 242, 243, 244];
    for &block in spine.iter().chain(core::iter::once(&leaf_block)) {
        mutator
            .mark_block_range_allocated(&mut cursor, block, 1)
            .expect("allocate spine block");
    }
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(
            ext,
            &[
                raw_extent(0, 1, 300, false),
                raw_extent(2, 1, 302, false),
                raw_extent(4, 1, 304, false),
                raw_extent(6, 1, 306, false),
            ],
            4,
            0,
        ),
    );
    // spine[0] is depth-4; spine[3] is depth-1 (children are leaves). Each
    // node's filler entries occupy a per-level numeric band below the band of
    // its parent, because the keys of a child are before the next key of its
    // parent.
    let stubs = |band: u32| [(band + 1, 300u64), (band + 2, 301u64), (band + 3, 302u64)];
    for (level, &block) in spine.iter().enumerate() {
        let depth = u16::try_from(4 - level).expect("the test fixture value fits in u16");
        let child = if level + 1 < spine.len() {
            spine[level + 1]
        } else {
            leaf_block
        };
        let band = stubs(
            (5 - u32::try_from(level).expect("the test fixture value fits in u32")) * 1_000_000,
        );
        stage_extent_block(
            ext,
            &mut cursor,
            &mut mutator,
            TEST_INUM,
            block,
            index_block_bytes(ext, &[(0, child), band[0], band[1], band[2]], 4, depth),
        );
    }
    let root_band = stubs(9_000_000);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(
            &[(0, spine[0]), root_band[0], root_band[1], root_band[2]],
            4,
            5,
        ),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(1, 1, 500, false))
            .expect("add range")
    };

    // The grow cascade allocated several metadata blocks before reaching
    // the depth-5 root and giving up. `apply.rs::stop_current_tx` rolls
    // those back by dropping the per-transaction mutator, so this outcome
    // never leaves orphan metadata blocks behind.
    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::RequiresMetadataAllocation
    ));
}

#[test]
fn del_range_leaf_split_when_punch_overflows_external_leaf() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    let leaf_block = 230;
    mutator
        .mark_block_range_allocated(&mut cursor, leaf_block, 1)
        .expect("allocate leaf");
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_block,
        leaf_block_bytes(
            ext,
            &[
                raw_extent(0, 2, old_pblk, false),
                raw_extent(10, 2, old_pblk + 10, false),
                raw_extent(20, 10, old_pblk + 20, false),
                raw_extent(40, 2, old_pblk + 40, false),
            ],
            4,
            0,
        ),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(0, leaf_block)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 24, 25).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::AppliedNeedsShrink { .. }
    ));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_all_leaf_records(&delta.blocks, ext, TEST_INUM, &mut cursor);
    assert_eq!(
        records,
        vec![
            (0, 2, old_pblk, false),
            (10, 2, old_pblk + 10, false),
            (20, 4, old_pblk + 20, false),
            (26, 4, old_pblk + 26, false),
            (40, 2, old_pblk + 40, false),
        ]
    );
}

#[test]
fn add_range_returns_requires_metadata_allocation_when_unmapped_crosses_next_leaf_bound() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let left_leaf = 204;
    let right_leaf = 205;
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        left_leaf,
        leaf_block_bytes(ext, &[raw_extent(10, 2, 110, false)], 4, 0),
    );
    stage_extent_block(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        right_leaf,
        leaf_block_bytes(ext, &[raw_extent(20, 2, 120, false)], 4, 0),
    );
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        index_root(&[(10, left_leaf), (20, right_leaf)], 4, 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(15, 10, 200, false))
            .expect("add range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::RequiresMetadataAllocation
    ));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    assert_eq!(
        finalized_extent_block_records(&delta.blocks, left_leaf),
        vec![(10, 2, 110, false)]
    );
}

#[test]
fn add_range_partial_update_grows_tree_when_split_overflows_full_leaf() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 10, 100, false)], 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon
            .add_range(TEST_INUM, raw_extent(3, 2, 103, true))
            .expect("add range")
    };

    assert!(matches!(outcome, ExtentSurgeryOutcome::Applied));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_all_leaf_records(&delta.blocks, ext, TEST_INUM, &mut cursor);
    assert_eq!(
        records,
        vec![(0, 3, 100, false), (3, 2, 103, true), (5, 5, 105, false)]
    );
}

#[test]
fn del_range_middle_split_grows_tree_when_punch_overflows_full_leaf() {
    let (ext, mut cursor, mut mutator) = fixture_mutator();
    let old_pblk = first_root_data_block(ext, &mut cursor);
    stage_inode_root(
        ext,
        &mut cursor,
        &mut mutator,
        TEST_INUM,
        leaf_root(&[raw_extent(0, 10, old_pblk, false)], 1),
    );

    let outcome = {
        let mut surgeon = ExtentSurgeon::new(ext, &mut cursor, &mut mutator);
        surgeon.del_range(TEST_INUM, 3, 4).expect("delete range")
    };

    assert!(matches!(
        outcome,
        ExtentSurgeryOutcome::AppliedNeedsShrink { .. }
    ));
    let delta = mutator.finalize(&mut cursor).expect("finalize");
    let records = finalized_all_leaf_records(&delta.blocks, ext, TEST_INUM, &mut cursor);
    assert_eq!(
        records,
        vec![(0, 3, old_pblk, false), (5, 5, old_pblk + 5, false)]
    );
}
