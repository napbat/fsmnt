//! The finalizer: it marks the blocks of modified inodes as allocated.

use crate::sorted_map::SortedSet;

use super::*;

fn clear_block_bitmap_bit_in_image(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    pblk: u64,
) {
    let group =
        usize::try_from((pblk - u64::from(ext.first_data_block)) / u64::from(ext.blocks_per_group))
            .expect("the test fixture value fits in usize");
    let block_in_group = (pblk - u64::from(ext.first_data_block)) % u64::from(ext.blocks_per_group);
    let alloc_unit = block_in_group / u64::from(ext.blocks_per_cluster);
    let bitmap_block = ext.group_descs[group].block_bitmap;
    let byte_offset = usize::try_from(bitmap_block).expect("the test fixture value fits in usize")
        * ext.block_size() as usize
        + (alloc_unit / 8) as usize;
    let mask = 1u8 << (alloc_unit % 8);
    cursor.get_mut()[byte_offset] &= !mask;
}

fn write_disk_block(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    block: u64,
    content: &[u8],
) {
    assert_eq!(content.len(), ext.block_size() as usize);
    let offset = usize::try_from(block).expect("the test fixture value fits in usize")
        * ext.block_size() as usize;
    cursor.get_mut()[offset..offset + content.len()].copy_from_slice(content);
}

fn index_root(entries: &[(u32, u64)], max: u16, depth: u16) -> [u8; 60] {
    let mut root = [0u8; 60];
    root[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    root[2..4].copy_from_slice(
        &(u16::try_from(entries.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    root[4..6].copy_from_slice(&max.to_le_bytes());
    root[6..8].copy_from_slice(&depth.to_le_bytes());
    for (idx, &(logical, child)) in entries.iter().enumerate() {
        write_index_record(&mut root, 12 + idx * 12, logical, child);
    }
    root
}

fn leaf_block_bytes(ext: &crate::Ext, extents: &[RawExtent], max: u16) -> Vec<u8> {
    let mut block = alloc::vec![0u8; ext.block_size() as usize];
    block[0..2].copy_from_slice(&EXTENT_MAGIC.to_le_bytes());
    block[2..4].copy_from_slice(
        &(u16::try_from(extents.len()).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
    block[4..6].copy_from_slice(&max.to_le_bytes());
    for (idx, extent) in extents.iter().enumerate() {
        write_extent_record(&mut block, 12 + idx * 12, *extent);
    }
    block
}

fn write_index_record(buf: &mut [u8], offset: usize, logical: u32, child: u64) {
    buf[offset..offset + 4].copy_from_slice(&logical.to_le_bytes());
    buf[offset + 4..offset + 8].copy_from_slice(
        &(u32::try_from(child).expect("the test fixture value fits in u32")).to_le_bytes(),
    );
    buf[offset + 8..offset + 10].copy_from_slice(
        &(u16::try_from(child >> 32).expect("the test fixture value fits in u16")).to_le_bytes(),
    );
}

fn set_inline_data_flag(raw_inode: &mut [u8]) {
    let flags = u32::from_le_bytes(raw_inode[0x20..0x24].try_into().unwrap())
        | crate::inode::InodeFlags::INLINE_DATA_FL.bits();
    raw_inode[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
}

fn set_extents_flag(raw_inode: &mut [u8]) {
    let flags = u32::from_le_bytes(raw_inode[0x20..0x24].try_into().unwrap())
        | crate::inode::InodeFlags::EXTENTS_FL.bits();
    raw_inode[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
}

fn run_finalizer(
    ext: &crate::Ext,
    cursor: &mut fsmnt_testkit::Cursor<Vec<u8>>,
    mut overlay: BlockOverlay,
    modified_inodes: &SortedSet<u32>,
    plan: &mut FastCommitPlan,
) -> BlockOverlay {
    let sb_host_bytes = overlay.sb_host_block_content.to_vec();
    let mutator = Mutator::new(ext, &sb_host_bytes).expect("the mutator");
    let mutator = {
        let mut reader = compose_reader(cursor, &overlay);
        finalize_pass(ext, &mut reader, mutator, modified_inodes, plan).expect("pass-C finalizer")
    };
    let delta = {
        let mut reader = compose_reader(cursor, &overlay);
        mutator.finalize(&mut reader).expect("finalize pass-C")
    };
    merge_delta_into_overlay(&mut overlay, delta).expect("memory for the test");
    overlay
}

#[test]
fn finalizer_marks_data_blocks_allocated_for_modified_inodes() {
    let (ext, mut cursor) = fixture_ext();
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");
    let overlay = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 12;
    let pblk = first_root_data_block(&ext, &mut cursor) + 32;
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &overlay, inum);
    set_inode_extent_root(&mut raw, leaf_root(&[raw_extent(0, 2, pblk, false)], 4));
    set_inode_size(&mut raw, u64::from(BS) * 2);
    write_raw_inode_to_image(&ext, &mut cursor, inum, &raw);
    clear_block_bitmap_bit_in_image(&ext, &mut cursor, pblk);
    clear_block_bitmap_bit_in_image(&ext, &mut cursor, pblk + 1);
    assert!(!overlay_block_bitmap_bit(&ext, &mut cursor, &overlay, pblk));
    assert!(!overlay_block_bitmap_bit(
        &ext,
        &mut cursor,
        &overlay,
        pblk + 1
    ));

    let mut modified_inodes = SortedSet::new();
    modified_inodes.insert(inum).expect("memory for the test");
    let mut plan = FastCommitPlan {
        stop: Some(FastCommitStop {
            position: FastCommitPosition {
                fc_block: FC_FIRST,
                block_offset: 0,
                fs_byte_offset: u64::from(FC_FIRST) * u64::from(BS),
            },
            last_committed_tid: Some(TID),
            reason: FastCommitStopReason::RegionExhaustedMidTransaction,
        }),
        ..FastCommitPlan::default()
    };

    let overlay = run_finalizer(&ext, &mut cursor, overlay, &modified_inodes, &mut plan);

    assert!(overlay_block_bitmap_bit(&ext, &mut cursor, &overlay, pblk));
    assert!(overlay_block_bitmap_bit(
        &ext,
        &mut cursor,
        &overlay,
        pblk + 1
    ));
    assert_eq!(plan.allocation_units_marked_allocated, 2);
    assert!(plan.stop.is_some(), "pass-C must not clear existing stops");
    assert!(plan.warnings.is_empty());
}

#[test]
fn finalizer_marks_internal_index_blocks_allocated() {
    let (mut ext, mut cursor) = fixture_ext();
    ext.checksum_seed = None;
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");
    let overlay = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 12;
    let index_block = first_root_data_block(&ext, &mut cursor) + 64;
    let data_pblk = index_block + 4;
    let leaf = leaf_block_bytes(&ext, &[raw_extent(0, 1, data_pblk, false)], 340);
    write_disk_block(&ext, &mut cursor, index_block, &leaf);
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &overlay, inum);
    set_inode_extent_root(&mut raw, index_root(&[(0, index_block)], 4, 1));
    set_inode_size(&mut raw, u64::from(BS));
    write_raw_inode_to_image(&ext, &mut cursor, inum, &raw);
    clear_block_bitmap_bit_in_image(&ext, &mut cursor, index_block);
    clear_block_bitmap_bit_in_image(&ext, &mut cursor, data_pblk);

    let mut modified_inodes = SortedSet::new();
    modified_inodes.insert(inum).expect("memory for the test");
    let mut plan = FastCommitPlan::default();
    let overlay = run_finalizer(&ext, &mut cursor, overlay, &modified_inodes, &mut plan);

    assert!(overlay_block_bitmap_bit(
        &ext,
        &mut cursor,
        &overlay,
        index_block
    ));
    assert!(overlay_block_bitmap_bit(
        &ext,
        &mut cursor,
        &overlay,
        data_pblk
    ));
    assert_eq!(plan.allocation_units_marked_allocated, 2);
    assert!(plan.warnings.is_empty());
}

#[test]
fn finalizer_skips_inline_data_inodes() {
    let (ext, mut cursor) = fixture_ext();
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");
    let overlay = classic_overlay_for_fixture(&ext, &mut cursor);
    let inum = 12;
    let pblk = first_root_data_block(&ext, &mut cursor) + 96;
    let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &overlay, inum);
    set_inode_extent_root(&mut raw, leaf_root(&[raw_extent(0, 1, pblk, false)], 4));
    set_inline_data_flag(&mut raw);
    set_inode_size(&mut raw, 0);
    write_raw_inode_to_image(&ext, &mut cursor, inum, &raw);
    clear_block_bitmap_bit_in_image(&ext, &mut cursor, pblk);

    let mut modified_inodes = SortedSet::new();
    modified_inodes.insert(inum).expect("memory for the test");
    let mut plan = FastCommitPlan::default();
    let overlay = run_finalizer(&ext, &mut cursor, overlay, &modified_inodes, &mut plan);

    assert!(!overlay_block_bitmap_bit(&ext, &mut cursor, &overlay, pblk));
    assert_eq!(plan.allocation_units_marked_allocated, 0);
    assert!(plan.warnings.is_empty());
}

#[test]
fn finalizer_emits_warning_on_corrupt_extent_tree_and_continues_other_inodes() {
    let (ext, mut cursor) = fixture_ext();
    assert!(!ext.has_bigalloc(), "test assumes non-bigalloc fixture");
    let overlay = classic_overlay_for_fixture(&ext, &mut cursor);
    let corrupt_inum = 12;
    let valid_inum = 13;
    let pblk = first_root_data_block(&ext, &mut cursor) + 128;

    let mut corrupt_raw = raw_inode_from_overlay(&ext, &mut cursor, &overlay, corrupt_inum);
    set_inode_mode(&mut corrupt_raw, S_IFREG | 0o644);
    set_extents_flag(&mut corrupt_raw);
    corrupt_raw[0x28..0x2A].copy_from_slice(&0xDEADu16.to_le_bytes());
    write_raw_inode_to_image(&ext, &mut cursor, corrupt_inum, &corrupt_raw);

    let mut valid_raw = raw_inode_from_overlay(&ext, &mut cursor, &overlay, valid_inum);
    set_inode_extent_root(
        &mut valid_raw,
        leaf_root(&[raw_extent(0, 1, pblk, false)], 4),
    );
    set_inode_size(&mut valid_raw, u64::from(BS));
    write_raw_inode_to_image(&ext, &mut cursor, valid_inum, &valid_raw);
    clear_block_bitmap_bit_in_image(&ext, &mut cursor, pblk);

    let modified_inodes = {
        let mut inodes = SortedSet::new();
        inodes
            .extend([corrupt_inum, valid_inum])
            .expect("memory for the test");
        inodes
    };
    let mut plan = FastCommitPlan::default();
    let overlay = run_finalizer(&ext, &mut cursor, overlay, &modified_inodes, &mut plan);

    assert_eq!(plan.warnings.len(), 1);
    assert_eq!(
        plan.warnings[0].kind,
        FastCommitWarningKind::FinalizerExtentWalkFailed { inum: corrupt_inum }
    );
    assert_eq!(plan.warnings[0].occurrences, 1);
    assert!(overlay_block_bitmap_bit(&ext, &mut cursor, &overlay, pblk));
    assert_eq!(plan.allocation_units_marked_allocated, 1);
}

#[test]
fn finalizer_marks_a_created_inode_and_frees_a_removed_one() {
    const INODE: u32 = 12;

    for links in [1_u16, 0] {
        let (ext, mut cursor) = fixture_ext();
        let overlay = classic_overlay_for_fixture(&ext, &mut cursor);
        let mut raw = raw_inode_from_overlay(&ext, &mut cursor, &overlay, INODE);
        raw[0x1A..0x1C].copy_from_slice(&links.to_le_bytes());
        write_raw_inode_to_image(&ext, &mut cursor, INODE, &raw);
        let bitmap = usize::try_from(ext.group_descs[0].inode_bitmap).unwrap();
        let size = ext.block_size() as usize;
        let (byte, mask) = ((INODE as usize - 1) / 8, 1 << ((INODE - 1) % 8));
        let place = bitmap * size + byte;
        if links > 0 {
            cursor.get_mut()[place] &= !mask;
        }
        assert_eq!(cursor.get_ref()[place] & mask != 0, links == 0);

        let mut modified_inodes = SortedSet::new();
        modified_inodes.insert(INODE).unwrap();
        let mut plan = FastCommitPlan::default();
        let overlay = run_finalizer(&ext, &mut cursor, overlay, &modified_inodes, &mut plan);
        assert!(plan.warnings.is_empty());
        let content = overlay.blocks.get(&(bitmap as u64)).unwrap();
        assert_eq!(content[byte] & mask != 0, links > 0);
    }
}
