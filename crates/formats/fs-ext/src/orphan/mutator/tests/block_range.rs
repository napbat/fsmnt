//! `mark_block_range`: bitmap bits and free counts.

use super::*;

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

/// The descriptors start in the block after the superblock at byte 1024.
fn first_gdt_block(ext: &Ext) -> u64 {
    1024 / u64::from(ext.block_size) + 1
}

fn finalized_gdt_block<'a>(
    delta: &'a crate::orphan::plan::OrphanOverlayDelta,
    ext: &Ext,
    group: u32,
) -> &'a [u8] {
    let gdt_block = first_gdt_block(ext)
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
        first_gdt_block(ext) * u64::from(ext.block_size)
            + u64::from(group) * u64::from(ext.desc_size),
    )
    .expect("the test fixture value fits in usize")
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
