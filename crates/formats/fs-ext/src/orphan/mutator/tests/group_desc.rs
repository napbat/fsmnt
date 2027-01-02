//! Group descriptor locations and checksums, with and without `META_BG`.

use super::*;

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
    let mutator = Mutator::new(&ext, &sb_host).expect("the mutator");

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
    let mut mutator = Mutator::new(&ext, &sb_host).expect("the mutator");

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
    let mutator = Mutator::new(&ext, &sb_host).expect("the mutator");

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
    let mutator = Mutator::new(&ext, &sb_host).expect("the mutator");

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
