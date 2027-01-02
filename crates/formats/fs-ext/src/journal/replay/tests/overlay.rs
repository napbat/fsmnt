//! Overlay contents: applied writes and the superblock host block.

use super::*;
use crate::journal::OverlaySource;

/// Every fixture has `sb_host_block = 0`, and the higher-level tests
/// do not read the content through the trait. This test checks both
/// `OverlaySource` accessors directly.
#[test]
fn block_overlay_overlay_source_accessors_return_stored_fields() {
    let canary_bytes: alloc::vec::Vec<u8> = (10u8..18).collect();
    let overlay = BlockOverlay {
        block_size: 1024,
        blocks: SortedMap::new(),
        // The value 2 differs from both real host blocks, 0 and 1.
        sb_host_block: 2,
        sb_host_block_content: canary_bytes.clone().into_boxed_slice(),
    };

    // Call through the OverlaySource trait to reach the trait impl.
    let via_trait_block = OverlaySource::sb_host_block(&overlay);
    assert_eq!(
        via_trait_block, 2,
        "OverlaySource::sb_host_block must return the stored field — \
         kills `-> 0` and `-> 1` body mutants"
    );

    let via_trait_content = OverlaySource::sb_host_block_content(&overlay);
    assert_eq!(
        via_trait_content,
        canary_bytes.as_slice(),
        "OverlaySource::sb_host_block_content must return the stored buffer — \
         kills `-> Vec::leak(Vec::new())`, `-> Vec::leak(vec![0])`, \
         `-> Vec::leak(vec![1])` body mutants"
    );
}

/// `compute_sb_host_block` picks block 0 with a 1 KiB offset for
/// `block_size` > 1024 and block 1 with no offset for `block_size` ==
/// 1024.
#[test]
fn compute_sb_host_block_at_one_kib_returns_block_one_offset_zero() {
    // block_size > 1024: block 0, offset 1024.
    assert_eq!(compute_sb_host_block(4096), (0, 1024));
    assert_eq!(compute_sb_host_block(2048), (0, 1024));

    // block_size == 1024 (the boundary): block 1, offset 0.
    assert_eq!(
        compute_sb_host_block(1024),
        (1, 0),
        "1 KiB block_size must yield (sb_host_block=1, sb_offset_in_host=0) — \
         kills `> -> >=` (mutant would return (0, 1024))"
    );
}

#[test]
fn apply_restores_escape_and_suppresses_revoked() {
    let bs = 4096usize;
    let mode = JournalChecksumMode::None;
    let source = dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        mode,
    );
    let mut st = WalkState::new(&source).expect("the walk state");

    st.plan_committed.push(CommittedTx {
        sequence: 1,
        commit_time: None,
        data_blocks_applied: 0,
        data_blocks_revoked: 0,
        data_blocks_escaped: 0,
        revocation_entries: 0,
        descriptor_blocks: 1,
    });
    st.committed_meta.push((10, 1, 0, true));
    st.committed_meta.push((20, 1, 0, false));
    let mut escaped_content = alloc::vec![0u8; bs];
    escaped_content[0..4].copy_from_slice(&0u32.to_be_bytes());
    st.latest
        .insert(10, (1, 0, escaped_content.into_boxed_slice(), true))
        .expect("memory for the test");
    st.latest
        .insert(20, (1, 0, alloc::vec![0u8; bs].into_boxed_slice(), false))
        .expect("memory for the test");
    st.revocations.insert(20, 2).expect("memory for the test");

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ext4.img");
    let bytes = std::fs::read(&path).expect("ext4.img fixture");
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = crate::Ext::open_lenient(&mut cursor).expect("lenient open");

    let mut plan = ReplayPlan {
        committed: core::mem::take(&mut st.plan_committed),
        ..ReplayPlan::default()
    };
    let overlay = apply_pass(&ext, &mut cursor, &mut st, &mut plan).expect("apply");

    assert!(overlay.blocks.contains_key(&10));
    assert!(!overlay.blocks.contains_key(&20));
    let restored = overlay.blocks.get(&10).expect("block 10");
    assert_eq!(&restored[0..4], &0xC03B_3998u32.to_be_bytes());
    assert_eq!(plan.committed[0].data_blocks_applied, 1);
    assert_eq!(plan.committed[0].data_blocks_revoked, 1);
    assert_eq!(plan.committed[0].data_blocks_escaped, 1);
}

#[test]
fn apply_drops_out_of_range_blocks() {
    let bs = 4096usize;
    let source = dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        JournalChecksumMode::None,
    );
    let mut st = WalkState::new(&source).expect("the walk state");

    st.plan_committed.push(CommittedTx {
        sequence: 1,
        commit_time: None,
        data_blocks_applied: 0,
        data_blocks_revoked: 0,
        data_blocks_escaped: 0,
        revocation_entries: 0,
        descriptor_blocks: 1,
    });
    // One in-range write and one impossibly-large write. The ext4.img
    // fixture has blocks_count = 4096, so 10 is valid and u64::MAX - 1
    // is not.
    st.committed_meta.push((10, 1, 0, false));
    st.committed_meta.push((u64::MAX - 1, 1, 0, false));
    st.latest
        .insert(10, (1, 0, alloc::vec![0u8; bs].into_boxed_slice(), false))
        .expect("memory for the test");
    st.latest
        .insert(
            u64::MAX - 1,
            (1, 0, alloc::vec![0u8; bs].into_boxed_slice(), false),
        )
        .expect("memory for the test");

    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ext4.img");
    let bytes = std::fs::read(&path).expect("ext4.img fixture");
    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = crate::Ext::open_lenient(&mut cursor).expect("lenient open");

    let mut plan = ReplayPlan {
        committed: core::mem::take(&mut st.plan_committed),
        ..ReplayPlan::default()
    };
    let overlay = apply_pass(&ext, &mut cursor, &mut st, &mut plan).expect("apply");

    assert!(overlay.blocks.contains_key(&10));
    assert!(!overlay.blocks.contains_key(&(u64::MAX - 1)));
    // Only the in-range write counts as applied.
    assert_eq!(plan.committed[0].data_blocks_applied, 1);
    assert_eq!(plan.committed[0].data_blocks_revoked, 0);
}
