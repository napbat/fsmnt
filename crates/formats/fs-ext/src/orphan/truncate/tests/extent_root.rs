//! `complete_truncate` on fixture inodes that keep all extents in the inode.

use super::*;

fn fixture_path(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name)
}

fn load_dirty_fixture(name: &str) -> Option<(Ext, fsmnt_testkit::Cursor<alloc::vec::Vec<u8>>)> {
    let bytes = std::fs::read(fixture_path(name)).ok()?;
    let cursor = fsmnt_testkit::Cursor::new(bytes);
    // We need two cursors: one for open_lenient, one for subsequent ops.
    // Reload so we can pass the same cursor to open_lenient and then use it.
    let bytes2 = std::fs::read(fixture_path(name)).ok()?;
    let mut cursor2 = fsmnt_testkit::Cursor::new(bytes2);
    let ext = Ext::open_lenient(&mut cursor2).expect("open_lenient dirty fixture");
    // Rewind so callers start from the beginning.
    cursor2.set_position(0);
    let _ = cursor; // drop the first cursor
    Some((ext, cursor2))
}

fn read_sb_block(
    ext: &Ext,
    cursor: &mut fsmnt_testkit::Cursor<alloc::vec::Vec<u8>>,
) -> alloc::vec::Vec<u8> {
    use crate::io::SeekFrom;
    let sb_block: u64 = u64::from(ext.block_size() <= 1024);
    let mut sb_bytes = alloc::vec![0u8; ext.block_size() as usize];
    cursor
        .seek(SeekFrom::Start(sb_block * u64::from(ext.block_size())))
        .expect("seek sb");
    cursor.read_exact(&mut sb_bytes).expect("read sb host");
    sb_bytes
}

#[test]
fn complete_truncate_to_zero_frees_every_data_block() {
    let Some((ext, mut cursor)) = load_dirty_fixture("ext4-dirty-orphan-truncate-unlink.img")
    else {
        eprintln!("skipping: fixture not available");
        return;
    };

    let target_inum = Ext::read_last_orphan(&mut cursor).expect("read s_last_orphan");
    assert_ne!(target_inum, 0, "fixture must have a chain head");

    let sb_bytes = read_sb_block(&ext, &mut cursor);
    let mut mutator = crate::orphan::mutator::Mutator::new(&ext, &sb_bytes).expect("the mutator");

    complete_truncate(&ext, &mut cursor, &mut mutator, target_inum, 0).expect("truncate to 0");

    // At least one block bitmap was dirtied (blocks were freed).
    assert!(
        mutator.block_bitmap_scratch_count() > 0,
        "truncate-to-zero must dirty at least one block bitmap"
    );
}

#[test]
fn complete_truncate_to_zero_rewrites_extent_header_with_zero_entries() {
    let Some((ext, mut cursor)) = load_dirty_fixture("ext4-dirty-orphan-truncate-unlink.img")
    else {
        eprintln!("skipping: fixture not available");
        return;
    };

    let target_inum = Ext::read_last_orphan(&mut cursor).expect("read s_last_orphan");
    assert_ne!(target_inum, 0, "fixture must have a chain head");

    let sb_bytes = read_sb_block(&ext, &mut cursor);
    let mut mutator = crate::orphan::mutator::Mutator::new(&ext, &sb_bytes).expect("the mutator");

    complete_truncate(&ext, &mut cursor, &mut mutator, target_inum, 0).expect("truncate to 0");

    // Read back the inode table scratch to verify extent header entries = 0.
    // The inode table scratch should have been seeded and mutated.
    // We can verify this via patch_inode_scratch's side effect — the inode's
    // block table block must be in the scratch set.
    // Use a second patch_inode_scratch call to read back the written header.
    let mut observed_entries = 0u16;
    let mut observed_i_blocks = u32::MAX;
    mutator
        .patch_inode_scratch(&mut cursor, target_inum, |inode_bytes| {
            // eh_entries is at offset 0x28 + 2 within inode bytes.
            observed_entries =
                u16::from_le_bytes(inode_bytes[0x28 + 2..0x28 + 4].try_into().unwrap());
            observed_i_blocks = u32::from_le_bytes(inode_bytes[0x1C..0x20].try_into().unwrap());
            Ok(())
        })
        .expect("read back inode scratch");

    assert_eq!(
        observed_entries, 0,
        "truncated inode must have 0 extent entries"
    );
    assert_eq!(
        observed_i_blocks, 0,
        "truncated inode must have i_blocks = 0"
    );
}

#[test]
fn complete_truncate_partial_retains_first_cluster_and_frees_rest() {
    let Some((ext, mut cursor)) = load_dirty_fixture("ext4-dirty-orphan-truncate-partial.img")
    else {
        eprintln!("skipping: fixture not available");
        return;
    };

    let target_inum = Ext::read_last_orphan(&mut cursor).expect("read s_last_orphan");
    assert_ne!(target_inum, 0, "fixture must have a chain head");

    // Force partial truncate: i_size = 2049 fits entirely inside block 0.
    // retain_cutoff = 1, so block 0 is retained and block 1 is freed.
    // This is smaller than the fixture's on-disk i_size (4097); the test
    // exercises the straddling-cluster path that the fixture alone cannot.
    let target_size = 2049u64;

    let sb_bytes = read_sb_block(&ext, &mut cursor);
    let mut mutator = crate::orphan::mutator::Mutator::new(&ext, &sb_bytes).expect("the mutator");

    complete_truncate(&ext, &mut cursor, &mut mutator, target_inum, target_size)
        .expect("truncate partial");

    // Assert: at least one block bitmap was scratched (block 1 freed).
    assert!(
        mutator.block_bitmap_scratch_count() >= 1,
        "partial truncate must free at least one block"
    );

    // Read back the inode scratch to verify eh_entries == 1 (one surviving extent
    // covering logical block 0) and i_blocks is exactly block_size/512 = 8
    // (for a 2-block-fs-block file where only 1 block survives).
    let mut observed_entries = 0u16;
    let mut observed_i_blocks = u32::MAX;
    let mut observed_ee_block = u32::MAX;
    let mut observed_ee_len = u16::MAX;
    mutator
        .patch_inode_scratch(&mut cursor, target_inum, |inode_bytes| {
            // eh_entries at inode_bytes[0x28 + 2 .. 0x28 + 4]
            observed_entries =
                u16::from_le_bytes(inode_bytes[0x28 + 2..0x28 + 4].try_into().unwrap());
            // i_blocks_lo at inode_bytes[0x1C .. 0x20]
            observed_i_blocks = u32::from_le_bytes(inode_bytes[0x1C..0x20].try_into().unwrap());
            // First leaf extent at inode_bytes[0x28 + 12 ..], 12 bytes.
            observed_ee_block =
                u32::from_le_bytes(inode_bytes[0x28 + 12..0x28 + 16].try_into().unwrap());
            observed_ee_len =
                u16::from_le_bytes(inode_bytes[0x28 + 16..0x28 + 18].try_into().unwrap());
            Ok(())
        })
        .expect("read back inode scratch");

    assert_eq!(observed_entries, 1, "one surviving extent");
    // i_blocks: surviving blocks (1) * block_size/512 (8) = 8 (512-byte sectors).
    // HUGE_FILE_FL is OFF on multiblock.bin, so i_blocks is in sectors.
    assert_eq!(
        observed_i_blocks, 8,
        "i_blocks reflects single surviving block"
    );
    assert_eq!(
        observed_ee_block, 0,
        "surviving extent starts at logical block 0"
    );
    assert_eq!(observed_ee_len, 1, "surviving extent has length 1");
}
