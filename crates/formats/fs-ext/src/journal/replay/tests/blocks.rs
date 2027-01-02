//! Descriptor, commit, and revocation block processing.

use super::*;

fn compute_commit_block_bytes(bs: usize, seed: u32, sequence: u32) -> Vec<u8> {
    let mut blk = alloc::vec![0u8; bs];
    blk[..12].copy_from_slice(&hdr(BT_COMMIT, sequence));
    blk[0xC] = 4;
    blk[0xD] = 4;
    let csum =
        crate::journal::checksum::block_tail_checksum_split(seed, &blk[..0x10], &blk[0x14..]);
    blk[0x10..0x14].copy_from_slice(&csum.to_be_bytes());
    blk
}

#[test]
fn header_dispatch_detects_descriptor() {
    let block_size = 4096usize;
    let mut desc = alloc::vec![0u8; block_size];
    desc[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, 1));
    let parsed = JbdHeader::ref_from_bytes(&desc[..12]).expect("parse");
    assert_eq!(parsed.h_blocktype.get(), BT_DESCRIPTOR);
}

#[test]
fn header_dispatch_detects_commit_and_revocation() {
    assert_eq!(u32::from_be_bytes([0, 0, 0, 2]), BT_COMMIT);
    assert_eq!(u32::from_be_bytes([0, 0, 0, 5]), BT_REVOCATION);
}

#[test]
fn process_descriptor_accumulates_writes() {
    let bs = 4096usize;
    let mut desc = alloc::vec![0u8; bs];
    desc[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, 1));
    desc[12..16].copy_from_slice(&42u32.to_be_bytes());
    desc[16..20].copy_from_slice(&crate::journal::tags::TAG_FLAG_LAST.to_be_bytes());
    desc[20..24].copy_from_slice(&0u32.to_be_bytes());
    desc[24..28].copy_from_slice(&0u32.to_be_bytes());
    let mut data = alloc::vec![0u8; bs];
    data[0..8].copy_from_slice(b"HELLOJRN");
    let mut mem = InMemJournal {
        blocks: alloc::vec![alloc::vec![0u8; bs], desc, data, alloc::vec![0u8; bs]],
        block_size: u32::try_from(bs).expect("the test fixture value fits in u32"),
    };
    // Use None mode so checksum verification is skipped; this test covers
    // write accumulation only.
    let mut st = WalkState::new(&dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        JournalChecksumMode::None,
    ))
    .expect("the walk state");
    mem.read_block(1, &mut st.scratch).expect("read descriptor");
    process_descriptor(&mut mem, &mut st).expect("process");
    assert_eq!(st.pending.writes.len(), 1);
    assert_eq!(st.pending.writes[0].fs_block, 42);
    assert_eq!(&st.pending.writes[0].content[0..8], b"HELLOJRN");
    assert_eq!(st.cur, 3);
}

#[test]
fn revocation_parses_32bit_entries() {
    let bs = 4096usize;
    let mut blk = alloc::vec![0u8; bs];
    blk[..12].copy_from_slice(&hdr(BT_REVOCATION, 1));
    let entries: [u32; 3] = [100, 200, 300];
    blk[12..16].copy_from_slice(&(16u32 + 12).to_be_bytes());
    for (i, e) in entries.iter().enumerate() {
        let off = 16 + i * 4;
        blk[off..off + 4].copy_from_slice(&e.to_be_bytes());
    }
    let mut st = WalkState::new(&dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        JournalChecksumMode::None,
    ))
    .expect("the walk state");
    st.scratch.copy_from_slice(&blk);
    let r = process_revocation(&mut st).expect("the block");
    assert!(r.is_none());
    assert_eq!(st.pending.revocations, alloc::vec![100u64, 200, 300]);
}

#[test]
fn commit_closes_transaction_v3() {
    let bs = 4096usize;
    let mut st = WalkState::new(&dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        JournalChecksumMode::V3Crc32c,
    ))
    .expect("the walk state");
    st.pending.writes.push(PendingWrite {
        fs_block: 7,
        content: alloc::vec![0u8; bs].into_boxed_slice(),
        escape: false,
    });
    st.pending.descriptor_count = 1;

    let blk = compute_commit_block_bytes(bs, st.seed, st.expected_seq);
    st.scratch.copy_from_slice(&blk);
    let stop = process_commit(&mut st).expect("the block");
    assert!(stop.is_none());
    assert_eq!(st.plan_committed.len(), 1);
    assert_eq!(st.plan_committed[0].sequence, 1);
    assert_eq!(st.committed_meta.len(), 1);
    assert_eq!(st.latest.keys().count(), 1);
    assert_eq!(st.expected_seq, 2);
}

#[test]
fn descriptor_with_truncated_body_stops_instead_of_erroring() {
    // A descriptor whose body is too short for even one tag is
    // structurally bogus. The iterator must yield an error on the first
    // call; process_descriptor maps that to DescriptorBodyInvalid instead
    // of propagating as Err. A 16-byte "block" leaves only 4 bytes of
    // body (less than one legacy tag's 8 bytes).
    let bs = 16usize;
    let mut desc = alloc::vec![0u8; bs];
    desc[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, 1));
    let mut mem = InMemJournal {
        blocks: alloc::vec![alloc::vec![0u8; bs], desc],
        block_size: u32::try_from(bs).expect("the test fixture value fits in u32"),
    };
    let mut st = WalkState::new(&dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        JournalChecksumMode::None,
    ))
    .expect("the walk state");
    mem.read_block(1, &mut st.scratch).expect("read descriptor");
    let reason = process_descriptor(&mut mem, &mut st).expect("stop, not error");
    assert_eq!(reason, Some(StopReason::DescriptorBodyInvalid));
}

#[test]
fn descriptor_rejects_bad_tail_checksum_v3() {
    let bs = 4096usize;
    let mut desc = alloc::vec![0u8; bs];
    desc[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, 1));
    desc[12..16].copy_from_slice(&42u32.to_be_bytes());
    desc[16..20].copy_from_slice(&crate::journal::tags::TAG_FLAG_LAST.to_be_bytes());
    desc[20..24].copy_from_slice(&0u32.to_be_bytes());
    desc[24..28].copy_from_slice(&0u32.to_be_bytes());
    // Write a nonsense tail checksum; the real checksum over the block
    // with the tail zeroed would not match this value.
    let tail_off = bs - 4;
    desc[tail_off..tail_off + 4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());

    let mut mem = InMemJournal {
        blocks: alloc::vec![
            alloc::vec![0u8; bs],
            desc,
            alloc::vec![0u8; bs],
            alloc::vec![0u8; bs]
        ],
        block_size: u32::try_from(bs).expect("the test fixture value fits in u32"),
    };
    let mut st = WalkState::new(&dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        JournalChecksumMode::V3Crc32c,
    ))
    .expect("the walk state");
    mem.read_block(1, &mut st.scratch).expect("read descriptor");
    let reason = process_descriptor(&mut mem, &mut st).expect("process");
    assert!(matches!(
        reason,
        Some(StopReason::DescriptorTailChecksumInvalid)
    ));
}

#[test]
fn descriptor_wraps_data_block_reads_at_ring_boundary() {
    // Place the descriptor at the last block in the ring. Its one data
    // block should be read from `source.first`, immediately after
    // `maxlen`.
    let bs = 4096usize;
    let mode = JournalChecksumMode::None;
    let first = 1u32;
    let maxlen = 4u32; // block 0 is jbd2 superblock, ring = 1..=4
    let mut source = dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        mode,
    );
    source.first = first;
    source.maxlen = maxlen;
    source.start = maxlen; // last ring slot: descriptor lands here

    let mut desc = alloc::vec![0u8; bs];
    desc[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, 1));
    desc[12..16].copy_from_slice(&77u32.to_be_bytes());
    desc[16..20].copy_from_slice(&crate::journal::tags::TAG_FLAG_LAST.to_be_bytes());
    desc[20..24].copy_from_slice(&0u32.to_be_bytes());
    desc[24..28].copy_from_slice(&0u32.to_be_bytes());

    // Populate: block 0 = sb, block 1 = the wrapped data block, blocks 2
    // & 3 unused, and block 4 holds the descriptor.
    let mut data = alloc::vec![0u8; bs];
    data[0..4].copy_from_slice(b"WRAP");
    let mut mem = InMemJournal {
        blocks: alloc::vec![
            alloc::vec![0u8; bs],
            data,
            alloc::vec![0u8; bs],
            alloc::vec![0u8; bs],
            desc,
        ],
        block_size: u32::try_from(bs).expect("the test fixture value fits in u32"),
    };

    let mut st = WalkState::new(&source).expect("the walk state");
    assert_eq!(st.cur, maxlen);
    mem.read_block(maxlen, &mut st.scratch)
        .expect("read descriptor");
    let reason = process_descriptor(&mut mem, &mut st).expect("process");
    assert!(reason.is_none());
    assert_eq!(st.pending.writes.len(), 1);
    assert_eq!(st.pending.writes[0].fs_block, 77);
    assert_eq!(&st.pending.writes[0].content[0..4], b"WRAP");
    // After wrapping, cur should point to the slot after the data block.
    assert_eq!(st.cur, 2);
}

#[test]
fn commit_rejects_bad_data_checksum_v3() {
    let bs = 4096usize;
    let mut desc = alloc::vec![0u8; bs];
    desc[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, 1));
    desc[12..16].copy_from_slice(&42u32.to_be_bytes());
    desc[16..20].copy_from_slice(&crate::journal::tags::TAG_FLAG_LAST.to_be_bytes());
    desc[20..24].copy_from_slice(&0u32.to_be_bytes());
    // Tag's per-block checksum field: plant a wrong value so the per-tag
    // check fires once the descriptor tail checksum has been satisfied.
    desc[24..28].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());

    // Compute a valid descriptor tail checksum so we reach the per-tag
    // check rather than stopping on DescriptorTailChecksumInvalid first.
    let seed = WalkState::new(&dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        JournalChecksumMode::V3Crc32c,
    ))
    .expect("the walk state")
    .seed;
    let tail_off = bs - 4;
    let tail_csum =
        crate::journal::checksum::block_tail_checksum_split(seed, &desc[..tail_off], &[]);
    desc[tail_off..tail_off + 4].copy_from_slice(&tail_csum.to_be_bytes());

    let mut data = alloc::vec![0u8; bs];
    data[0..8].copy_from_slice(b"WRONGCSM");

    let mut mem = InMemJournal {
        blocks: alloc::vec![alloc::vec![0u8; bs], desc, data, alloc::vec![0u8; bs]],
        block_size: u32::try_from(bs).expect("the test fixture value fits in u32"),
    };
    let mut st = WalkState::new(&dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        JournalChecksumMode::V3Crc32c,
    ))
    .expect("the walk state");
    mem.read_block(1, &mut st.scratch).expect("read descriptor");
    let reason = process_descriptor(&mut mem, &mut st).expect("process");
    // Without a commit block, this is a transaction that did not end.
    assert!(reason.is_none());

    st.scratch.fill(0);
    st.scratch[..12].copy_from_slice(&hdr(BT_COMMIT, 1));
    let sum = crate::journal::checksum::block_tail_checksum_split(
        seed,
        &st.scratch[..0x10],
        &st.scratch[0x14..],
    );
    st.scratch[0x10..0x14].copy_from_slice(&sum.to_be_bytes());
    assert!(matches!(
        process_commit(&mut st).expect("the block"),
        Some(StopReason::DataBlockChecksumInvalid { fs_block: 42 })
    ));
}
