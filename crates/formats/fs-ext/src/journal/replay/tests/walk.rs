//! The transaction walk and its wrap at the end of the ring.

use super::*;

#[test]
fn walk_processes_one_tx_and_stops_at_bad_magic() {
    let bs = 4096usize;
    let mode = JournalChecksumMode::None;
    let source = dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        mode,
    );

    let mut desc = alloc::vec![0u8; bs];
    desc[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, 1));
    desc[12..16].copy_from_slice(&42u32.to_be_bytes());
    desc[16..20].copy_from_slice(&crate::journal::tags::TAG_FLAG_LAST.to_be_bytes());
    desc[20..24].copy_from_slice(&0u32.to_be_bytes());
    desc[24..28].copy_from_slice(&0u32.to_be_bytes());

    let data = alloc::vec![0u8; bs];
    let commit = {
        let mut b = alloc::vec![0u8; bs];
        b[..12].copy_from_slice(&hdr(BT_COMMIT, 1));
        b
    };
    let junk = alloc::vec![0u8; bs];

    let mut mem = InMemJournal {
        blocks: alloc::vec![alloc::vec![0u8; bs], desc, data, commit, junk],
        block_size: u32::try_from(bs).expect("the test fixture value fits in u32"),
    };
    let mut plan = ReplayPlan::default();
    walk(&source, &mut mem, &mut plan).expect("walk");
    assert_eq!(plan.committed.len(), 1);
    assert!(matches!(
        plan.stop.as_ref().map(|s| s.reason),
        Some(StopReason::BadMagic),
    ));
}

#[test]
fn classic_walk_reads_last_block_at_s_maxlen_index() {
    // jbd2 1-indexed convention: for s_maxlen=N, valid data block
    // indices are 1..=N inclusive. The walk must read the block at
    // index s_maxlen itself.
    let bs = 4096usize;
    let mode = JournalChecksumMode::None;
    let mut source = dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        mode,
    );
    source.maxlen = 5;
    source.first = 1;
    source.start = 1;

    let mut desc = alloc::vec![0u8; bs];
    desc[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, 1));
    desc[12..16].copy_from_slice(&77u32.to_be_bytes());
    desc[16..20].copy_from_slice(&crate::journal::tags::TAG_FLAG_LAST.to_be_bytes());
    desc[20..24].copy_from_slice(&0u32.to_be_bytes());
    desc[24..28].copy_from_slice(&0u32.to_be_bytes());

    let data = alloc::vec![0u8; bs];
    let commit = {
        let mut b = alloc::vec![0u8; bs];
        b[..12].copy_from_slice(&hdr(BT_COMMIT, 1));
        b
    };
    let revocation = {
        let mut b = alloc::vec![0u8; bs];
        b[..12].copy_from_slice(&hdr(BT_REVOCATION, 2));
        b[12..16].copy_from_slice(&16u32.to_be_bytes());
        b
    };
    let mut mem = InMemJournal {
        blocks: alloc::vec![
            alloc::vec![0u8; bs],
            desc,
            data,
            commit,
            revocation,
            alloc::vec![0u8; bs],
        ],
        block_size: u32::try_from(bs).expect("the test fixture value fits in u32"),
    };

    let mut plan = ReplayPlan::default();
    walk(&source, &mut mem, &mut plan).expect("walk");
    assert_eq!(
        plan.committed.len(),
        1,
        "the descriptor at block 1 must commit"
    );
    let stop = plan.stop.as_ref().expect("stop fires on block 5");
    assert!(matches!(stop.reason, StopReason::BadMagic));
    assert_eq!(
        stop.position.journal_block, 5,
        "stop must register at block index 5 = s_maxlen"
    );
}

#[test]
fn classic_walk_wraps_from_past_maxlen_back_to_first() {
    // Start at s_maxlen itself. After reading that slot, descriptor data
    // should wrap to s_first, then the walk should continue normally.
    let bs = 4096usize;
    let mode = JournalChecksumMode::None;
    let mut source = dummy_source(
        u32::try_from(bs).expect("the test fixture value fits in u32"),
        mode,
    );
    source.maxlen = 4;
    source.first = 1;
    source.start = 4;

    let mut desc_at_4 = alloc::vec![0u8; bs];
    desc_at_4[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, 1));
    desc_at_4[12..16].copy_from_slice(&55u32.to_be_bytes());
    desc_at_4[16..20].copy_from_slice(&crate::journal::tags::TAG_FLAG_LAST.to_be_bytes());
    desc_at_4[20..24].copy_from_slice(&0u32.to_be_bytes());
    desc_at_4[24..28].copy_from_slice(&0u32.to_be_bytes());

    let data_at_1 = {
        let mut d = alloc::vec![0u8; bs];
        d[0..4].copy_from_slice(b"WRAP");
        d
    };
    let commit_at_2 = {
        let mut b = alloc::vec![0u8; bs];
        b[..12].copy_from_slice(&hdr(BT_COMMIT, 1));
        b
    };

    let mut mem = InMemJournal {
        blocks: alloc::vec![
            alloc::vec![0u8; bs],
            data_at_1,
            commit_at_2,
            alloc::vec![0u8; bs],
            desc_at_4,
        ],
        block_size: u32::try_from(bs).expect("the test fixture value fits in u32"),
    };

    let mut plan = ReplayPlan::default();
    walk(&source, &mut mem, &mut plan).expect("walk");
    assert_eq!(plan.committed.len(), 1);
}

#[test]
fn walk_propagates_real_io_errors() {
    struct IoErrorReader;
    impl JournalBlockReader for IoErrorReader {
        fn read_block(&mut self, _b: u32, _buf: &mut [u8]) -> Result<()> {
            Err(crate::io::Error::from(crate::io::ErrorKind::Other).into())
        }
    }

    let source = dummy_source(4096, JournalChecksumMode::None);
    let mut reader = IoErrorReader;
    let mut plan = ReplayPlan::default();
    let err = walk(&source, &mut reader, &mut plan).expect_err("io error must propagate");
    assert!(matches!(err, ExtError::Io(_)), "got {err:?}");
    assert!(
        plan.stop.is_none(),
        "no Truncated stop for a real I/O error"
    );
}
