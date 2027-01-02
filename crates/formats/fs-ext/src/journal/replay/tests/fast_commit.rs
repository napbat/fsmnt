//! The fast-commit phase of the overlay build.

use super::*;
use crate::journal::fast_commit::test_support::{FcTxBuilder, fc_region};

const TEST_CLASSIC_SEQ: u32 = 100;
const TEST_CLASSIC_START: u32 = 1;

struct TestBorrowedReader<'a, 'e, T> {
    file: &'a mut crate::journal::source::JournalFile<'e>,
    fs: &'a mut T,
}

impl<T: Read + Seek> JournalBlockReader for TestBorrowedReader<'_, '_, T> {
    fn read_block(&mut self, journal_block: u32, buf: &mut [u8]) -> Result<()> {
        self.file.read_block(self.fs, u64::from(journal_block), buf)
    }
}

fn classic_last_sequence<T: Read + Seek>(
    ext: &crate::Ext,
    fs: &mut T,
    source: &JournalSource,
) -> Option<u32> {
    let mut journal_file = crate::journal::source::open_journal_file(
        ext,
        fs,
        source,
        &crate::journal::source::JournalLocator::Inode,
    )
    .expect("open journal file");

    let mut reader = TestBorrowedReader {
        file: &mut journal_file,
        fs,
    };
    let mut plan = ReplayPlan::default();
    let _st = walk(source, &mut reader, &mut plan).expect("classic journal walk");
    plan.committed.last().map(|tx| tx.sequence)
}

fn raw_inode_bytes<T: Read + Seek>(ext: &crate::Ext, fs: &mut T, inum: u32) -> Vec<u8> {
    let group = (inum - 1) / ext.inodes_per_group;
    let index = (inum - 1) % ext.inodes_per_group;
    let table_block = ext.group_descs[group as usize].inode_table;
    let offset =
        table_block * u64::from(ext.block_size()) + u64::from(index) * u64::from(ext.inode_size());
    fs.seek(SeekFrom::Start(offset)).expect("seek raw inode");
    let mut bytes = alloc::vec![0u8; usize::from(ext.inode_size())];
    fs.read_exact(&mut bytes).expect("read raw inode");
    bytes
}

fn patch_journal_sb_for_fast_commit(bytes: &mut Vec<u8>, num_fc_blocks: u32) -> JournalSource {
    let (sb_off, checksum_mode_uses_sb_checksum, patched_maxlen) = {
        let mut cursor = fsmnt_testkit::Cursor::new(bytes.as_slice());
        let ext = crate::Ext::open_lenient(&mut cursor).expect("open ext4 fixture");
        let source = crate::journal::source::open_journal_source(&ext, &mut cursor)
            .expect("open journal source")
            .expect("journal source");
        let journal_inode = ext
            .inode(&mut cursor, ext.journal_inum())
            .expect("read journal inode");
        let journal_blocks = u32::try_from(journal_inode.size() / u64::from(ext.block_size()))
            .expect("journal block count fits u32");
        let sb_off = journal_block_host_offset(&ext, &mut cursor, 0);
        let uses_checksum = matches!(
            source.source.checksum_mode,
            JournalChecksumMode::V2Crc32c | JournalChecksumMode::V3Crc32c
        );
        (
            sb_off,
            uses_checksum,
            source.source.maxlen.min(journal_blocks - 1),
        )
    };

    let sb_range = sb_off..sb_off + 1024;
    let sb = &mut bytes[sb_range];
    sb[0x10..0x14].copy_from_slice(&patched_maxlen.to_be_bytes());
    sb[0x18..0x1C].copy_from_slice(&TEST_CLASSIC_SEQ.to_be_bytes());
    sb[0x1C..0x20].copy_from_slice(&TEST_CLASSIC_START.to_be_bytes());
    sb[0x24..0x28].copy_from_slice(&0u32.to_be_bytes());
    sb[0x28..0x2C].copy_from_slice(&JournalIncompatFeatures::FAST_COMMIT.bits().to_be_bytes());
    sb[0x50] = 0;
    sb[0x54..0x58].copy_from_slice(&num_fc_blocks.to_be_bytes());
    if checksum_mode_uses_sb_checksum {
        let checksum_off = crate::journal::superblock::JBD_SB_CHECKSUM_OFFSET;
        sb[checksum_off..checksum_off + 4].fill(0);
        let checksum = crate::checksum::crc32c_update(!0, sb);
        sb[checksum_off..checksum_off + 4].copy_from_slice(&checksum.to_be_bytes());
    }

    let mut cursor = fsmnt_testkit::Cursor::new(bytes.as_slice());
    let ext = crate::Ext::open_lenient(&mut cursor).expect("open patched ext4 fixture");
    crate::journal::source::open_journal_source(&ext, &mut cursor)
        .expect("open patched journal source")
        .expect("patched journal source")
        .source
}

fn write_minimal_classic_tx(bytes: &mut Vec<u8>, source: &JournalSource) {
    let block_size = usize::try_from(source.block_size).expect("block size fits usize");
    let fs_target = {
        let mut cursor = fsmnt_testkit::Cursor::new(bytes.as_slice());
        let ext = crate::Ext::open_lenient(&mut cursor).expect("open ext4 fixture");
        journal_block_host_fs_block(&ext, &mut cursor, 10)
    };

    let mut descriptor = alloc::vec![0u8; block_size];
    descriptor[..12].copy_from_slice(&hdr(BT_DESCRIPTOR, TEST_CLASSIC_SEQ));
    descriptor[12..16].copy_from_slice(
        &u32::try_from(fs_target)
            .expect("fixture journal host block fits u32")
            .to_be_bytes(),
    );
    descriptor[16..18].copy_from_slice(&0u16.to_be_bytes());
    descriptor[18..20].copy_from_slice(
        &(u16::try_from(
            crate::journal::tags::TAG_FLAG_LAST | crate::journal::tags::TAG_FLAG_SAME_UUID,
        )
        .expect("the test fixture value fits in u16"))
        .to_be_bytes(),
    );

    let data = alloc::vec![0xA5u8; block_size];
    let mut commit = alloc::vec![0u8; block_size];
    commit[..12].copy_from_slice(&hdr(BT_COMMIT, TEST_CLASSIC_SEQ));
    let stop = alloc::vec![0u8; block_size];

    write_journal_block(bytes, source, TEST_CLASSIC_START, &descriptor);
    write_journal_block(bytes, source, TEST_CLASSIC_START + 1, &data);
    write_journal_block(bytes, source, TEST_CLASSIC_START + 2, &commit);
    write_journal_block(bytes, source, TEST_CLASSIC_START + 3, &stop);
}

fn write_journal_block(bytes: &mut Vec<u8>, source: &JournalSource, block: u32, data: &[u8]) {
    let host_off = {
        let mut cursor = fsmnt_testkit::Cursor::new(bytes.as_slice());
        let ext = crate::Ext::open_lenient(&mut cursor).expect("open ext4 fixture");
        journal_block_host_offset(&ext, &mut cursor, block)
    };
    let end = host_off + data.len();
    bytes[host_off..end].copy_from_slice(data);
    assert_eq!(data.len(), source.block_size as usize);
}

fn write_fc_region_blocks(bytes: &mut Vec<u8>, source: &JournalSource, blocks: &[Vec<u8>]) {
    let fc_first = source
        .maxlen
        .checked_sub(source.effective_num_fc_blocks())
        .expect("FC blocks fit in journal")
        + 1;
    for (i, block) in blocks.iter().enumerate() {
        let host_off = {
            let mut cursor = fsmnt_testkit::Cursor::new(bytes.as_slice());
            let ext = crate::Ext::open_lenient(&mut cursor).expect("open ext4 fixture");
            journal_block_host_offset(
                &ext,
                &mut cursor,
                fc_first + u32::try_from(i).expect("the test fixture value fits in u32"),
            )
        };
        let end = host_off + block.len();
        bytes[host_off..end].copy_from_slice(block);
    }
}

fn journal_block_host_offset<T: Read + Seek>(
    ext: &crate::Ext,
    fs: &mut T,
    journal_block: u32,
) -> usize {
    let inode = ext
        .inode(fs, ext.journal_inum())
        .expect("read journal inode");
    let file = inode.open_file().expect("open journal file");
    let physical = file
        .logical_to_physical_block(fs, journal_block)
        .expect("resolve journal block");
    usize::try_from(physical * u64::from(ext.block_size())).expect("host offset fits usize")
}

fn journal_block_host_fs_block<T: Read + Seek>(
    ext: &crate::Ext,
    fs: &mut T,
    journal_block: u32,
) -> u64 {
    let inode = ext
        .inode(fs, ext.journal_inum())
        .expect("read journal inode");
    let file = inode.open_file().expect("open journal file");
    file.logical_to_physical_block(fs, journal_block)
        .expect("resolve journal block")
}

#[test]
fn fast_commit_plan_returns_none_when_not_constructed() {
    let overlay = BlockOverlay {
        block_size: 4096,
        blocks: SortedMap::new(),
        sb_host_block: 0,
        sb_host_block_content: alloc::vec![0u8; 1024].into_boxed_slice(),
    };
    let jr = JournalReplay::for_test(overlay);
    assert!(jr.fast_commit_plan().is_none());
}

#[test]
fn journal_replay_build_runs_fc_phase_when_feature_set() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ext4.img");
    let mut bytes = std::fs::read(path).expect("read ext4 fixture");
    let source = patch_journal_sb_for_fast_commit(&mut bytes, 4);
    write_fc_region_blocks(
        &mut bytes,
        &source,
        &alloc::vec![alloc::vec![0u8; source.block_size as usize]; 4],
    );
    write_minimal_classic_tx(&mut bytes, &source);

    let expected_tid = {
        let mut cursor = fsmnt_testkit::Cursor::new(bytes.clone());
        let ext = crate::Ext::open_lenient(&mut cursor).expect("open patched ext4 fixture");
        let last_classic_seq = classic_last_sequence(&ext, &mut cursor, &source);
        assert_eq!(last_classic_seq, Some(TEST_CLASSIC_SEQ));
        source.expected_fc_tid(last_classic_seq)
    };
    assert_ne!(expected_tid, source.sequence);

    let inum = 2;
    let mut cursor = fsmnt_testkit::Cursor::new(bytes.as_slice());
    let ext = crate::Ext::open_lenient(&mut cursor).expect("open patched ext4 fixture");
    let mut raw_inode = raw_inode_bytes(&ext, &mut cursor, inum);
    let new_mode =
        u16::from_le_bytes(raw_inode[0x00..0x02].try_into().expect("fixed slice")) ^ 0o001;
    raw_inode[0x00..0x02].copy_from_slice(&new_mode.to_le_bytes());

    let tx = FcTxBuilder::new(expected_tid)
        .head(0)
        .inode(inum, &raw_inode)
        .build();
    let blocks = fc_region(alloc::vec![tx], 4, source.block_size);
    write_fc_region_blocks(&mut bytes, &source, &blocks);

    let mut cursor = fsmnt_testkit::Cursor::new(bytes);
    let ext = crate::Ext::open_lenient(&mut cursor).expect("open ext4 fixture");
    let jr = JournalReplay::build(&ext, &mut cursor).expect("journal replay");

    assert_eq!(
        jr.fast_commit_plan()
            .expect("FC plan should exist")
            .transactions_replayed,
        1
    );
    assert_eq!(
        jr.fast_commit_plan()
            .expect("FC plan should exist")
            .inodes_modified,
        1
    );

    let mut overlay_reader = crate::OverlayReader::new(&mut cursor, &jr);
    let overlaid_inode = ext
        .inode(&mut overlay_reader, inum)
        .expect("read FC-overlaid inode");
    assert_eq!(overlaid_inode.mode(), new_mode);
}
