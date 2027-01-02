//! Writes transactions to the jbd2 journal.
//!
//! The log never wraps. When the next transaction does not fit at the end, all
//! blocks of the older ones are already in their places. So the log starts
//! again at its first block.

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_zeroed;

use super::write_at;
use crate::checksum::crc32c_update;
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::extent::{ExtentAllocation, collect_tagged_extent_blocks_into};
use crate::inode::InodeFlags;
use crate::io::{Read, Seek, Write};
use crate::journal::checksum::{journal_csum_seed, tag_block_checksum};
use crate::journal::features::{
    JournalChecksumMode, JournalIncompatFeatures, JournalSuperblockVersion,
};
use crate::journal::source::{JournalLocator, open_journal_source};
use crate::journal::superblock::{
    JBD_FEATURE_COMPAT_CHECKSUM, JBD_FEATURE_INCOMPAT_64BIT, JBD_FEATURE_INCOMPAT_CSUM_V3,
    JBD_FEATURE_INCOMPAT_FAST_COMMIT, JBD_FEATURE_INCOMPAT_REVOKE, JBD_MAGIC,
    JBD_SB_CHECKSUM_OFFSET,
};
use crate::journal::tags::{
    TAG_FLAG_ESCAPE, TAG_FLAG_LAST, TAG_FLAG_SAME_UUID, tag_len_legacy, tag_len_v3,
};
use crate::orphan::mutator::AllocationKind;
use crate::orphan::walk_indirect_map;
use crate::time::ExtTimestamp;

const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const REVOKE: u32 = 5;
const HEADER: usize = 12;
/// The header of a revoke block has the number of used bytes too.
const REVOKE_HEADER: usize = 16;
/// The checksum at the end of a descriptor and of a revoke block.
const TAIL: usize = 4;
const SUPERBLOCK_SIZE: usize = 1024;
/// The field for the first block of the log in the superblock. Zero means that
/// the log is empty.
const START: usize = 0x1C;

/// A part of the journal that is in one piece on the volume.
#[derive(Clone, Copy, Debug)]
struct Run {
    logical: u64,
    physical: u64,
    count: u64,
}

/// The journal of a volume that is open for changes.
pub(super) struct Log {
    runs: Vec<Run>,
    block_size: u32,
    /// The first block of the log, and the block after its last one.
    first: u32,
    last: u32,
    /// Where the next transaction starts.
    head: u32,
    /// The number of the next transaction.
    sequence: u32,
    superblock: Box<[u8]>,
    /// Space for one block, so that a commit needs no memory.
    buffer: Vec<u8>,
    mode: JournalChecksumMode,
    is_64bit: bool,
    seed: u32,
    uuid: [u8; 16],
    active: bool,
    /// The number of the last transaction that is on the disk.
    pub(super) committed: u64,
}

/// How much fits in one transaction of a journal.
#[derive(Clone, Copy, Debug)]
pub(super) struct Shape {
    space: usize,
    /// The number of tags that fit in a descriptor.
    tags_per_block: usize,
    revokes_per_block: usize,
}

impl Shape {
    /// The number of blocks of the log.
    pub(super) const fn space(self) -> usize {
        self.space
    }

    /// The number of journal blocks for a transaction.
    const fn needed(self, blocks: usize, revokes: usize) -> usize {
        blocks + blocks.div_ceil(self.tags_per_block) + revokes.div_ceil(self.revokes_per_block) + 1
    }

    /// Whether a transaction fits in the empty log.
    pub(super) const fn fits(self, blocks: usize, revokes: usize) -> bool {
        self.needed(blocks, revokes) <= self.space
    }
}

impl core::fmt::Debug for Log {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Log")
            .field("head", &self.head)
            .field("sequence", &self.sequence)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

impl Log {
    /// Finds the journal of a clean volume. Returns `None` if the volume has
    /// none.
    pub(super) fn open<T: Read + Seek>(ext: &Ext, fs: &mut T) -> Result<Option<Self>> {
        let log = Self::load(ext, fs)?;
        if log
            .as_ref()
            .is_some_and(|log| log.superblock_u32(START) != 0)
        {
            return Err(ExtError::NeedsRecovery);
        }
        Ok(log)
    }

    fn load<T: Read + Seek>(ext: &Ext, fs: &mut T) -> Result<Option<Self>> {
        let Some(opened) = open_journal_source(ext, fs)? else {
            return Ok(None);
        };
        let refuse = |reason| Err(ExtError::NotWritable { reason });
        let source = opened.source;
        if !matches!(opened.locator, JournalLocator::Inode) {
            return refuse("its journal inode is damaged");
        }
        if source.version != JournalSuperblockVersion::V2 {
            return refuse("its journal has an old format");
        }
        let last = source
            .maxlen
            .saturating_sub(source.effective_num_fc_blocks());
        if source.first == 0 || last <= source.first {
            return refuse("its journal has no space");
        }
        let runs = journal_runs(ext, fs, source.maxlen)?;
        let mut superblock = try_zeroed(SUPERBLOCK_SIZE)?;
        super::read_at(
            fs,
            runs[0].physical * u64::from(ext.block_size()),
            &mut superblock,
        )?;
        if superblock[0x20..0x24] != [0; 4] {
            return refuse("its journal has a recorded error");
        }
        let fast_commit = source
            .features
            .contains(JournalIncompatFeatures::FAST_COMMIT);
        let mut log = Self {
            runs,
            block_size: ext.block_size(),
            first: source.first,
            last,
            head: source.first,
            sequence: source.sequence,
            superblock: superblock.into_boxed_slice(),
            buffer: try_zeroed(ext.block_size() as usize)?,
            mode: if ext.has_metadata_csum() {
                JournalChecksumMode::V3Crc32c
            } else {
                JournalChecksumMode::None
            },
            is_64bit: ext.is_64bit() || source.features.contains(JournalIncompatFeatures::_64BIT),
            seed: journal_csum_seed(&source.uuid),
            uuid: source.uuid,
            active: false,
            committed: 0,
        };
        log.set_features(fast_commit);
        Ok(Some(log))
    }

    /// The blocks of the journal: the first one and the one after the last, for
    /// each run.
    pub(super) fn blocks(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.runs
            .iter()
            .map(|run| (run.physical, run.physical + run.count))
    }

    /// Sets the features that this writer uses. The kernel sets them in the
    /// same way when it mounts the volume.
    fn set_features(&mut self, fast_commit: bool) {
        let mut incompat = JBD_FEATURE_INCOMPAT_REVOKE;
        if self.is_64bit {
            incompat |= JBD_FEATURE_INCOMPAT_64BIT;
        }
        if fast_commit {
            incompat |= JBD_FEATURE_INCOMPAT_FAST_COMMIT;
        }
        let has_checksum = self.mode == JournalChecksumMode::V3Crc32c;
        if has_checksum {
            incompat |= JBD_FEATURE_INCOMPAT_CSUM_V3;
        }
        let compat = self.superblock_u32(0x24) & !JBD_FEATURE_COMPAT_CHECKSUM;
        self.set_superblock_u32(0x24, compat);
        self.set_superblock_u32(0x28, incompat);
        // CRC32C has the number 4.
        self.superblock[0x50] = if has_checksum { 4 } else { 0 };
    }

    fn superblock_u32(&self, offset: usize) -> u32 {
        let bytes = self.superblock[offset..offset + 4].try_into();
        u32::from_be_bytes(bytes.expect("a slice of four bytes"))
    }

    fn set_superblock_u32(&mut self, offset: usize, value: u32) {
        self.superblock[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn write_superblock<T: Write + Seek>(&mut self, fs: &mut T, start: u32) -> Result<()> {
        self.set_superblock_u32(0x18, self.sequence);
        self.set_superblock_u32(START, start);
        self.set_superblock_u32(JBD_SB_CHECKSUM_OFFSET, 0);
        if self.mode == JournalChecksumMode::V3Crc32c {
            let sum = crc32c_update(!0, &self.superblock);
            self.set_superblock_u32(JBD_SB_CHECKSUM_OFFSET, sum);
        }
        write_at(fs, self.offset(0)?, &self.superblock)
    }

    /// The place in the volume of a block of the journal.
    fn offset(&self, block: u32) -> Result<u64> {
        let block = u64::from(block);
        let index = self.runs.partition_point(|run| run.logical <= block);
        index
            .checked_sub(1)
            .map(|index| self.runs[index])
            .filter(|run| block - run.logical < run.count)
            .map(|run| (run.physical + block - run.logical) * u64::from(self.block_size))
            .ok_or(ExtError::BlockOutOfRange { block })
    }

    /// Starts the log. A replay after this finds the transactions in it.
    pub(super) fn start<T: Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        if !self.active {
            self.restart(fs)?;
            self.active = true;
        }
        Ok(())
    }

    /// Makes the log empty. All blocks of its transactions are in their places.
    pub(super) fn restart<T: Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        fs.flush()?;
        self.write_superblock(fs, self.first)?;
        fs.flush()?;
        self.head = self.first;
        Ok(())
    }

    /// Ends the log: a replay finds nothing to do.
    pub(super) fn stop<T: Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        if self.active {
            fs.flush()?;
            self.write_superblock(fs, 0)?;
            fs.flush()?;
            self.active = false;
        }
        Ok(())
    }

    fn tag_size(&self, flags: u32) -> usize {
        if self.mode == JournalChecksumMode::V3Crc32c {
            tag_len_v3(flags)
        } else {
            tag_len_legacy(flags, self.is_64bit)
        }
    }

    fn tail(&self) -> usize {
        if self.mode == JournalChecksumMode::V3Crc32c {
            TAIL
        } else {
            0
        }
    }

    /// The number of tags that fit in a descriptor.
    fn tags_per_block(&self) -> usize {
        let space = self.block_size as usize - HEADER - self.tail();
        1 + (space - self.tag_size(0)) / self.tag_size(TAG_FLAG_SAME_UUID)
    }

    fn revokes_per_block(&self) -> usize {
        let space = self.block_size as usize - REVOKE_HEADER - self.tail();
        space / if self.is_64bit { 8 } else { 4 }
    }

    /// How much fits in one transaction.
    pub(super) fn shape(&self) -> Shape {
        Shape {
            space: (self.last - self.first) as usize,
            tags_per_block: self.tags_per_block(),
            revokes_per_block: self.revokes_per_block(),
        }
    }

    /// Writes one transaction. When this returns, a replay writes `blocks` to
    /// their places. Returns whether the log started again before it.
    ///
    /// The blocks of all older transactions must be in their places.
    pub(super) fn append<T: Write + Seek>(
        &mut self,
        fs: &mut T,
        blocks: &[(u64, Box<[u8]>)],
        revokes: &[u64],
        time: ExtTimestamp,
    ) -> Result<bool> {
        let mut buffer = core::mem::take(&mut self.buffer);
        let result = self.append_with(fs, &mut buffer, blocks, revokes, time);
        self.buffer = buffer;
        result
    }

    fn append_with<T: Write + Seek>(
        &mut self,
        fs: &mut T,
        buffer: &mut [u8],
        blocks: &[(u64, Box<[u8]>)],
        mut revokes: &[u64],
        time: ExtTimestamp,
    ) -> Result<bool> {
        let needed = self.shape().needed(blocks.len(), revokes.len());
        let restarts = needed > (self.last - self.head) as usize;
        if restarts {
            self.restart(fs)?;
            revokes = &[];
        }
        // The new data of files is on the disk before the metadata uses it.
        fs.flush()?;
        let mut position = self.head;
        for blocks in revokes.chunks(self.revokes_per_block()) {
            self.start_block(buffer, REVOKE);
            let mut used = REVOKE_HEADER;
            for block in blocks {
                let bytes = block.to_be_bytes();
                let bytes = if self.is_64bit {
                    &bytes[..]
                } else {
                    &bytes[4..]
                };
                buffer[used..used + bytes.len()].copy_from_slice(bytes);
                used += bytes.len();
            }
            let used = u32::try_from(used).map_err(|_| ExtError::JournalTooSmall)?;
            buffer[HEADER..REVOKE_HEADER].copy_from_slice(&used.to_be_bytes());
            self.seal_tail(buffer);
            self.write_block(fs, &mut position, buffer)?;
        }
        for blocks in blocks.chunks(self.tags_per_block()) {
            self.fill_descriptor(buffer, blocks);
            self.write_block(fs, &mut position, buffer)?;
            for (_, content) in blocks {
                if is_escaped(content) {
                    buffer.copy_from_slice(content);
                    buffer[..4].fill(0);
                    self.write_block(fs, &mut position, buffer)?;
                } else {
                    self.write_block(fs, &mut position, content)?;
                }
            }
        }
        fs.flush()?;
        self.start_block(buffer, COMMIT);
        buffer[0x30..0x38].copy_from_slice(&time.seconds.to_be_bytes());
        buffer[0x38..0x3C].copy_from_slice(&time.nanoseconds.to_be_bytes());
        if self.mode == JournalChecksumMode::V3Crc32c {
            let sum = crc32c_update(self.seed, buffer);
            buffer[0x10..0x14].copy_from_slice(&sum.to_be_bytes());
        }
        self.write_block(fs, &mut position, buffer)?;
        fs.flush()?;
        self.head = position;
        self.sequence = self.sequence.wrapping_add(1);
        Ok(restarts)
    }

    fn start_block(&self, buffer: &mut [u8], kind: u32) {
        buffer.fill(0);
        buffer[..4].copy_from_slice(&JBD_MAGIC.to_be_bytes());
        buffer[4..8].copy_from_slice(&kind.to_be_bytes());
        buffer[8..12].copy_from_slice(&self.sequence.to_be_bytes());
    }

    fn seal_tail(&self, buffer: &mut [u8]) {
        if self.tail() > 0 {
            let sum = crc32c_update(self.seed, buffer);
            let tail = buffer.len() - TAIL;
            buffer[tail..].copy_from_slice(&sum.to_be_bytes());
        }
    }

    fn fill_descriptor(&self, buffer: &mut [u8], blocks: &[(u64, Box<[u8]>)]) {
        self.start_block(buffer, DESCRIPTOR);
        let mut offset = HEADER;
        for (index, (block, content)) in blocks.iter().enumerate() {
            let mut flags = 0;
            if index > 0 {
                flags |= TAG_FLAG_SAME_UUID;
            }
            if index + 1 == blocks.len() {
                flags |= TAG_FLAG_LAST;
            }
            if is_escaped(content) {
                flags |= TAG_FLAG_ESCAPE;
            }
            let number = block.to_be_bytes();
            let size = self.tag_size(flags);
            let tag = &mut buffer[offset..offset + size];
            tag[..4].copy_from_slice(&number[4..]);
            let fields = if self.mode == JournalChecksumMode::V3Crc32c {
                tag[4..8].copy_from_slice(&flags.to_be_bytes());
                tag[8..12].copy_from_slice(&number[..4]);
                tag[12..16].copy_from_slice(&self.tag_checksum(content).to_be_bytes());
                16
            } else {
                // The flags have only the low half in this format.
                tag[6..8].copy_from_slice(&flags.to_be_bytes()[2..]);
                if self.is_64bit {
                    tag[8..12].copy_from_slice(&number[..4]);
                    12
                } else {
                    8
                }
            };
            if index == 0 {
                tag[fields..].copy_from_slice(&self.uuid);
            }
            offset += size;
        }
        self.seal_tail(buffer);
    }

    /// The checksum of a block as the journal has it.
    fn tag_checksum(&self, content: &[u8]) -> u32 {
        if is_escaped(content) {
            let sum = crc32c_update(self.seed, &self.sequence.to_be_bytes());
            return crc32c_update(crc32c_update(sum, &[0; 4]), &content[4..]);
        }
        tag_block_checksum(self.mode, self.seed, self.sequence, content)
    }

    fn write_block<T: Write + Seek>(
        &self,
        fs: &mut T,
        position: &mut u32,
        bytes: &[u8],
    ) -> Result<()> {
        write_at(fs, self.offset(*position)?, bytes)?;
        *position += 1;
        Ok(())
    }
}

/// Makes the log empty after a replay up to the transaction `last`.
pub(super) fn clear<T: Read + Write + Seek>(
    ext: &Ext,
    fs: &mut T,
    last: Option<u32>,
) -> Result<()> {
    if let Some(mut log) = Log::load(ext, fs)? {
        // A part of the next transaction can be in the log, so its number stays
        // free.
        log.sequence = last.unwrap_or(log.sequence).wrapping_add(2);
        log.write_superblock(fs, 0)?;
        fs.flush()?;
    }
    Ok(())
}

/// Whether a block looks like a block of the journal.
fn is_escaped(content: &[u8]) -> bool {
    content.starts_with(&JBD_MAGIC.to_be_bytes())
}

/// Finds the blocks of the journal on the volume.
fn journal_runs<T: Read + Seek>(ext: &Ext, fs: &mut T, length: u32) -> Result<Vec<Run>> {
    let number = ext.journal_inum();
    let inode = ext.inode(fs, number)?;
    let i_block = inode.i_block();
    let mut runs: Vec<Run> = Vec::new();
    let mut add = |logical, physical, count| -> Result<()> {
        match runs.last_mut() {
            Some(last)
                if last.logical + last.count == logical
                    && last.physical + last.count == physical =>
            {
                last.count += count;
            }
            _ => {
                runs.try_reserve(1)?;
                runs.push(Run {
                    logical,
                    physical,
                    count,
                });
            }
        }
        Ok(())
    };
    if inode.flags().contains(InodeFlags::EXTENTS_FL) {
        let mut tagged = Vec::new();
        let generation = inode.generation();
        collect_tagged_extent_blocks_into(ext, fs, number, generation, &i_block, &mut tagged)?;
        for allocation in tagged {
            if let ExtentAllocation::Data {
                physical_start,
                block_len,
                logical_block_start,
            } = allocation
            {
                add(logical_block_start.into(), physical_start, block_len.into())?;
            }
        }
    } else {
        for run in walk_indirect_map(ext, fs, number, &i_block, 0)?.freed_runs {
            if let AllocationKind::Data {
                logical_cluster_start,
            } = run.kind
            {
                add(
                    logical_cluster_start,
                    run.physical_start,
                    run.block_len.into(),
                )?;
            }
        }
    }
    let mut end = 0;
    for run in &runs {
        if run.logical != end {
            break;
        }
        end += run.count;
    }
    if end < u64::from(length) {
        return Err(ExtError::NotWritable {
            reason: "its journal has a hole",
        });
    }
    Ok(runs)
}
