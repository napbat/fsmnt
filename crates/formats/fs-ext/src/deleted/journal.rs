//! Old copies of metadata blocks in the journal.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{sort_by_key, try_push, try_zeroed};
use zerocopy::FromBytes;

use super::unless_damaged;
use crate::error::Result;
use crate::ext::Ext;
use crate::io::{Read, Seek};
use crate::journal::features::{JournalChecksumMode, JournalIncompatFeatures};
use crate::journal::source::{JournalFile, open_journal_file, open_journal_source};
use crate::journal::superblock::{JBD_MAGIC, JbdHeader, JournalSource};
use crate::journal::tags::parse_descriptor_tags;

const DESCRIPTOR: u32 = 1;
const COMMIT: u32 = 2;
const REVOCATION: u32 = 5;

/// A copy of a block of the volume.
#[derive(Clone, Copy, Debug)]
pub(super) struct Copy {
    /// The block of the volume.
    pub(super) block: u64,
    /// The age of its transaction. A larger number is newer.
    pub(super) order: u32,
    /// Where the copy is in the journal.
    place: u32,
    /// Whether the first bytes are not there, because they look like a block of the journal.
    is_escaped: bool,
}

/// The copies in all complete transactions that the journal still has, also the ones that
/// the filesystem does not need any more.
pub(super) struct Journal<'e> {
    file: Option<JournalFile<'e>>,
    /// In the order of the blocks, and then of the age.
    copies: Vec<Copy>,
    /// What the age of a transaction and its number differ by.
    base: u32,
}

impl<'e> Journal<'e> {
    /// Reads the journal. A volume without a journal, or with a damaged one, has no copies.
    pub(super) fn read<T: Read + Seek>(ext: &'e Ext, fs: &mut T) -> Result<Self> {
        let none = Self {
            file: None,
            copies: Vec::new(),
            base: 0,
        };
        let Some(Some(opened)) = unless_damaged(open_journal_source(ext, fs))? else {
            return Ok(none);
        };
        let file = open_journal_file(ext, fs, &opened.source, &opened.locator);
        let Some(mut file) = unless_damaged(file)? else {
            return Ok(none);
        };
        // The number in the superblock is one of the newest. The numbers can go round.
        let base = opened.source.sequence.wrapping_sub(1 << 31);
        let mut walk = Walk {
            source: &opened.source,
            base,
            pending: Vec::new(),
            sequence: None,
            copies: Vec::new(),
        };
        walk.run(&mut file, fs)?;
        let mut copies = walk.copies;
        copies.retain(|copy| copy.block < ext.blocks_count);
        sort_by_key(&mut copies, |copy| (copy.block, copy.order));
        Ok(Self {
            file: Some(file),
            copies,
            base,
        })
    }

    pub(super) fn copies(&self) -> &[Copy] {
        &self.copies
    }

    /// Returns the number of the transaction with an age.
    pub(super) const fn sequence(&self, order: u32) -> u32 {
        order.wrapping_add(self.base)
    }

    /// Returns the newest copy of a block that is not newer than `order`.
    pub(super) fn copy_at(&self, block: u64, order: u32) -> Option<Copy> {
        let after = self
            .copies
            .partition_point(|copy| (copy.block, copy.order) <= (block, order));
        let copy = self.copies[..after].last()?;
        (copy.block == block).then_some(*copy)
    }

    /// Returns how many blocks of a range have a copy that is newer than `order`.
    pub(super) fn newer(&self, start: u64, length: u64, order: u32) -> u64 {
        let end = start.saturating_add(length);
        let from = |block| self.copies.partition_point(|copy| copy.block < block);
        let copies = &self.copies[from(start)..from(end)];
        let blocks = copies.chunk_by(|left, right| left.block == right.block);
        blocks
            .filter(|copies| copies.last().is_some_and(|copy| copy.order > order))
            .count() as u64
    }

    /// Reads a copy. Returns whether it is there.
    pub(super) fn read_copy<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        copy: Copy,
        block: &mut [u8],
    ) -> Result<bool> {
        let Some(file) = &mut self.file else {
            return Ok(false);
        };
        let read = file.read_block(fs, u64::from(copy.place), block);
        if unless_damaged(read)?.is_none() {
            return Ok(false);
        }
        if copy.is_escaped {
            block[..4].copy_from_slice(&JBD_MAGIC.to_be_bytes());
        }
        Ok(true)
    }
}

/// Goes through all blocks of the journal.
///
/// The writer goes from the start to the end again and again. So if a descriptor is still
/// there, its copies can only miss if they are after the end of the journal and go on at
/// its start. The next block of the same transaction then is not at its place.
struct Walk<'s> {
    source: &'s JournalSource,
    base: u32,
    /// The copies of a transaction whose commit block did not come yet.
    pending: Vec<Copy>,
    sequence: Option<u32>,
    copies: Vec<Copy>,
}

impl Walk<'_> {
    fn run<T: Read + Seek>(&mut self, file: &mut JournalFile<'_>, fs: &mut T) -> Result<()> {
        let first = self.source.first.max(1);
        let end = self
            .source
            .maxlen
            .saturating_sub(self.source.effective_num_fc_blocks());
        let Some(length) = end.checked_sub(first).filter(|length| *length > 1) else {
            return Ok(());
        };
        let place = |position: u64| {
            let offset = u32::try_from(position % u64::from(length));
            first + offset.expect("less than the length, which has 32 bits")
        };
        let mut block = try_zeroed(self.source.block_size as usize)?;
        let mut position = 0;
        // After the end, only the transaction that began before it goes on.
        while position < u64::from(length)
            || (self.sequence.is_some() && position < 2 * u64::from(length))
        {
            let is_read = file.read_block(fs, u64::from(place(position)), &mut block);
            let header = JbdHeader::ref_from_bytes(&block[..12]).expect("12 bytes");
            let sequence = header.h_sequence.get();
            let kind = header.h_blocktype.get();
            let is_header = unless_damaged(is_read)?.is_some() && header.h_magic.get() == JBD_MAGIC;
            let is_same = self.sequence == Some(sequence);
            position += 1;
            match kind {
                DESCRIPTOR if is_header && (is_same || position <= u64::from(length)) => {
                    if !is_same {
                        self.pending.clear();
                        self.sequence = Some(sequence);
                    }
                    self.add_copies(&block, sequence, &mut position, &place)?;
                }
                COMMIT if is_header && is_same => {
                    self.copies.try_reserve(self.pending.len())?;
                    self.copies.append(&mut self.pending);
                    self.sequence = None;
                }
                REVOCATION if is_header && is_same => {}
                _ => {
                    self.pending.clear();
                    self.sequence = None;
                }
            }
        }
        Ok(())
    }

    /// Adds the copies of one descriptor, which follow it.
    fn add_copies(
        &mut self,
        descriptor: &[u8],
        sequence: u32,
        position: &mut u64,
        place: &impl Fn(u64) -> u32,
    ) -> Result<()> {
        let mode = self.source.checksum_mode;
        let tail = match mode {
            JournalChecksumMode::V2Crc32c | JournalChecksumMode::V3Crc32c => 4,
            JournalChecksumMode::None | JournalChecksumMode::CompatCrc32 => 0,
        };
        let body = &descriptor[12..descriptor.len() - tail];
        let is_64bit = self
            .source
            .features
            .contains(JournalIncompatFeatures::_64BIT);
        for tag in parse_descriptor_tags(body, mode, is_64bit) {
            let Ok(tag) = tag else {
                self.pending.clear();
                self.sequence = None;
                return Ok(());
            };
            let copy = Copy {
                block: tag.fs_block,
                order: sequence.wrapping_sub(self.base),
                place: place(*position),
                is_escaped: tag.escape,
            };
            try_push(&mut self.pending, copy)?;
            *position += 1;
        }
        Ok(())
    }
}
