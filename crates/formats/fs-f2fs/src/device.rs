//! The blocks of a volume over one or more devices.

use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::memory::try_push;

use crate::io::ReadAt;
use crate::superblock::LOG_BLOCKS_PER_SEGMENT;
use crate::{F2fsError, F2fsSuperblock, Result};

struct Member<R> {
    /// `None` if the caller does not have the device.
    reader: Option<R>,
    /// The first block after the device.
    end: u64,
}

/// The devices in the order of their blocks.
pub(crate) struct Devices<R> {
    members: Vec<Member<R>>,
    log_block_size: u32,
}

impl<R: ReadAt> Devices<R> {
    pub(crate) fn new(readers: Vec<Option<R>>, superblock: &F2fsSuperblock) -> Result<Self> {
        let mut members = Vec::new();
        let mut readers = readers.into_iter();
        let devices = superblock.devices();
        if devices.is_empty() {
            let reader = readers.next().flatten();
            try_push(
                &mut members,
                Member {
                    reader,
                    end: u64::MAX,
                },
            )?;
        }
        // The superblocks before segment 0 are also on the first device.
        let mut end = u64::from(superblock.segment0_blkaddr);
        for device in devices {
            end += u64::from(device.segments()) << LOG_BLOCKS_PER_SEGMENT;
            let reader = readers.next().flatten();
            try_push(&mut members, Member { reader, end })?;
        }
        Ok(Self {
            members,
            log_block_size: superblock.log_block_size(),
        })
    }

    /// Returns the device that has `block`, and the blocks of this device.
    pub(crate) fn place(&self, block: u32) -> Option<(usize, Range<u64>)> {
        let block = u64::from(block);
        let index = self.members.iter().position(|member| block < member.end)?;
        let start = match index {
            0 => 0,
            _ => self.members[index - 1].end,
        };
        Some((index, start..self.members[index].end))
    }

    /// Returns the blocks that all sources together can have, as far as they know
    /// their size.
    pub(crate) fn blocks(&self) -> u64 {
        let readers = self
            .members
            .iter()
            .filter_map(|member| member.reader.as_ref());
        readers
            .map(|reader| reader.size().unwrap_or(u64::MAX) >> self.log_block_size)
            .fold(0, u64::saturating_add)
    }

    /// Fills `buffer` with the bytes that start `skip` bytes after the start of
    /// `block`.
    pub(crate) fn read(&self, block: u32, skip: u64, mut buffer: &mut [u8]) -> Result<()> {
        let mut position = (u64::from(block) << self.log_block_size) + skip;
        let mut start = 0;
        for (index, member) in self.members.iter().enumerate() {
            let end = member.end.saturating_mul(1 << self.log_block_size);
            if position < end && !buffer.is_empty() {
                let length = usize::try_from(end - position)
                    .map_or(buffer.len(), |rest| rest.min(buffer.len()));
                let (part, rest) = buffer.split_at_mut(length);
                let reader = member
                    .reader
                    .as_ref()
                    .ok_or(F2fsError::MissingDevice { index })?;
                reader.read_exact_at(position - start, part)?;
                position = end;
                buffer = rest;
            }
            start = end;
        }
        if buffer.is_empty() {
            return Ok(());
        }
        Err(F2fsError::InvalidBlockAddress { block })
    }

    pub(crate) fn first(&self) -> Option<&R> {
        self.members.first()?.reader.as_ref()
    }

    /// Returns the sources that the caller gave.
    pub(crate) fn into_readers(self) -> impl Iterator<Item = R> {
        self.members.into_iter().filter_map(|member| member.reader)
    }
}
