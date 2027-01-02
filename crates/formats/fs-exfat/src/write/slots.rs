//! A walk over the entry sets of a directory.

use alloc::vec::Vec;

use super::set::{EntrySet, SlotBytes};
use super::stream::{Space, Stream};
use crate::dir_entry::{
    DIR_ENTRY_SIZE, ENTRY_TYPE_BITMAP, ENTRY_TYPE_END, ENTRY_TYPE_FILE, ENTRY_TYPE_UPCASE,
    ENTRY_TYPE_VOLUME_LABEL, EntryTypeInfo,
};
use crate::error::{ExFatError, Result};
use crate::io::{Read, Seek, Write};

/// The largest number of bytes to read at a time.
const CHUNK: u32 = 4096;

/// The largest number of slots of one directory, which makes 256 MiB.
pub(super) const MAX_SLOTS: u32 = 0x80_0000;

/// The largest number of entries after the file entry.
const MAX_SECONDARY: u8 = 18;

/// A part of a directory, with its offset in the volume.
#[derive(Debug)]
pub(super) enum Item {
    /// A removed entry.
    Free(u64),
    /// A slot after the last entry, with its type. The first such slot has the
    /// type 0. The others should have it too.
    Unused(u64, u8),
    /// A slot in use that does not describe a file.
    Other,
    /// A file or a directory, with the offsets of its slots.
    Set(Vec<u64>, EntrySet),
}

#[derive(Debug)]
pub(super) struct SlotWalk {
    stream: Stream,
    /// The offset in the directory of the next piece to read.
    position: u64,
    buffer: Vec<u8>,
    /// The offset in the volume of `buffer`, and the next index in it.
    buffer_start: u64,
    index: usize,
    count: u32,
    ended: bool,
}

impl SlotWalk {
    pub(super) fn new(directory: &Stream) -> Self {
        Self {
            stream: directory.clone(),
            position: 0,
            buffer: Vec::new(),
            buffer_start: 0,
            index: 0,
            count: 0,
            ended: false,
        }
    }

    /// The number of slots that the walk read.
    pub(super) const fn count(&self) -> u32 {
        self.count
    }

    /// Returns the next part, or `None` at the end of the clusters.
    pub(super) fn next<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut T,
    ) -> Result<Option<Item>> {
        let Some((offset, bytes)) = self.next_slot(space, fs)? else {
            return Ok(None);
        };
        let kind = bytes[0];
        if self.ended || kind == ENTRY_TYPE_END {
            self.ended = true;
            return Ok(Some(Item::Unused(offset, kind)));
        }
        let info = EntryTypeInfo::from_byte(kind);
        if !info.in_use {
            return Ok(Some(Item::Free(offset)));
        }
        match kind {
            ENTRY_TYPE_FILE => self.read_set(space, fs, offset, bytes).map(Some),
            ENTRY_TYPE_BITMAP | ENTRY_TYPE_UPCASE | ENTRY_TYPE_VOLUME_LABEL => {
                Ok(Some(Item::Other))
            }
            _ if info.is_benign() || !info.is_primary() => Ok(Some(Item::Other)),
            // The specification forbids changes next to such an entry.
            entry_type => Err(ExFatError::UnknownCriticalEntry {
                entry_type,
                byte_offset: offset,
            }),
        }
    }

    fn read_set<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut T,
        offset: u64,
        bytes: SlotBytes,
    ) -> Result<Item> {
        let expected = bytes[1];
        if expected > MAX_SECONDARY {
            return Err(ExFatError::InvalidEntrySet {
                reason: "it has too many entries",
                byte_offset: offset,
            });
        }
        let size = usize::from(expected) + 1;
        let mut offsets = Vec::with_capacity(size);
        let mut slots = Vec::with_capacity(size);
        offsets.push(offset);
        slots.push(bytes);
        for actual in 0..expected {
            let slot = self.next_slot(space, fs)?;
            let Some((offset, bytes)) = slot.filter(|(_, bytes)| bytes[0] & 0xC0 == 0xC0) else {
                return Err(ExFatError::TruncatedEntrySet {
                    expected,
                    actual,
                    byte_offset: offset,
                });
            };
            offsets.push(offset);
            slots.push(bytes);
        }
        Ok(Item::Set(offsets, EntrySet::from_slots(&slots, offset)?))
    }

    fn next_slot<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut T,
    ) -> Result<Option<(u64, SlotBytes)>> {
        if self.index == self.buffer.len() {
            if self.position == space.bytes(self.stream.count()) || self.count >= MAX_SLOTS {
                return Ok(None);
            }
            self.fill(space, fs)?;
        }
        let mut bytes = [0; DIR_ENTRY_SIZE];
        bytes.copy_from_slice(&self.buffer[self.index..self.index + DIR_ENTRY_SIZE]);
        let within = u64::try_from(self.index).map_err(|_| ExFatError::DirectoryFull)?;
        self.index += DIR_ENTRY_SIZE;
        self.count += 1;
        Ok(Some((self.buffer_start + within, bytes)))
    }

    /// Reads the next piece. A cluster has one or more whole pieces.
    fn fill<T: Read + Write + Seek>(&mut self, space: &mut Space, fs: &mut T) -> Result<()> {
        let size = CHUNK.min(space.cluster_size);
        let length = usize::try_from(size).map_err(|_| ExFatError::DirectoryFull)?;
        self.buffer.resize(length, 0);
        let (buffer, start) = (&mut self.buffer, &mut self.buffer_start);
        let access = |fs: &mut T, offset, _| {
            *start = offset;
            super::read_at(fs, offset, buffer)
        };
        self.stream
            .for_each_piece(space, fs, self.position, u64::from(size), access)?;
        self.position += u64::from(size);
        self.index = 0;
        Ok(())
    }
}
