//! A walk over the entry sets of a directory.

use alloc::vec::Vec;
use core::ops::Deref;

use fsmnt_parser_core::io::BlockCache;
use fsmnt_parser_core::memory::{OutOfMemory, try_resize};

use super::read_at;
use super::set::{EntrySet, SlotBytes};
use super::stream::Stream;
use crate::dir_entry::{
    DIR_ENTRY_SIZE, ENTRY_TYPE_BITMAP, ENTRY_TYPE_END, ENTRY_TYPE_FILE, ENTRY_TYPE_UPCASE,
    ENTRY_TYPE_VOLUME_LABEL, EntryTypeInfo,
};
use crate::error::{ExFatError, Result};
use crate::exfat::ExFat;
use crate::fat::sector_size;
use crate::io::{Read, Seek};

/// The largest number of bytes to read at a time.
const CHUNK: u32 = 4096;

/// The largest number of slots of one directory, which makes 256 MiB.
pub(super) const MAX_SLOTS: u32 = 0x80_0000;

/// The largest number of entries after the file entry.
const MAX_SECONDARY: u8 = 18;

/// The offsets in the volume of the slots of one entry set.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Offsets {
    offsets: [u64; MAX_SECONDARY as usize + 1],
    count: usize,
}

impl Offsets {
    pub(super) fn push(&mut self, offset: u64) -> Result<()> {
        let free = self.offsets.get_mut(self.count);
        *free.ok_or(ExFatError::DirectoryFull)? = offset;
        self.count += 1;
        Ok(())
    }

    pub(super) const fn clear(&mut self) {
        self.count = 0;
    }
}

impl Deref for Offsets {
    type Target = [u64];

    fn deref(&self) -> &[u64] {
        &self.offsets[..self.count]
    }
}

/// A part of a directory, with its offset in the volume.
#[derive(Debug)]
pub(super) enum Item {
    /// A removed entry.
    Free(u64),
    /// A slot after the last entry, with its type. The first such slot has the
    /// type 0. The others should have it too.
    Unused(u64, u8),
    /// The label of the volume.
    Label(u64),
    /// Another slot in use that does not describe a file.
    Other,
    /// A file or a directory, with the offsets of its slots.
    Set(Offsets, EntrySet),
}

/// A walk reads the FAT from the source, because it runs between two changes, when
/// the table has nothing to write. So many walks can run at the same time.
#[derive(Debug)]
pub(super) struct SlotWalk {
    table: BlockCache,
    contiguous: bool,
    /// The cluster to read, and the bytes of it that the walk read already.
    cluster: u32,
    used: u32,
    /// The number of clusters from `cluster` on.
    clusters: u32,
    buffer: Vec<u8>,
    /// The offset in the volume of `buffer`, and the next index in it.
    buffer_start: u64,
    index: usize,
    count: u32,
    ended: bool,
}

impl SlotWalk {
    pub(super) fn new(exfat: &ExFat, directory: &Stream) -> Self {
        let first = directory.first();
        Self {
            table: BlockCache::new(sector_size(exfat)),
            contiguous: directory.is_contiguous(),
            cluster: first.unwrap_or(0),
            used: 0,
            clusters: first.map_or(0, |_| directory.count()),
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
    pub(super) fn next<T: Read + Seek>(
        &mut self,
        exfat: &ExFat,
        fs: &mut T,
    ) -> Result<Option<Item>> {
        let Some((offset, bytes)) = self.next_slot(exfat, fs)? else {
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
            ENTRY_TYPE_FILE => self.read_set(exfat, fs, offset, bytes).map(Some),
            ENTRY_TYPE_VOLUME_LABEL => Ok(Some(Item::Label(offset))),
            ENTRY_TYPE_BITMAP | ENTRY_TYPE_UPCASE => Ok(Some(Item::Other)),
            _ if info.is_benign() || !info.is_primary() => Ok(Some(Item::Other)),
            // The specification forbids changes next to such an entry.
            entry_type => Err(ExFatError::UnknownCriticalEntry {
                entry_type,
                byte_offset: offset,
            }),
        }
    }

    fn read_set<T: Read + Seek>(
        &mut self,
        exfat: &ExFat,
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
        let mut offsets = Offsets::default();
        let mut slots = Vec::new();
        slots.try_reserve_exact(size).map_err(OutOfMemory::from)?;
        offsets.push(offset)?;
        slots.push(bytes);
        for actual in 0..expected {
            let slot = self.next_slot(exfat, fs)?;
            let Some((offset, bytes)) = slot.filter(|(_, bytes)| bytes[0] & 0xC0 == 0xC0) else {
                return Err(ExFatError::TruncatedEntrySet {
                    expected,
                    actual,
                    byte_offset: offset,
                });
            };
            offsets.push(offset)?;
            slots.push(bytes);
        }
        Ok(Item::Set(offsets, EntrySet::from_slots(slots, offset)?))
    }

    fn next_slot<T: Read + Seek>(
        &mut self,
        exfat: &ExFat,
        fs: &mut T,
    ) -> Result<Option<(u64, SlotBytes)>> {
        if self.index == self.buffer.len() && (self.count >= MAX_SLOTS || !self.fill(exfat, fs)?) {
            return Ok(None);
        }
        let mut bytes = [0; DIR_ENTRY_SIZE];
        bytes.copy_from_slice(&self.buffer[self.index..self.index + DIR_ENTRY_SIZE]);
        let within = u64::try_from(self.index).map_err(|_| ExFatError::DirectoryFull)?;
        self.index += DIR_ENTRY_SIZE;
        self.count += 1;
        Ok(Some((self.buffer_start + within, bytes)))
    }

    /// Reads the next piece, and returns whether there is one. A cluster has one
    /// or more whole pieces.
    fn fill<T: Read + Seek>(&mut self, exfat: &ExFat, fs: &mut T) -> Result<bool> {
        if self.clusters > 0 && self.used == exfat.cluster_size() {
            self.clusters -= 1;
            self.used = 0;
            if self.clusters > 0 {
                let next = if self.contiguous {
                    self.cluster.checked_add(1)
                } else {
                    exfat.next_cluster_cached(fs, self.cluster, &mut self.table)?
                };
                self.cluster = next.ok_or(ExFatError::InvalidCluster {
                    cluster: self.cluster,
                })?;
            }
        }
        if self.clusters == 0 {
            return Ok(false);
        }
        let size = CHUNK.min(exfat.cluster_size());
        let length = usize::try_from(size).map_err(|_| ExFatError::DirectoryFull)?;
        try_resize(&mut self.buffer, length)?;
        self.index = 0;
        self.buffer_start = exfat.cluster_offset(self.cluster)? + u64::from(self.used);
        read_at(fs, self.buffer_start, &mut self.buffer)?;
        self.used += size;
        Ok(true)
    }
}
