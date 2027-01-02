//! A walk over the 32-byte slots of a directory.

use alloc::vec::Vec;

use fsmnt_parser_core::io::BlockCache;
use fsmnt_parser_core::memory::{try_push, try_resize};
use zerocopy::FromBytes;

use super::read_at;
use crate::dir_entry::{
    DIR_ENTRY_DELETED, DIR_ENTRY_END, DIR_ENTRY_SIZE, DIR_MAX_SLOTS, DirFileEntryData,
    LFN_LAST_ENTRY, LfnEntryData, LongNameCollector,
};
use crate::error::{FatError, Result};
use crate::fat::Fat;
use crate::io::{Read, Seek};

/// The largest number of bytes to read at a time.
const CHUNK: u32 = 4096;

/// Where the slots of a directory are.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Directory {
    /// The root directory of FAT12 and FAT16, between the FAT and the clusters.
    FixedRoot,
    /// A chain of clusters with this first one.
    Chain(u32),
}

/// One slot, with its offset in the volume.
#[derive(Debug)]
pub(super) enum Slot {
    /// A removed entry.
    Free(u64),
    /// A slot after the last entry, with its first byte. The first such slot
    /// has 0 there. The others should have it too.
    Unused(u64, u8),
    /// A part of a long name.
    Long(u64),
    /// A file, a directory or the volume label.
    Entry(u64, DirFileEntryData),
}

/// The part of the directory that the walk did not read yet.
#[derive(Debug)]
enum Rest {
    Fixed { offset: u64, left: u32 },
    Chain { cluster: u32, used: u32 },
}

/// A walk reads the FAT from the source, because it runs between two changes, when
/// the table has nothing to write. So many walks can run at the same time.
#[derive(Debug)]
pub(super) struct SlotWalk {
    rest: Rest,
    table: BlockCache,
    buffer: Vec<u8>,
    /// The offset in the volume of `buffer`, and the first index to return.
    buffer_start: u64,
    index: usize,
    count: u32,
    ended: bool,
    long_name: LongNameCollector,
    /// The offsets and the first bytes of the slots of the long name.
    long_slots: Vec<(u64, u8)>,
}

impl SlotWalk {
    pub(super) fn new(fat: &Fat, directory: Directory) -> Self {
        Self {
            rest: match directory {
                Directory::FixedRoot => Rest::Fixed {
                    offset: fat.root_dir_offset(),
                    left: fat.root_dir_size(),
                },
                Directory::Chain(cluster) => Rest::Chain { cluster, used: 0 },
            },
            table: BlockCache::new(usize::from(fat.sector_size())),
            buffer: Vec::new(),
            buffer_start: 0,
            index: 0,
            count: 0,
            ended: false,
            long_name: LongNameCollector::default(),
            long_slots: Vec::new(),
        }
    }

    /// The number of slots that the walk returned.
    pub(super) const fn count(&self) -> u32 {
        self.count
    }

    /// The last cluster that the walk read. A fixed root has none.
    pub(super) const fn cluster(&self) -> Option<u32> {
        match self.rest {
            Rest::Fixed { .. } => None,
            Rest::Chain { cluster, .. } => Some(cluster),
        }
    }

    /// The slots of the long name of the entry that the walk just returned.
    pub(super) fn into_long_slots(self) -> Vec<(u64, u8)> {
        self.long_slots
    }

    /// Whether `entry`, which the walk just returned, has this name.
    pub(super) fn matches(&self, entry: &DirFileEntryData, name: &str) -> bool {
        entry.name_matches(self.long_name.name(), name)
    }

    /// Whether `entry`, which the walk just returned, has exactly this name.
    pub(super) fn equals(&self, entry: &DirFileEntryData, name: &str) -> bool {
        match self.long_name.name() {
            [] => entry.short_name_chars().eq(name.chars()),
            long => long.iter().copied().eq(name.encode_utf16()),
        }
    }

    /// Returns the next slot, or `None` at the end of the space.
    pub(super) fn next<T: Read + Seek>(&mut self, fat: &Fat, fs: &mut T) -> Result<Option<Slot>> {
        if self.index == self.buffer.len() && !self.fill(fat, fs)? {
            return Ok(None);
        }
        if self.count == DIR_MAX_SLOTS {
            return Err(FatError::ClusterChainLoop {
                max_clusters: (DIR_MAX_SLOTS * 32).div_ceil(fat.cluster_size()),
            });
        }
        let bytes = &self.buffer[self.index..self.index + DIR_ENTRY_SIZE];
        let offset =
            self.buffer_start + u64::try_from(self.index).map_err(|_| FatError::BpbOverflow)?;
        self.index += DIR_ENTRY_SIZE;
        self.count += 1;

        let first = bytes[0];
        if self.ended || first == DIR_ENTRY_END {
            self.ended = true;
            return Ok(Some(Slot::Unused(offset, first)));
        }
        if first == DIR_ENTRY_DELETED {
            self.long_name.reset();
            return Ok(Some(Slot::Free(offset)));
        }
        let malformed = || FatError::MalformedDirEntry {
            byte_offset: offset,
        };
        let entry = DirFileEntryData::read_from_bytes(bytes).map_err(|_| malformed())?;
        if entry.is_lfn() {
            let long = LfnEntryData::read_from_bytes(bytes).map_err(|_| malformed())?;
            if first & LFN_LAST_ENTRY != 0 {
                self.long_slots.clear();
            }
            if self.long_name.push(&long)? {
                try_push(&mut self.long_slots, (offset, first))?;
            }
            return Ok(Some(Slot::Long(offset)));
        }
        if self.long_name.finish(&entry.name).is_empty() {
            self.long_slots.clear();
        }
        Ok(Some(Slot::Entry(offset, entry)))
    }

    /// Reads the next piece, and returns whether there is one.
    fn fill<T: Read + Seek>(&mut self, fat: &Fat, fs: &mut T) -> Result<bool> {
        let size = match &mut self.rest {
            Rest::Fixed { offset, left } => {
                let size = CHUNK.min(*left);
                self.buffer_start = *offset;
                *offset += u64::from(size);
                *left -= size;
                size
            }
            Rest::Chain { cluster, used } => {
                if *used == fat.cluster_size() {
                    let Some(next) = fat.next_cluster_cached(fs, *cluster, &mut self.table)? else {
                        return Ok(false);
                    };
                    *cluster = next;
                    *used = 0;
                }
                let size = CHUNK.min(fat.cluster_size() - *used);
                self.buffer_start = fat.cluster_offset(*cluster)? + u64::from(*used);
                *used += size;
                size
            }
        };
        let size = usize::try_from(size).map_err(|_| FatError::BpbOverflow)?;
        try_resize(&mut self.buffer, size)?;
        self.index = 0;
        read_at(fs, self.buffer_start, &mut self.buffer)?;
        Ok(size > 0)
    }
}
