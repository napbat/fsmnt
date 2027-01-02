//! Deleted files, from the directory entries that no other entry replaced.
//!
//! A deletion changes the first byte of each slot of an entry, and frees the clusters in the
//! table. The size, the times and the first cluster stay. What is lost:
//!
//! - The other clusters. The search takes the ones that follow the first cluster, which is
//!   wrong for a file in more than one part.
//! - The first character of a short name. The checksum in the slots of a long name gives it
//!   back. Without a long name, it is `_`.
//! - On FAT32, Windows also clears the high half of the first cluster. So the first cluster is
//!   a guess if the half is zero and the volume has more clusters than the low half can tell.
//! - The later clusters of a deleted directory. The search looks for them before and after the
//!   content of the files, because a directory often grows between two new files. It does not
//!   read all free clusters.
//!
//! If two deleted directories had the same cluster, the files in it are in one of them.

use alloc::vec::Vec;

use fsmnt_parser_core::deleted::{
    ClusterRanges, ClusterState, Clusters, DeletedEntry, DeletedSearch, SearchDirectory,
};
use fsmnt_parser_core::io::{BlockCache, ClusterChains, Progress};
use fsmnt_parser_core::memory::{try_push, try_resize, try_zeroed};
use zerocopy::FromBytes;

use crate::dir_entry::{
    DIR_ENTRY_DELETED, DIR_ENTRY_SIZE, DirFileEntryData, FatDirEntry, LFN_MAX_ENTRIES,
    LFN_PART_LEN, LFN_SEQ_MASK, LfnEntryData, SFN_SIZE, sfn_checksum,
};
use crate::error::{FatError, Result};
use crate::fat::{Fat, FatType};
use crate::io::{Read, Seek, SeekFrom};
use crate::time::FatTime;
use crate::value::FatFileValue;

/// A deleted file or directory of a FAT volume.
pub type FatDeletedFile = DeletedEntry<FatDeletedTimes>;

/// The times of a deleted file.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct FatDeletedTimes {
    /// The time when the file was made.
    pub created: FatTime,
    /// The time of the last change of the content.
    pub modified: FatTime,
}

/// Where the entries of a directory are.
#[derive(Clone, Copy, Debug)]
enum Place {
    /// The fixed region of FAT12 and FAT16.
    Root,
    Cluster(u32),
    /// A cluster that can be a later one of a deleted directory.
    Middle(u32),
}

type Search = DeletedSearch<Place, FatDeletedTimes>;
type Directory = SearchDirectory<Place>;

/// Whether the walk through a directory continues.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Continue,
    End,
}

impl Fat {
    /// Looks for deleted files in all directories, also in the deleted ones.
    ///
    /// `progress` gets the number of directories that are done. The total is not known.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::Cancelled`] if `progress` stops the search, and an error if the
    /// volume cannot be read or if there is no memory.
    pub fn deleted_files<T: Read + Seek>(
        &self,
        fs: &mut T,
        progress: &mut dyn Progress,
    ) -> Result<Vec<FatDeletedFile>> {
        let table = self.file_geometry();
        let mut cache = BlockCache::new(table.table_block());
        let root = match self.fat_type() {
            FatType::Fat32 => Place::Cluster(self.root_cluster()),
            FatType::Fat12 | FatType::Fat16 => Place::Root,
        };
        let mut search = Search::new(self.total_clusters(), root, |cluster| {
            Ok::<_, FatError>(table.table_value(fs, cluster, &mut cache)? != 0)
        })?;
        let mut reader = DirectoryReader {
            fat: self,
            cache,
            block: Vec::new(),
            slots: Vec::new(),
        };
        let mut done = 0;
        let mut files = 0;
        loop {
            while let Some(directory) = search.next_directory() {
                if !progress.report(done, 0) {
                    return Err(FatError::Cancelled);
                }
                reader.read(fs, directory, &mut search)?;
                done += 1;
            }
            let Some(file) = search.files().get(files) else {
                break;
            };
            files += 1;
            if file.first_cluster == 0 || file.is_directory {
                continue;
            }
            let count = u32::try_from(self.cluster_count_of(file)).unwrap_or(u32::MAX);
            let first = file.first_cluster;
            for cluster in [first - 1, first.saturating_add(count)] {
                if search.is_free(cluster) {
                    search.add_fragment(Place::Middle(cluster))?;
                }
            }
        }
        search.finish(|file, ranges| self.deleted_clusters(file, ranges))
    }

    /// Opens the content of a deleted file. `offset` is [`DeletedEntry::offset`].
    ///
    /// The clusters follow each other from the first one, which is a guess for a file with
    /// more than one.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::IsADirectory`] for a directory, [`FatError::NotFound`] if the
    /// offset has no entry now, and an error if the volume cannot be read.
    pub fn open_deleted<T: Read + Seek>(
        &self,
        fs: &mut T,
        offset: u64,
    ) -> Result<(FatDirEntry, FatFileValue)> {
        let mut bytes = [0; DIR_ENTRY_SIZE];
        fs.seek(SeekFrom::Start(offset))?;
        fs.read_exact(&mut bytes)?;
        let data = entry_data(&bytes);
        if data.is_end() || data.is_lfn() || data.is_volume_id() {
            return Err(FatError::NotFound);
        }
        if data.is_directory() {
            return Err(FatError::IsADirectory);
        }
        let content = FatFileValue::contiguous(self, data.first_cluster(), data.file_size());
        Ok((FatDirEntry::with_lfn(data, &[])?, content))
    }

    /// The clusters of a deleted file. A directory does not state its size, so it has one.
    fn cluster_count_of(&self, file: &FatDeletedFile) -> u64 {
        file.size.div_ceil(u64::from(self.cluster_size())).max(1)
    }

    fn deleted_clusters(
        &self,
        file: &FatDeletedFile,
        ranges: &mut ClusterRanges<'_>,
    ) -> Result<Clusters> {
        let count = self.cluster_count_of(file);
        let is_half = self.fat_type() == FatType::Fat32
            && u16::try_from(file.first_cluster).is_ok()
            && self.total_clusters() > u32::from(u16::MAX) - 1;
        Ok(if !ranges.add(file.first_cluster, count)? {
            Clusters::Unknown
        } else if is_half {
            Clusters::StartGuess
        } else if count == 1 {
            Clusters::Exact
        } else {
            Clusters::Guess
        })
    }
}

fn entry_data(bytes: &[u8; DIR_ENTRY_SIZE]) -> DirFileEntryData {
    DirFileEntryData::read_from_bytes(bytes).expect("the entry has the size of the bytes")
}

/// Reads the directories one after the other.
struct DirectoryReader<'f> {
    fat: &'f Fat,
    cache: BlockCache,
    block: Vec<u8>,
    /// The last slots of a long name before the current entry.
    slots: Vec<LfnEntryData>,
}

impl DirectoryReader<'_> {
    fn read<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        mut directory: Directory,
        search: &mut Search,
    ) -> Result<()> {
        self.slots.clear();
        let (first, is_middle) = match directory.place {
            Place::Root => return self.read_root(fs, &directory, search),
            Place::Cluster(first) => (first, false),
            Place::Middle(first) => (first, true),
        };
        let table = self.fat.file_geometry();
        let mut cluster = first;
        loop {
            // The start of another deleted directory can be here, which the search reads later.
            let is_next = if directory.is_deleted {
                search.is_free(cluster)
            } else {
                search.enter(cluster)
            };
            if !is_next {
                return Ok(());
            }
            let offset = table.cluster_offset(cluster)?;
            self.load(fs, offset, self.fat.cluster_size())?;
            if directory.is_deleted {
                if cluster == first && !is_middle {
                    if !is_start(&self.block, first) {
                        return Ok(());
                    }
                } else if self.is_middle() {
                    // It is a part of a deleted directory, but not certainly of this one.
                    directory.forget_path();
                } else {
                    return Ok(());
                }
                search.enter(cluster);
            }
            if self.add_entries(offset, &directory, search)? == Step::End {
                return Ok(());
            }
            cluster = if directory.is_deleted {
                cluster + 1
            } else {
                match table.next_cluster(fs, cluster, &mut self.cache) {
                    Ok(Some(next)) => next,
                    // The chain ends here, or it is damaged.
                    Ok(None) | Err(FatError::BadCluster { .. }) => return Ok(()),
                    Err(error) => return Err(error),
                }
            };
        }
    }

    fn read_root<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        directory: &Directory,
        search: &mut Search,
    ) -> Result<()> {
        let mut offset = self.fat.root_dir_offset();
        let mut left = self.fat.root_dir_size();
        while left != 0 {
            let length = left.min(self.fat.cluster_size());
            self.load(fs, offset, length)?;
            if self.add_entries(offset, directory, search)? == Step::End {
                break;
            }
            offset += u64::from(length);
            left -= length;
        }
        Ok(())
    }

    fn load<T: Read + Seek>(&mut self, fs: &mut T, offset: u64, length: u32) -> Result<()> {
        let length = usize::try_from(length).map_err(|_| FatError::BpbOverflow)?;
        if self.block.is_empty() {
            self.block = try_zeroed(length)?;
        }
        try_resize(&mut self.block, length)?;
        fs.seek(SeekFrom::Start(offset))?;
        fs.read_exact(&mut self.block)?;
        Ok(())
    }

    /// Adds the entries of the block, which is at `offset`.
    fn add_entries(
        &mut self,
        offset: u64,
        directory: &Directory,
        search: &mut Search,
    ) -> Result<Step> {
        for (bytes, offset) in self
            .block
            .as_chunks::<DIR_ENTRY_SIZE>()
            .0
            .iter()
            .zip((offset..).step_by(DIR_ENTRY_SIZE))
        {
            let data = entry_data(bytes);
            if data.is_end() {
                return Ok(Step::End);
            }
            if data.is_lfn() {
                if self.slots.len() == LFN_MAX_ENTRIES {
                    self.slots.remove(0);
                }
                let slot = LfnEntryData::read_from_bytes(bytes);
                try_push(
                    &mut self.slots,
                    slot.expect("a slot has the size of an entry"),
                )?;
                continue;
            }
            if !data.is_dot_or_dotdot() && !data.is_volume_id() {
                add_entry(offset, data, &self.slots, directory, search)?;
            }
            self.slots.clear();
        }
        Ok(Step::Continue)
    }

    /// Returns whether the block can only be a later cluster of a directory.
    fn is_middle(&self) -> bool {
        let (entries, _) = self.block.as_chunks::<DIR_ENTRY_SIZE>();
        let last = entries.iter().position(|entry| entry[0] == 0);
        let (entries, rest) = entries.split_at(last.unwrap_or(entries.len()));
        !entries.is_empty()
            && rest.iter().all(|entry| *entry == [0; DIR_ENTRY_SIZE])
            && entries.iter().all(|bytes| {
                let data = entry_data(bytes);
                if data.is_lfn() {
                    // The type and the first cluster of a slot are zero.
                    return bytes[12] == 0 && bytes[26..28] == [0; 2];
                }
                let modified = data.modify_date.get();
                let (month, day) = (modified >> 5 & 0xF, modified & 0x1F);
                let cluster = data.first_cluster();
                !data.is_dot_or_dotdot()
                    && data.attributes & 0xC8 == 0
                    && data.name[1..].iter().all(|byte| *byte >= b' ')
                    && (1..=12).contains(&month)
                    && day != 0
                    && (cluster == 0 || self.fat.cluster_offset(cluster).is_ok())
            })
    }
}

/// Returns whether a block is the first one of the directory with this first cluster: it
/// starts with the entry `.`, which has the same cluster.
fn is_start(block: &[u8], cluster: u32) -> bool {
    block.first_chunk().is_some_and(|bytes| {
        let data = entry_data(bytes);
        data.name == *b".          " && data.is_directory() && data.first_cluster() == cluster
    })
}

/// Adds an entry with the slots before it.
fn add_entry(
    offset: u64,
    mut data: DirFileEntryData,
    slots: &[LfnEntryData],
    directory: &Directory,
    search: &mut Search,
) -> Result<()> {
    let first_cluster = data.first_cluster();
    let is_directory = data.is_directory();
    if !data.is_deleted() && !directory.is_deleted {
        if !is_directory {
            return Ok(search.add_used(directory, first_cluster, None)?);
        }
        let units = long_name(&mut data, slots)?;
        let name = FatDirEntry::with_lfn(data, &units)?.name()?;
        let place = Some((name.as_str(), Place::Cluster(first_cluster)));
        return Ok(search.add_used(directory, first_cluster, place)?);
    }
    let size = if is_directory { 0 } else { data.file_size() };
    let units = long_name(&mut data, slots)?;
    let entry = FatDirEntry::with_lfn(data, &units)?;
    let file = DeletedEntry {
        offset,
        path: alloc::string::String::new(),
        is_orphan: false,
        is_directory,
        first_cluster,
        size: u64::from(size),
        details: FatDeletedTimes {
            created: entry.creation_time(),
            modified: entry.modification_time(),
        },
        state: ClusterState::Unknown,
        is_guess: false,
    };
    let place = is_directory.then_some(Place::Cluster(first_cluster));
    Ok(search.add_deleted(directory, &entry.name()?, file, place)?)
}

/// Returns the long name of an entry, or nothing if the slots before it belong to another
/// one. It also gives a deleted entry the first character of its short name.
fn long_name(data: &mut DirFileEntryData, slots: &[LfnEntryData]) -> Result<Vec<u16>> {
    let mut units = Vec::new();
    let is_deleted = data.is_deleted();
    if let Some(slot) = slots.last() {
        let checksum = slot.checksum;
        let mut short = data.name;
        if is_deleted {
            short[0] = first_byte(&data.name, checksum);
        }
        for (slot, number) in slots.iter().rev().zip(1..) {
            let is_next =
                slot.sequence == DIR_ENTRY_DELETED || slot.sequence & LFN_SEQ_MASK == number;
            if slot.checksum != checksum || !is_next {
                break;
            }
            let mut part = [0; LFN_PART_LEN];
            let length = slot.extract_chars(&mut part);
            for unit in &part[..length] {
                try_push(&mut units, *unit)?;
            }
            if length < LFN_PART_LEN {
                break;
            }
        }
        if checksum == sfn_checksum(&short) && is_first_of(short[0], &units) {
            data.name = short;
            return Ok(units);
        }
        units.clear();
    }
    if is_deleted {
        data.name[0] = b'_';
    }
    Ok(units)
}

/// Returns the one first byte that gives a short name this checksum.
fn first_byte(name: &[u8; SFN_SIZE], checksum: u8) -> u8 {
    name[1..]
        .iter()
        .rev()
        .fold(checksum, |sum, byte| sum.wrapping_sub(*byte).rotate_left(1))
}

/// Returns whether a short name that starts with `byte` can belong to a long name. A short
/// name has no dots and no spaces at the start.
fn is_first_of(byte: u8, long: &[u16]) -> bool {
    let first = long
        .iter()
        .find(|unit| ![u16::from(b'.'), u16::from(b' ')].contains(unit));
    match first.map(|unit| u8::try_from(*unit)) {
        Some(Ok(first)) if first.is_ascii_alphanumeric() => byte == first.to_ascii_uppercase(),
        // The system replaces other characters, or has them in its own code page.
        _ => byte == 0x05 || byte > b' ' && !byte.is_ascii_lowercase(),
    }
}
