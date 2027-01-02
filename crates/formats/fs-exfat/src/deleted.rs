//! Deleted files, from the entry sets that no other set replaced.
//!
//! A deletion clears the bit `InUse` of each entry of a set, and frees the clusters in the
//! bitmap. The rest of the set stays, and its checksum tells that it is complete.
//!
//! The clusters of a file without a FAT chain follow each other, so they are certain. The FAT
//! can still have the chain of another file, because the format does not ask a driver to clear
//! it. A chain counts only if it has the right length up to its end mark. Otherwise only the
//! first cluster is known, and the search takes the ones after it.
//!
//! If two deleted directories had the same cluster, the files in it are in one of them.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::deleted::{
    ClusterRanges, ClusterState, Clusters, DeletedEntry, DeletedSearch, SearchDirectory,
};
use fsmnt_parser_core::io::{BlockCache, Progress};
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{try_collect, try_push, try_resize};
use zerocopy::FromBytes;

use crate::dir_entry::{
    DIR_ENTRY_SIZE, ENTRY_TYPE_END, ENTRY_TYPE_FILE, ENTRY_TYPE_NAME, ENTRY_TYPE_STREAM,
    FileDirectoryEntry, FileNameEntry, StreamExtensionEntry,
};
use crate::entry_set::{ExFatEntrySet, update_set_checksum};
use crate::error::{ExFatError, Result};
use crate::exfat::ExFat;
use crate::fat::{ClusterSpan, sector_size};
use crate::file::ExFatFile;
use crate::io::{Read, Seek, SeekFrom};
use crate::time::ExFatTimestamp;

/// The bit `InUse` of the type of an entry.
const IN_USE: u8 = 0x80;
/// The most entries of a set: the file, the stream and 17 parts of the name.
const MAX_ENTRIES: usize = 19;
/// How often the search for the chains can read each entry of the table on average. Only
/// files of a damaged volume have many common clusters.
const CHAIN_READS: u64 = 4;

type Entry = [u8; DIR_ENTRY_SIZE];

/// A deleted file or directory of an exFAT volume.
pub type ExFatDeletedFile = DeletedEntry<ExFatDeletedDetails>;

/// What the entry set of a deleted file tells besides its clusters.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ExFatDeletedDetails {
    /// The time when the file was made.
    pub created: ExFatTimestamp,
    /// The time of the last change of the content.
    pub modified: ExFatTimestamp,
    /// Whether the clusters follow each other, so that the file has no FAT chain.
    pub is_contiguous: bool,
}

type Search = DeletedSearch<ClusterSpan, ExFatDeletedDetails>;
type Directory = SearchDirectory<ClusterSpan>;

impl ExFat {
    /// Looks for deleted files in all directories, also in the deleted ones.
    ///
    /// `progress` gets the number of directories that are done. The total is not known.
    ///
    /// # Errors
    ///
    /// Returns [`ExFatError::MetadataNotLoaded`] before a call of
    /// [`load_metadata`](Self::load_metadata), [`ExFatError::Cancelled`] if `progress` stops
    /// the search, and an error if the volume cannot be read or if there is no memory.
    pub fn deleted_files<T: Read + Seek>(
        &self,
        fs: &mut T,
        progress: &mut dyn Progress,
    ) -> Result<Vec<ExFatDeletedFile>> {
        let bitmap = self.bitmap().ok_or(ExFatError::MetadataNotLoaded)?;
        // A damaged volume can have a short bitmap.
        let bits = u32::try_from(bitmap.bits().len().saturating_mul(8)).unwrap_or(u32::MAX);
        let root = ClusterSpan::chain(self.root_directory_cluster());
        let mut search = Search::new(self.cluster_count().min(bits), root, |cluster| {
            bitmap.is_allocated(cluster)
        })?;
        let mut reader = DirectoryReader {
            exfat: self,
            cache: BlockCache::new(sector_size(self)),
            block: Vec::new(),
            set: Vec::new(),
            set_offset: 0,
        };
        let mut done = 0;
        while let Some(directory) = search.next_directory() {
            if !progress.report(done, 0) {
                return Err(ExFatError::Cancelled);
            }
            reader.read(fs, &directory, &mut search)?;
            done += 1;
        }
        let mut reads_left = u64::from(self.cluster_count()) * CHAIN_READS;
        let mut chain = Chain {
            exfat: self,
            cache: reader.cache,
        };
        search.finish(|file, ranges| chain.clusters(fs, file, ranges, &mut reads_left))
    }

    /// Opens the content of a deleted file. `offset` is [`DeletedEntry::offset`].
    ///
    /// # Errors
    ///
    /// Returns [`ExFatError::IsADirectory`] for a directory, [`ExFatError::NotFound`] if the
    /// offset has no complete entry set now, and an error if the volume cannot be read.
    pub fn open_deleted<T: Read + Seek>(
        &self,
        fs: &mut T,
        offset: u64,
    ) -> Result<(ExFatEntrySet, ExFatFile)> {
        let mut chain = Chain {
            exfat: self,
            cache: BlockCache::new(sector_size(self)),
        };
        let entry = chain.read_set(fs, offset)?.ok_or(ExFatError::NotFound)?;
        if entry.is_directory() {
            return Err(ExFatError::IsADirectory);
        }
        let count = entry.data_length().div_ceil(u64::from(self.cluster_size()));
        let is_contiguous = entry.no_fat_chain()
            || count < 2
            || !chain.is_complete(fs, entry.first_cluster(), count, |_| Ok(true))?;
        let file = ExFatFile::of_deleted(self, fs, &entry, is_contiguous)?;
        Ok((entry, file))
    }
}

/// Reads the directories one after the other.
struct DirectoryReader<'e> {
    exfat: &'e ExFat,
    cache: BlockCache,
    block: Vec<u8>,
    /// The entries of a set that is not complete yet.
    set: Vec<Entry>,
    set_offset: u64,
}

impl DirectoryReader<'_> {
    fn read<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        directory: &Directory,
        search: &mut Search,
    ) -> Result<()> {
        self.set.clear();
        let span = directory.place;
        let mut cluster = span.first;
        for _ in 0..span.count.unwrap_or(u32::MAX) {
            if directory.is_deleted && !search.is_free(cluster) || !search.enter(cluster) {
                break;
            }
            let offset = self.exfat.cluster_offset(cluster)?;
            let length = usize::try_from(self.exfat.cluster_size());
            let length = length.map_err(|_| ExFatError::InvalidCluster { cluster })?;
            try_resize(&mut self.block, length)?;
            fs.seek(SeekFrom::Start(offset))?;
            fs.read_exact(&mut self.block)?;
            if !self.add_entries(offset, directory, search)? {
                break;
            }
            cluster = if span.contiguous {
                cluster + 1
            } else {
                match self.exfat.next_cluster_cached(fs, cluster, &mut self.cache) {
                    Ok(Some(next)) => next,
                    // The chain ends here, or it is damaged.
                    Ok(None)
                    | Err(ExFatError::BadCluster { .. } | ExFatError::InvalidCluster { .. }) => {
                        break;
                    }
                    Err(error) => return Err(error),
                }
            };
        }
        Ok(())
    }

    /// Adds the sets of the block, which is at `offset`. Returns whether the directory can
    /// have more of them.
    fn add_entries(
        &mut self,
        offset: u64,
        directory: &Directory,
        search: &mut Search,
    ) -> Result<bool> {
        let (entries, _) = self.block.as_chunks::<DIR_ENTRY_SIZE>();
        for (entry, offset) in entries.iter().zip((offset..).step_by(DIR_ENTRY_SIZE)) {
            let kind = entry[0];
            if kind == ENTRY_TYPE_END {
                return Ok(false);
            }
            if kind | IN_USE == ENTRY_TYPE_FILE {
                self.set.clear();
                self.set_offset = offset;
            } else if self
                .set
                .first()
                .is_none_or(|first| (first[0] ^ kind) & IN_USE != 0)
            {
                // No set starts before this entry, or another one replaced the start of it.
                self.set.clear();
                continue;
            }
            try_push(&mut self.set, *entry)?;
            let Some(length) = set_length(&self.set[0]) else {
                self.set.clear();
                continue;
            };
            if self.set.len() == length {
                let is_deleted = kind & IN_USE == 0;
                if let Some(entry) = parse_set(&self.set)? {
                    add_set(
                        self.exfat,
                        self.set_offset,
                        &entry,
                        is_deleted || directory.is_deleted,
                        directory,
                        search,
                    )?;
                }
                self.set.clear();
            }
        }
        Ok(true)
    }
}

/// Returns the number of entries of a set from its first one.
fn set_length(first: &Entry) -> Option<usize> {
    let length = usize::from(first[1]) + 1;
    (3..=MAX_ENTRIES).contains(&length).then_some(length)
}

/// Returns the complete set, as it was before the deletion.
fn parse_set(entries: &[Entry]) -> Result<Option<ExFatEntrySet>> {
    let mut checksum = 0;
    for (index, entry) in entries.iter().enumerate() {
        checksum = update_set_checksum(checksum, entry[0] | IN_USE);
        // The first entry has the checksum itself.
        let rest = if index == 0 {
            checksum = update_set_checksum(checksum, entry[1]);
            &entry[4..]
        } else {
            &entry[1..]
        };
        checksum = rest
            .iter()
            .fold(checksum, |sum, byte| update_set_checksum(sum, *byte));
    }
    let [file, stream, names @ ..] = entries else {
        return Ok(None);
    };
    let is_valid = is_checksum(checksum, u16::from_le_bytes([file[2], file[3]]))
        && stream[0] | IN_USE == ENTRY_TYPE_STREAM;
    if !is_valid {
        return Ok(None);
    }
    let size = "the entry has the size of the bytes";
    let file = FileDirectoryEntry::read_from_bytes(file).expect(size);
    let stream = StreamExtensionEntry::read_from_bytes(stream).expect(size);
    let length = usize::from(stream.name_length);
    let units = names
        .iter()
        .filter(|entry| entry[0] | IN_USE == ENTRY_TYPE_NAME)
        .flat_map(|entry| {
            let name = FileNameEntry::read_from_bytes(entry).expect(size).file_name;
            let units: [u16; 15] = core::array::from_fn(|index| {
                u16::from_le_bytes([name[2 * index], name[2 * index + 1]])
            });
            units
        });
    let name = try_collect(units.take(length))?;
    Ok(Some(ExFatEntrySet::assemble_owned(
        file, stream, name, checksum,
    )))
}

fn add_set(
    exfat: &ExFat,
    offset: u64,
    entry: &ExFatEntrySet,
    is_deleted: bool,
    directory: &Directory,
    search: &mut Search,
) -> Result<()> {
    let first_cluster = entry.first_cluster();
    let is_directory = entry.is_directory();
    let place = (is_directory && first_cluster != 0).then(|| exfat.clusters_of(entry));
    if !is_deleted {
        let Some(place) = place else {
            return Ok(search.add_used(directory, first_cluster, None)?);
        };
        let name = entry.name_string()?;
        return Ok(search.add_used(directory, first_cluster, Some((&name, place)))?);
    }
    let file = DeletedEntry {
        offset,
        path: String::new(),
        is_orphan: false,
        is_directory,
        first_cluster,
        size: entry.data_length(),
        details: ExFatDeletedDetails {
            created: entry.create_timestamp(),
            modified: entry.modify_timestamp(),
            is_contiguous: entry.no_fat_chain(),
        },
        state: ClusterState::Unknown,
        is_guess: false,
    };
    Ok(search.add_deleted(directory, &entry.name_string()?, file, place)?)
}

/// Reads the FAT for deleted files.
struct Chain<'e> {
    exfat: &'e ExFat,
    cache: BlockCache,
}

impl Chain<'_> {
    fn clusters<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        file: &ExFatDeletedFile,
        ranges: &mut ClusterRanges<'_>,
        reads_left: &mut u64,
    ) -> Result<Clusters> {
        let count = file
            .size
            .div_ceil(u64::from(self.exfat.cluster_size()))
            .max(1);
        if file.details.is_contiguous || count == 1 {
            let is_valid = ranges.add(file.first_cluster, count)?;
            return Ok(if is_valid {
                Clusters::Exact
            } else {
                Clusters::Unknown
            });
        }
        // The first walk only looks, because a chain that is not complete adds nothing.
        if count <= *reads_left / 2 {
            *reads_left -= 2 * count;
            if self.is_complete(fs, file.first_cluster, count, |_| Ok(true))? {
                let add = |cluster| ranges.add(cluster, 1).map_err(ExFatError::from);
                let is_valid = self.is_complete(fs, file.first_cluster, count, add)?;
                return Ok(if is_valid {
                    Clusters::Exact
                } else {
                    Clusters::Unknown
                });
            }
        }
        Ok(if ranges.add(file.first_cluster, count)? {
            Clusters::Guess
        } else {
            Clusters::Unknown
        })
    }

    /// Returns whether the table still has a chain with exactly `count` clusters and its end
    /// mark. `visit` gets each cluster, and ends the walk with `false`.
    fn is_complete<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        first: u32,
        count: u64,
        mut visit: impl FnMut(u32) -> Result<bool>,
    ) -> Result<bool> {
        if count > u64::from(self.exfat.cluster_count()) {
            return Ok(false);
        }
        let mut cluster = first;
        for left in (0..count).rev() {
            if self.exfat.cluster_offset(cluster).is_err() || !visit(cluster)? {
                return Ok(false);
            }
            let value = self.exfat.table_value(fs, cluster, &mut self.cache)?;
            if left == 0 {
                return Ok(value == u32::MAX);
            }
            cluster = value;
        }
        Ok(false)
    }

    /// Reads the entry set at `offset`, also if it continues in another cluster.
    fn read_set<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        offset: u64,
    ) -> Result<Option<ExFatEntrySet>> {
        let cluster_size = u64::from(self.exfat.cluster_size());
        let place = offset.checked_sub(self.exfat.cluster_heap_offset());
        let Some(place) = place.filter(|place| place % DIR_ENTRY_SIZE as u64 == 0) else {
            return Ok(None);
        };
        let cluster = u32::try_from(place / cluster_size)
            .ok()
            .and_then(|index| index.checked_add(2));
        let Some(cluster) = cluster.filter(|cluster| self.exfat.cluster_offset(*cluster).is_ok())
        else {
            return Ok(None);
        };
        let mut set = [[0; DIR_ENTRY_SIZE]; MAX_ENTRIES];
        fs.seek(SeekFrom::Start(offset))?;
        fs.read_exact(&mut set[0])?;
        let length = set_length(&set[0]).filter(|_| set[0][0] | IN_USE == ENTRY_TYPE_FILE);
        let Some(length) = length else {
            return Ok(None);
        };
        let entries_left = (cluster_size - place % cluster_size) / DIR_ENTRY_SIZE as u64;
        let here = usize::try_from(entries_left).map_or(length, |left| left.min(length));
        fs.read_exact(set[1..here].as_flattened_mut())?;
        if here == length {
            return parse_set(&set[..length]);
        }
        // The next cluster is in the chain of the directory, or after this one if it has none.
        let link = self.exfat.table_value(fs, cluster, &mut self.cache)?;
        for next in [link, cluster + 1] {
            let Ok(offset) = self.exfat.cluster_offset(next) else {
                continue;
            };
            fs.seek(SeekFrom::Start(offset))?;
            fs.read_exact(set[here..length].as_flattened_mut())?;
            if let Some(entry) = parse_set(&set[..length])? {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }
}
