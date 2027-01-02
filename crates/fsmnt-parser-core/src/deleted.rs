//! The search for deleted files on FAT and exFAT.
//!
//! Both formats keep the directory entry of a deleted file until another entry needs its
//! place, but they free the clusters at once. So the search reads all directories, also the
//! deleted ones, and then compares the clusters of the deleted files with the ones in use and
//! with each other.

use alloc::string::String;
use alloc::vec::Vec;

use crate::memory::{OutOfMemory, sort_by_key, try_collect, try_format, try_push, try_to_string};

/// The number of the first cluster, in both formats.
const FIRST_CLUSTER: u32 = 2;
/// The longest path of a directory, in bytes. Below it, the paths start again. A damaged
/// volume can have directories of any depth, and each file has its whole path.
const MAX_PATH: usize = 1024;

/// A deleted file or directory.
#[derive(Clone, Debug)]
pub struct DeletedEntry<T> {
    /// The offset of its directory entry on the volume.
    pub offset: u64,
    /// The path that the file had, with `/` between the names.
    pub path: String,
    /// Whether the directories at the start of the path are not known.
    pub is_orphan: bool,
    /// Whether the entry is a directory.
    pub is_directory: bool,
    /// The first cluster, or 0 for none.
    pub first_cluster: u32,
    /// The length of the content, in bytes.
    pub size: u64,
    /// What else the entry tells about the file, such as its times.
    pub details: T,
    /// What happened to the clusters.
    pub state: ClusterState,
    /// Whether the clusters, or the time when the file had them, are a guess.
    pub is_guess: bool,
}

/// What happened to the clusters of a deleted file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClusterState {
    /// They are free, and no other deleted file had them.
    Free,
    /// Some of them are in use, or another deleted file had some of them. The volume does
    /// not tell which of the two deleted files was the last one.
    PartlyReused,
    /// All of them are in use.
    Reused,
    /// Another file starts at the first cluster. It is a new file, or the same file with
    /// another name.
    StartReused,
    /// The volume does not tell which ones they were.
    Unknown,
}

/// How much is known about the clusters of a deleted file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Clusters {
    /// The ranges are the ones of the file.
    Exact,
    /// Only the first cluster is known.
    Guess,
    /// Also the first cluster is a guess. If the ranges are not free, they can be the ones of
    /// any other file, and the state is not known.
    StartGuess,
    /// Nothing is known, or the ranges are impossible.
    Unknown,
}

/// The clusters in use.
#[derive(Debug, Default)]
struct Usage {
    words: Vec<u64>,
    /// The number of clusters in use before each word.
    before: Vec<u32>,
}

impl Usage {
    fn new<E: From<OutOfMemory>>(
        count: u32,
        mut is_used: impl FnMut(u32) -> Result<bool, E>,
    ) -> Result<Self, E> {
        let mut usage = Self::default();
        let mut before = 0;
        for start in (0..count).step_by(u64::BITS as usize) {
            let mut word = 0;
            for bit in 0..u64::BITS.min(count - start) {
                word |= u64::from(is_used(FIRST_CLUSTER + start + bit)?) << bit;
            }
            try_push(&mut usage.words, word)?;
            try_push(&mut usage.before, before)?;
            before += word.count_ones();
        }
        Ok(usage)
    }

    /// Counts the clusters in use before `end`, which counts from 0.
    fn count(&self, end: u32) -> u32 {
        let index = (end / u64::BITS) as usize;
        let Some(word) = self.words.get(index) else {
            let last = self.words.last().zip(self.before.last());
            return last.map_or(0, |(word, before)| before + word.count_ones());
        };
        let bits = word & ((1 << (end % u64::BITS)) - 1);
        self.before[index] + bits.count_ones()
    }

    fn used(&self, range: &Range) -> u32 {
        self.count(range.start + range.count) - self.count(range.start)
    }
}

/// One bit for each cluster.
#[derive(Debug)]
struct ClusterSet(Vec<u64>);

impl ClusterSet {
    fn new(words: usize) -> Result<Self, OutOfMemory> {
        Ok(Self(try_collect(core::iter::repeat_n(0, words))?))
    }

    fn position(cluster: u32) -> Option<(usize, u64)> {
        let index = cluster.checked_sub(FIRST_CLUSTER)?;
        Some(((index / u64::BITS) as usize, 1 << (index % u64::BITS)))
    }

    /// Adds a cluster, and returns whether it is new. One outside of the volume never is.
    fn insert(&mut self, cluster: u32) -> bool {
        let Some((index, bit)) = Self::position(cluster) else {
            return false;
        };
        let Some(word) = self.0.get_mut(index) else {
            return false;
        };
        let is_new = *word & bit == 0;
        *word |= bit;
        is_new
    }

    fn contains(&self, cluster: u32) -> bool {
        Self::position(cluster)
            .and_then(|(index, bit)| Some(self.0.get(index)? & bit != 0))
            .unwrap_or(false)
    }
}

/// Clusters that follow each other. `start` counts from 0.
#[derive(Clone, Copy, Debug)]
struct Range {
    start: u32,
    count: u32,
    file: usize,
}

/// The clusters of one deleted file, for [`DeletedSearch::finish`].
#[derive(Debug)]
pub struct ClusterRanges<'a> {
    ranges: &'a mut Vec<Range>,
    cluster_count: u32,
    file: usize,
    /// Whether the file had more clusters than the ranges have.
    is_elsewhere: bool,
}

impl ClusterRanges<'_> {
    /// Adds `count` clusters from `first`, and returns whether they are on the volume. If the
    /// volume ends before, a part of the file was in other clusters, and nobody knows in which.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no memory.
    pub fn add(&mut self, first: u32, count: u64) -> Result<bool, OutOfMemory> {
        let start = first.checked_sub(FIRST_CLUSTER);
        let Some((start, count)) = start.zip(u32::try_from(count).ok()) else {
            return Ok(false);
        };
        let left = self.cluster_count.saturating_sub(start);
        // No file is larger than the volume, so such an entry is damaged.
        if left == 0 || count > self.cluster_count {
            return Ok(false);
        }
        let is_complete = count <= left;
        self.is_elsewhere |= !is_complete;
        let count = count.min(left);
        // A chain gives its clusters one by one.
        if let Some(last) = self.ranges.last_mut()
            && last.file == self.file
            && last.start + last.count == start
        {
            last.count += count;
            return Ok(is_complete);
        }
        let file = self.file;
        try_push(self.ranges, Range { start, count, file })?;
        Ok(is_complete)
    }
}

/// A directory to read.
#[derive(Debug)]
pub struct SearchDirectory<D> {
    /// Where the format has its entries.
    pub place: D,
    /// Whether the directory is deleted. Then all its entries are.
    pub is_deleted: bool,
    path: String,
    is_orphan: bool,
}

impl<D> SearchDirectory<D> {
    /// Notes that the next entries do not certainly belong to this directory.
    pub fn forget_path(&mut self) {
        self.path.clear();
        self.is_orphan = true;
    }

    /// Returns the path of an entry, and whether its start is not known.
    fn join(&self, name: &str) -> Result<(String, bool), OutOfMemory> {
        if self.path.len() > MAX_PATH {
            Ok((try_to_string(name)?, true))
        } else if self.path.is_empty() {
            Ok((try_to_string(name)?, self.is_orphan))
        } else {
            let path = try_format(format_args!("{}/{name}", self.path))?;
            Ok((path, self.is_orphan))
        }
    }
}

/// The directories to read, and the deleted files that they had.
///
/// The format takes each directory from [`next_directory`](Self::next_directory), and adds
/// its entries.
#[derive(Debug)]
pub struct DeletedSearch<D, T> {
    usage: Usage,
    cluster_count: u32,
    /// The clusters of directories that the search read. Each one counts one time, so the
    /// work has a limit also if directories have common clusters.
    read: ClusterSet,
    /// The first clusters of the files in use.
    starts: ClusterSet,
    directories: Vec<SearchDirectory<D>>,
    /// The deleted directories come last, because a directory in use can have the same
    /// clusters after it got another name.
    deleted_directories: Vec<SearchDirectory<D>>,
    files: Vec<DeletedEntry<T>>,
}

impl<D, T: Copy + Ord> DeletedSearch<D, T> {
    /// Starts at the root directory of a volume with `cluster_count` clusters. `is_used`
    /// tells for each one whether it is in use, in order.
    ///
    /// # Errors
    ///
    /// Returns the error of `is_used`, or an error if there is no memory.
    pub fn new<E: From<OutOfMemory>>(
        cluster_count: u32,
        root: D,
        is_used: impl FnMut(u32) -> Result<bool, E>,
    ) -> Result<Self, E> {
        let usage = Usage::new(cluster_count, is_used)?;
        let words = usage.words.len();
        let mut directories = Vec::new();
        let root = SearchDirectory {
            place: root,
            is_deleted: false,
            path: String::new(),
            is_orphan: false,
        };
        try_push(&mut directories, root)?;
        Ok(Self {
            usage,
            cluster_count,
            read: ClusterSet::new(words)?,
            starts: ClusterSet::new(words)?,
            directories,
            deleted_directories: Vec::new(),
            files: Vec::new(),
        })
    }

    /// Returns the files that the search found until now.
    #[must_use]
    pub fn files(&self) -> &[DeletedEntry<T>] {
        &self.files
    }

    /// Adds a part of a deleted directory whose path is not known.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no memory.
    pub fn add_fragment(&mut self, place: D) -> Result<(), OutOfMemory> {
        let directory = SearchDirectory {
            place,
            is_deleted: true,
            path: String::new(),
            is_orphan: true,
        };
        try_push(&mut self.deleted_directories, directory)
    }

    /// Returns the next directory to read.
    pub fn next_directory(&mut self) -> Option<SearchDirectory<D>> {
        self.directories
            .pop()
            .or_else(|| self.deleted_directories.pop())
    }

    /// Notes that the search reads this cluster of a directory. Returns `false` if it did so
    /// before, and then the directory ends there.
    pub fn enter(&mut self, cluster: u32) -> bool {
        cluster < self.cluster_count.saturating_add(FIRST_CLUSTER) && self.read.insert(cluster)
    }

    /// Returns whether a cluster is free and no directory that the search read has it.
    #[must_use]
    pub fn is_free(&self, cluster: u32) -> bool {
        cluster
            .checked_sub(FIRST_CLUSTER)
            .filter(|start| *start < self.cluster_count)
            .is_some_and(|start| {
                let (count, file) = (1, 0);
                self.usage.used(&Range { start, count, file }) == 0 && !self.read.contains(cluster)
            })
    }

    /// Adds a file or a directory in use. `name` and `place` are necessary for a directory.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no memory.
    pub fn add_used(
        &mut self,
        parent: &SearchDirectory<D>,
        first_cluster: u32,
        directory: Option<(&str, D)>,
    ) -> Result<(), OutOfMemory> {
        let is_new = self.starts.insert(first_cluster);
        let Some((name, place)) = directory.filter(|_| is_new) else {
            return Ok(());
        };
        let (path, is_orphan) = parent.join(name)?;
        let directory = SearchDirectory {
            place,
            is_deleted: false,
            path,
            is_orphan,
        };
        try_push(&mut self.directories, directory)
    }

    /// Adds a deleted file or directory. `place` is there for a directory with entries. The
    /// path, the state and the guess of `entry` are not necessary.
    ///
    /// # Errors
    ///
    /// Returns an error if there is no memory.
    pub fn add_deleted(
        &mut self,
        parent: &SearchDirectory<D>,
        name: &str,
        mut entry: DeletedEntry<T>,
        place: Option<D>,
    ) -> Result<(), OutOfMemory> {
        (entry.path, entry.is_orphan) = parent.join(name)?;
        if let Some(place) = place {
            let directory = SearchDirectory {
                place,
                is_deleted: true,
                path: try_to_string(&entry.path)?,
                is_orphan: entry.is_orphan,
            };
            try_push(&mut self.deleted_directories, directory)?;
        }
        try_push(&mut self.files, entry)
    }

    /// Returns the deleted files with their states. `clusters` gives the clusters of a file
    /// that has some.
    ///
    /// Several entries of one file are possible, because a new name is a new entry. Entries
    /// with the same first cluster, length and details count as one file. Then they do not
    /// have the clusters of each other, but that is a guess. All states are a guess if a file had
    /// clusters that nobody knows.
    ///
    /// # Errors
    ///
    /// Returns the error of `clusters`, or an error if there is no memory.
    pub fn finish<E: From<OutOfMemory>>(
        mut self,
        mut clusters: impl FnMut(&DeletedEntry<T>, &mut ClusterRanges<'_>) -> Result<Clusters, E>,
    ) -> Result<Vec<DeletedEntry<T>>, E> {
        let files = &mut self.files;
        sort_by_key(files, |file| (file.first_cluster, file.size, file.details));
        let mut ranges = Vec::new();
        // The index of the first entry of each file.
        let mut owners = Vec::<usize>::new();
        owners
            .try_reserve_exact(files.len())
            .map_err(OutOfMemory::from)?;
        let mut is_elsewhere = false;
        let mut is_start_guess: Vec<bool> = try_collect(core::iter::repeat_n(false, files.len()))?;
        for index in 0..files.len() {
            let owner = owners.last().copied().filter(|owner| {
                let (owner, file) = (&files[*owner], &files[index]);
                file.first_cluster != 0
                    && (file.first_cluster, file.size, file.details)
                        == (owner.first_cluster, owner.size, owner.details)
            });
            owners.push(owner.unwrap_or(index));
            if let Some(owner) = owner {
                files[index].state = files[owner].state;
                files[owner].is_guess = true;
                files[index].is_guess = true;
                continue;
            }
            let file = &mut files[index];
            file.state = ClusterState::Free;
            if file.size == 0 && !file.is_directory {
                continue;
            }
            let mut list = ClusterRanges {
                ranges: &mut ranges,
                cluster_count: self.cluster_count,
                file: index,
                is_elsewhere: false,
            };
            let known = clusters(file, &mut list)?;
            is_elsewhere |= list.is_elsewhere;
            file.is_guess = known != Clusters::Exact;
            is_start_guess[index] = known == Clusters::StartGuess;
            if known == Clusters::Unknown {
                file.state = ClusterState::Unknown;
            } else if self.starts.contains(file.first_cluster) {
                file.state = ClusterState::StartReused;
            }
        }
        let states = self.usage.states(&mut ranges, files.len())?;
        for index in 0..files.len() {
            let owner = owners[index];
            files[index].is_guess |= is_elsewhere && files[index].size != 0;
            if files[index].state == ClusterState::Free {
                files[index].state = states[owner];
            }
            if is_start_guess[owner] && files[index].state != ClusterState::Free {
                files[index].state = ClusterState::Unknown;
            }
        }
        sort_by_key(files, |file| file.offset);
        Ok(self.files)
    }
}

impl Usage {
    /// Returns the state of the clusters of each of `files` files.
    fn states(&self, ranges: &mut [Range], files: usize) -> Result<Vec<ClusterState>, OutOfMemory> {
        /// The clusters of a file, the ones in use, and whether another file had some.
        type Count = (u64, u64, bool);

        let mut counts: Vec<Count> = try_collect(core::iter::repeat_n((0, 0, false), files))?;
        sort_by_key(ranges, |range| range.start);
        // The end and the file of the range that ends last, of all ranges before this one.
        let mut last = None::<(u32, usize)>;
        for range in &*ranges {
            let count = &mut counts[range.file];
            count.0 += u64::from(range.count);
            count.1 += u64::from(self.used(range));
            if let Some((end, file)) = last
                && range.start < end
            {
                counts[range.file].2 = true;
                counts[file].2 = true;
            }
            let end = range.start + range.count;
            if last.is_none_or(|(last_end, _)| last_end < end) {
                last = Some((end, range.file));
            }
        }
        try_collect(counts.iter().map(|(all, used, is_shared)| {
            if *used != 0 && used == all {
                ClusterState::Reused
            } else if *used != 0 || *is_shared {
                ClusterState::PartlyReused
            } else {
                ClusterState::Free
            }
        }))
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    fn entry(first_cluster: u32, size: u64, details: u32) -> DeletedEntry<u32> {
        DeletedEntry {
            offset: 0,
            path: String::new(),
            is_orphan: false,
            is_directory: false,
            first_cluster,
            size,
            details,
            state: ClusterState::Unknown,
            is_guess: false,
        }
    }

    /// Returns the states of files with clusters of one byte. The clusters from 92 are used.
    fn states(files: &[(u32, u64, u32)]) -> Vec<(ClusterState, bool)> {
        let is_used = |cluster| Ok::<_, OutOfMemory>(cluster >= 92);
        let mut search = DeletedSearch::new(100, (), is_used).expect("memory");
        let root = search.next_directory().expect("the root");
        search.add_used(&root, 97, None).expect("memory");
        for (offset, (first, size, details)) in (0..).zip(files) {
            let mut file = entry(*first, *size, *details);
            file.offset = offset;
            search.add_deleted(&root, "a", file, None).expect("memory");
        }
        let files = search.finish(|file, ranges| {
            Ok::<_, OutOfMemory>(if ranges.add(file.first_cluster, file.size)? {
                Clusters::Exact
            } else {
                Clusters::Unknown
            })
        });
        let files = files.expect("memory");
        files
            .iter()
            .map(|file| (file.state, file.is_guess))
            .collect()
    }

    #[test]
    fn two_deleted_files_with_one_cluster_are_not_free() {
        use ClusterState::{Free, PartlyReused, Reused, StartReused, Unknown};

        let found = states(&[
            (2, 10, 0),
            (12, 5, 0),
            (22, 30, 0),
            (27, 2, 0),
            (42, 15, 0),
            (87, 10, 0),
            (98, 4, 0),
            (97, 1, 0),
            (100, 101, 0),
            (0, 0, 0),
            (0, 7, 0),
        ]);
        let expected = [
            (Free, false),
            (Free, false),
            (PartlyReused, false),
            (PartlyReused, false),
            (PartlyReused, false),
            (PartlyReused, false),
            (Reused, false),
            (StartReused, false),
            (Unknown, true),
            (Free, false),
            (Unknown, true),
        ];
        assert_eq!(found, expected);
    }

    /// The rest of the large file can have been in the clusters of the other one.
    #[test]
    fn a_file_with_unknown_clusters_makes_the_others_a_guess() {
        use ClusterState::{Free, PartlyReused, Unknown};

        let found = states(&[(5, 3, 0), (50, 60, 0), (60, 1, 0), (0, 0, 0)]);
        let expected = [
            (Free, true),
            (Unknown, true),
            (PartlyReused, true),
            (Free, false),
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn two_entries_of_one_file_are_a_guess() {
        use ClusterState::{Free, PartlyReused};

        assert_eq!(states(&[(5, 3, 1), (5, 3, 1)]), [(Free, true); 2]);
        assert_eq!(states(&[(5, 3, 1), (5, 3, 2)]), [(PartlyReused, false); 2]);
    }

    #[test]
    fn ranges_are_counted_over_words() {
        let usage = Usage::new(200, |cluster| Ok::<_, OutOfMemory>(cluster % 3 == 2));
        let usage = usage.expect("memory");
        for (start, count) in [(0, 200), (1, 2), (60, 10), (63, 1), (64, 64), (190, 10)] {
            let expected = (start..start + count)
                .filter(|index| index % 3 == 0)
                .count();
            let file = 0;
            assert_eq!(usage.used(&Range { start, count, file }) as usize, expected);
        }
    }

    #[test]
    fn a_deep_path_starts_again() {
        let mut search = DeletedSearch::<_, u32>::new(4000, (), |_| Ok::<_, OutOfMemory>(false));
        let search = search.as_mut().expect("memory");
        for cluster in 2..2000 {
            let directory = search.next_directory().expect("a directory");
            assert!(directory.path.len() <= MAX_PATH + 11);
            search
                .add_used(&directory, cluster, Some(("directory", ())))
                .expect("memory");
            // A loop ends.
            search
                .add_used(&directory, cluster, Some(("directory", ())))
                .expect("memory");
        }
        assert!(search.next_directory().expect("a directory").is_orphan);
        assert!(search.next_directory().is_none());
    }
}
