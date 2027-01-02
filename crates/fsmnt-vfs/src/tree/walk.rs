//! Makes a tree from the listing of each directory.

use alloc::string::String;
use alloc::vec::Vec;

use chrono::{DateTime, Utc};
use fsmnt_parser_core::memory::{OutOfMemory, TryMap, try_format, try_push, try_to_string};
use nostdio::Progress;

use super::{FsTree, FsTreeBuilder, MAX_DEPTH, TreeMetadata};
use crate::filter::filter_entries;
use crate::{FsEntry, FsEntryFlags, FsError, FsErrorKind, FsResult, TargetFilesystem};

/// The identifier of the root. The other directories count from here.
const ROOT: u64 = 0;

/// Finds the names of files that already have another name in the tree.
///
/// The filesystems do not all tell which files have hard links. The file number
/// alone is not enough: each subvolume of Btrfs has its own numbers.
#[derive(Default)]
struct HardLinks(TryMap<(u64, u64, Option<DateTime<Utc>>), ()>);

impl HardLinks {
    fn flags(&mut self, entry: &FsEntry) -> Result<FsEntryFlags, OutOfMemory> {
        let mut flags = entry.flags;
        if let Some(id) = entry.file_id
            && !entry.metadata.is_dir
        {
            let key = (id, entry.metadata.size, entry.metadata.modified);
            let is_new = self.0.insert(key, ())?;
            flags.set(FsEntryFlags::HARD_LINK, !is_new);
        }
        Ok(flags)
    }
}

/// Ends a walk in directories that hold each other.
#[derive(Debug)]
pub(crate) struct DirectoryPlaces {
    limit: Option<usize>,
    /// How often the walk saw each directory. A directory without a number counts as one,
    /// because only damage takes the number away.
    seen: TryMap<Option<u64>, usize>,
}

impl DirectoryPlaces {
    /// `starts` is the number of directories where the walk starts. One can be in another.
    pub(crate) fn new<F: TargetFilesystem + ?Sized>(filesystem: &F, starts: usize) -> Self {
        let places = filesystem.directory_places();
        Self {
            limit: places.map(|places| places.saturating_mul(starts)),
            seen: TryMap::default(),
        }
    }

    /// Returns whether the walk can go into a directory.
    pub(crate) fn enter(&mut self, file_id: Option<u64>) -> Result<bool, OutOfMemory> {
        let Some(limit) = self.limit else {
            return Ok(true);
        };
        if let Some(count) = self.seen.get_mut(&file_id) {
            *count += 1;
            return Ok(*count <= limit);
        }
        self.seen.insert(file_id, 1)
    }
}

/// Lists each directory of `filesystem`, from the root down. The progress is
/// the number of directories, without a total.
///
/// # Errors
///
/// Returns an error if the root cannot be listed, or if `progress` cancels.
/// Another directory that cannot be listed counts as unreadable, and so does one that is in
/// more places than [`TargetFilesystem::directory_places`] permits.
pub fn read_directories<F>(filesystem: &F, progress: &mut dyn Progress) -> FsResult<FsTree>
where
    F: TargetFilesystem + ?Sized,
{
    let mut builder = FsTreeBuilder::new(ROOT);
    let mut last_id = ROOT;
    let mut links = HardLinks::default();
    let mut places = DirectoryPlaces::new(filesystem, 1);
    let mut done = 0;
    let mut waiting = Vec::new();
    try_push(&mut waiting, (ROOT, String::new(), 0))?;
    while let Some((directory, path, depth)) = waiting.pop() {
        if !progress.report(done, 0) {
            return Err(FsError::Cancelled);
        }
        done += 1;
        let entries = match filesystem.read_dir(&path) {
            Ok(entries) => entries,
            // No memory for one directory says nothing about it.
            Err(error) if directory == ROOT || error.kind() == FsErrorKind::OutOfMemory => {
                return Err(error);
            }
            Err(_) => {
                builder.add_unreadable(1);
                continue;
            }
        };
        for entry in filter_entries(&entries)? {
            last_id += 1;
            builder.add(
                last_id,
                directory,
                &entry.name,
                TreeMetadata {
                    file_id: entry.file_id,
                    is_dir: entry.metadata.is_dir,
                    size: entry.metadata.size,
                    allocated: entry.metadata.allocated,
                    modified: entry.metadata.modified,
                    flags: links.flags(entry)?,
                },
            );
            if !entry.metadata.is_dir {
                continue;
            }
            if depth == MAX_DEPTH || !places.enter(entry.file_id)? {
                builder.add_unreadable(1);
                continue;
            }
            let below = if path.is_empty() {
                try_to_string(&entry.name)?
            } else {
                try_format(format_args!("{path}/{}", entry.name))?
            };
            try_push(&mut waiting, (last_id, below, depth + 1))?;
        }
    }
    builder.finish()
}
