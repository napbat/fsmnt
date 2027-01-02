//! Makes a tree from the listing of each directory.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;

use chrono::{DateTime, Utc};
use nostdio::Progress;

use super::{FsTree, FsTreeBuilder, MAX_DEPTH, TreeMetadata};
use crate::filter::filter_entries;
use crate::{FsEntry, FsEntryFlags, FsError, FsResult, TargetFilesystem};

/// The identifier of the root. The other directories count from here.
const ROOT: u64 = 0;

/// Finds the names of files that already have another name in the tree.
///
/// The filesystems do not all tell which files have hard links. The file number
/// alone is not enough: each subvolume of Btrfs has its own numbers.
#[derive(Default)]
struct HardLinks(BTreeSet<(u64, u64, Option<DateTime<Utc>>)>);

impl HardLinks {
    fn flags(&mut self, entry: &FsEntry) -> FsEntryFlags {
        let mut flags = entry.flags;
        if let Some(id) = entry.file_id
            && !entry.metadata.is_dir
        {
            let is_new = self
                .0
                .insert((id, entry.metadata.size, entry.metadata.modified));
            flags.set(FsEntryFlags::HARD_LINK, !is_new);
        }
        flags
    }
}

/// Lists each directory of `filesystem`, from the root down. The progress is
/// the number of directories, without a total.
///
/// # Errors
///
/// Returns an error if the root cannot be listed, or if `progress` cancels.
/// Another directory that cannot be listed counts as unreadable.
pub(crate) fn read_directories<F>(
    filesystem: &mut F,
    progress: &mut dyn Progress,
) -> FsResult<FsTree>
where
    F: TargetFilesystem + ?Sized,
{
    let mut builder = FsTreeBuilder::new(ROOT);
    let mut last_id = ROOT;
    let mut links = HardLinks::default();
    let mut done = 0;
    let mut waiting = vec![(ROOT, String::new(), 0)];
    while let Some((directory, path, depth)) = waiting.pop() {
        if !progress.report(done, 0) {
            return Err(FsError::Cancelled);
        }
        done += 1;
        let entries = match filesystem.read_dir(&path) {
            Ok(entries) => entries,
            Err(error) if directory == ROOT => return Err(error),
            Err(_) => {
                builder.add_unreadable(1);
                continue;
            }
        };
        for entry in filter_entries(&entries) {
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
                    flags: links.flags(entry),
                },
            );
            if !entry.metadata.is_dir {
                continue;
            }
            // Damaged directories can hold each other.
            if depth == MAX_DEPTH {
                builder.add_unreadable(1);
                continue;
            }
            let below = if path.is_empty() {
                entry.name.clone()
            } else {
                format!("{path}/{}", entry.name)
            };
            waiting.push((last_id, below, depth + 1));
        }
    }
    Ok(builder.finish())
}
