//! Makes a tree from the listing of each directory.

use super::{FsTree, FsTreeBuilder, MAX_DEPTH, TreeMetadata};
use crate::filesystem::{FsResult, TargetFilesystem};
use crate::filter::filter_entries;

/// The identifier of the root. The other directories count from here.
const ROOT: u64 = 0;

/// Lists each directory of `filesystem`, from the root down.
///
/// # Errors
///
/// Returns an error if the root cannot be listed. Another directory that
/// cannot be listed counts as unreadable.
pub(crate) fn read_directories<F>(filesystem: &mut F) -> FsResult<FsTree>
where
    F: TargetFilesystem + ?Sized,
{
    let mut builder = FsTreeBuilder::new(ROOT);
    let mut last_id = ROOT;
    let mut waiting = vec![(ROOT, String::new(), 0)];
    while let Some((directory, path, depth)) = waiting.pop() {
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
                    allocated: None,
                    modified: entry.metadata.modified,
                    flags: entry.flags,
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
