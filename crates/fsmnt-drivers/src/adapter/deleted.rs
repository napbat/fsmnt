//! Deleted files of FAT and exFAT, whose parsers share the search.

use alloc::vec::Vec;

use chrono::{DateTime, Utc};
use fsmnt_parser_core::deleted::{ClusterState, DeletedEntry};
use fsmnt_parser_core::memory::OutOfMemory;
use fsmnt_vfs::{DeletedContent, DeletedEvidence, DeletedFile};

/// Describes the files for a caller. Their number is the offset of the directory entry.
pub(crate) fn deleted_files<T>(
    found: Vec<DeletedEntry<T>>,
    modified: impl Fn(&T) -> Option<DateTime<Utc>>,
) -> Result<Vec<DeletedFile>, OutOfMemory> {
    let mut files = Vec::new();
    files.try_reserve_exact(found.len())?;
    files.extend(found.into_iter().map(|file| DeletedFile {
        id: file.offset,
        path: file.path,
        is_orphan: file.is_orphan,
        is_dir: file.is_directory,
        size: if file.is_directory { 0 } else { file.size },
        modified: modified(&file.details),
        content: match file.state {
            ClusterState::Free => DeletedContent::Free,
            ClusterState::PartlyReused => DeletedContent::PartlyReused,
            ClusterState::Reused => DeletedContent::Reused,
            ClusterState::StartReused => DeletedContent::RecordReused,
            ClusterState::Unknown => DeletedContent::Unknown,
        },
        evidence: if file.is_guess {
            DeletedEvidence::Guessed
        } else {
            DeletedEvidence::Last
        },
    }));
    Ok(files)
}
