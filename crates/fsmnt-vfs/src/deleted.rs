//! Files that are deleted, but still described on the disk.

use alloc::string::String;
use chrono::{DateTime, Utc};

use crate::FsMetadata;

/// A deleted file or directory, from
/// [`TargetFilesystem::deleted_files`](crate::TargetFilesystem::deleted_files).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeletedFile {
    /// The number for
    /// [`TargetFilesystem::open_deleted`](crate::TargetFilesystem::open_deleted).
    pub id: u64,
    /// The path that the file had, with `/` between the names.
    pub path: String,
    /// Whether a directory above the file is gone or has another owner now.
    /// `path` then starts at the first directory that is known.
    pub is_orphan: bool,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// The length of the content, in bytes.
    pub size: u64,
    /// The time of the last change of the content.
    pub modified: Option<DateTime<Utc>>,
    /// What happened to the content.
    pub content: DeletedContent,
}

impl DeletedFile {
    /// Returns the metadata of the file, as an open file has it.
    #[must_use]
    pub fn metadata(&self) -> FsMetadata {
        FsMetadata {
            size: self.size,
            is_dir: self.is_dir,
            modified: self.modified,
            ..FsMetadata::default()
        }
    }
}

/// What happened to the content of a deleted file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeletedContent {
    /// No other file uses its space. The content is likely there.
    ///
    /// It is not certain. Another file could have had the space for some time,
    /// and an SSD can erase the space of a deleted file.
    Free,
    /// Other files use a part of its space.
    PartlyReused,
    /// Other files use all of its space.
    Reused,
    /// The filesystem does not tell where the content was.
    Unknown,
}
