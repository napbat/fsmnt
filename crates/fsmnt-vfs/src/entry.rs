//! What a filesystem tells about a file or a directory.

use alloc::string::String;
use chrono::{DateTime, Utc};

/// Metadata about a file or directory.
///
/// Timestamps are stored as `chrono::DateTime<Utc>` rather than
/// `std::time::SystemTime` because forensic filesystems (NTFS, FAT) can have
/// dates outside the Unix epoch range (e.g. NTFS dates back to 1601-01-01).
/// `DateTime<Utc>` also serializes cleanly for reports and exports.
///
/// If `is_dir` and `is_symlink` are `false`, the entry is implicitly a file.
#[expect(
    clippy::struct_excessive_bools,
    reason = "mirrors independent OS file attributes; not a state machine"
)]
#[derive(Debug, Clone, Default)]
pub struct FsMetadata {
    /// File size in bytes (0 for directories).
    pub size: u64,
    /// The bytes that the file or directory uses on the disk, or `None` if the
    /// filesystem does not tell, or only with more reads. It is what `du`
    /// counts.
    ///
    /// It differs from `size` for a compressed or sparse file, and because a
    /// disk has clusters. Each name of a file with hard links has the same
    /// value.
    pub allocated: Option<u64>,
    /// Whether the entry is a directory.
    pub is_dir: bool,
    /// Whether the entry is a symbolic link. A link to a directory on NTFS is
    /// also a directory.
    /// [`TargetFilesystem::read_link`](crate::TargetFilesystem::read_link) tells
    /// where it leads.
    pub is_symlink: bool,
    /// Creation timestamp, if the filesystem records one.
    pub created: Option<DateTime<Utc>>,
    /// Last-modification timestamp, if the filesystem records one.
    pub modified: Option<DateTime<Utc>>,
    /// Last-access timestamp, if the filesystem records one.
    pub accessed: Option<DateTime<Utc>>,
    /// Whether the entry is marked read-only.
    pub readonly: bool,
    /// Windows-only hidden attribute.
    pub hidden: bool,
    /// Windows-only system attribute.
    pub system: bool,
}

bitflags::bitflags! {
    /// Flags describing special properties of a directory entry.
    ///
    /// These are filesystem-agnostic — different backends set whichever
    /// flags apply.  Consumers can filter on them: e.g. a mount hides
    /// `SHORT_NAME` entries, while a forensic export keeps everything.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
    pub struct FsEntryFlags: u16 {
        /// DOS 8.3 short name (NTFS `Dos` namespace, FAT SFN).
        const SHORT_NAME       = 0x0001;
        /// NTFS alternate data stream (e.g. `file.txt:hidden:$DATA`).
        const ALTERNATE_STREAM = 0x0002;
        /// Another name of a file. In a [`FsTree`], the first name of the file
        /// does not have this flag, so its content counts one time. In a
        /// directory listing, a backend can set it on each name.
        const HARD_LINK        = 0x0004;
        /// Reparse point (symlink, junction, mount point).
        const REPARSE_POINT    = 0x0008;
        /// Deleted entry (FAT `0xE5`, NTFS with no `IN_USE` flag).
        const DELETED          = 0x0010;
        /// Volume label entry (FAT).
        const VOLUME_LABEL     = 0x0020;
        /// OS/filesystem metadata file (e.g. NTFS `$MFT`, `$Volume`).
        const SYSTEM_FILE      = 0x0040;
        /// The short name of a file that also has a long name in this directory. A listing
        /// of a whole directory can find that out later, but one that gives its entries
        /// one after the other must say it. Such an entry has `SHORT_NAME` too.
        const SHORT_ALIAS      = 0x0080;
    }
}

/// A directory entry returned by [`TargetFilesystem::read_dir`](crate::TargetFilesystem::read_dir).
///
/// The entry carries both the name/path information specific to the
/// directory listing *and* cached file metadata.  The metadata comes from
/// whatever the filesystem stores in its directory index (e.g. NTFS
/// `$FILE_NAME`, FAT directory entry).  It may be slightly stale compared to
/// the canonical metadata obtained via [`TargetFilesystem::metadata`](crate::TargetFilesystem::metadata), but
/// for a read-only mount that is acceptable and avoids an extra I/O per
/// entry.
#[derive(Debug, Clone)]
pub struct FsEntry {
    /// Entry name within its parent directory.
    pub name: String,
    /// Special properties of this entry.  Empty for normal files/dirs.
    pub flags: FsEntryFlags,
    /// Filesystem-level file identifier (NTFS file record number, ext4
    /// inode, FAT starting cluster, etc.).
    ///
    /// Used to correlate multiple entries that refer to the same file
    /// (e.g. a Win32 long name and a DOS 8.3 short name).
    /// `None` if the filesystem doesn't expose this.
    pub file_id: Option<u64>,
    /// Cached metadata from the directory index.
    pub metadata: FsMetadata,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fs_metadata_default_is_file() {
        let meta = FsMetadata::default();
        assert!(!meta.is_dir);
        assert_eq!(meta.size, 0);
        assert!(!meta.readonly);
        assert!(!meta.hidden);
        assert!(!meta.system);
    }
}
