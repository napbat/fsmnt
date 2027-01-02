//! The entries of a directory, one after the other.

use core::ops::ControlFlow;

use crate::{FileKind, FsEntry, FsEntryFlags, FsMetadata};

/// A place between two entries of a directory.
///
/// An entry gives the position after it, and a program continues there. A filesystem
/// chooses the numbers. They do not have to grow, and they mean nothing to a program.
///
/// # What a position promises
///
/// Start a pass with [`START`](Self::START), and continue each call with the
/// [`next`](ListEntry::next) of an entry of the call before. Then an entry that the
/// directory has during the whole pass appears exactly one time, also if other entries
/// come or go between two calls, and also if the entry with this position is gone. An
/// entry that comes or goes during the pass appears one time or not at all. A rename takes
/// the old name away and adds the new one.
///
/// An older position of the same open directory stays valid, for `seekdir`. The same
/// promise holds from there, but only if the directory did not change since the position
/// was given.
///
/// Open the directory for each pass. A new start on the same open directory can end the
/// promise for the pass before it.
///
/// A position belongs to one open directory. Only with
/// [`VolumeFeatures::STABLE_POSITIONS`](crate::VolumeFeatures::STABLE_POSITIONS), it is
/// also valid for a later open, as NFS needs it.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ListPosition(u64);

impl ListPosition {
    /// The position before the first entry.
    pub const START: Self = Self(0);
    /// The last position that a filesystem can give. A program can use the
    /// numbers from here to `i64::MAX` for entries of its own, such as `.` and `..`.
    /// [`MountNamespace`](crate::MountNamespace) uses those before
    /// [`MAX_COMBINED`](Self::MAX_COMBINED).
    pub const MAX: Self = Self(0x7fff_ffff_fffe_ffff);
    /// The last position of a directory with entries from several filesystems.
    pub const MAX_COMBINED: Self = Self(0x7fff_ffff_ffff_ffef);

    /// Makes a position from a number. An operating system gives back numbers that a
    /// program chose, so a filesystem must accept each number without a panic. It can
    /// return [`FsError::InvalidArgument`](crate::FsError::InvalidArgument) for one
    /// that it never gave.
    #[must_use]
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// Returns the number, for an operating system. It fits an `i64`.
    #[must_use]
    pub const fn to_raw(self) -> u64 {
        self.0
    }
}

/// What a listing must tell about each entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ListDetail {
    /// Only what the directory itself has. This is `readdir`, and
    /// `FileNamesInformation` of Windows.
    Names,
    /// Also the metadata, which can need a read for each entry. This is `readdirplus`, and
    /// `FileBothDirectoryInformation` of Windows.
    Metadata,
}

/// How a listing ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "a listing that stopped has more entries"]
pub enum ListOutcome {
    /// The directory has no more entries.
    End,
    /// The visitor stopped it.
    Stopped,
}

/// An entry of a listing. It borrows its name only for the call of the visitor.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct ListEntry<'a> {
    /// The name in the directory. A listing has no `.` and no `..`.
    pub name: &'a str,
    /// Special properties of the entry.
    pub flags: FsEntryFlags,
    /// The identifier of the file, as in [`FsEntry::file_id`].
    pub file_id: Option<u64>,
    /// The type of the file, or `None` if only
    /// [`details`](crate::TargetFilesystem::details) tells it.
    pub kind: Option<FileKind>,
    /// The metadata. It is always there with [`ListDetail::Metadata`].
    pub metadata: Option<&'a FsMetadata>,
    /// The position after this entry.
    pub next: ListPosition,
}

impl<'a> ListEntry<'a> {
    /// Makes an entry with a name and the position after it. Nothing else is known.
    #[must_use]
    pub const fn new(name: &'a str, next: ListPosition) -> Self {
        Self {
            name,
            flags: FsEntryFlags::empty(),
            file_id: None,
            kind: None,
            metadata: None,
            next,
        }
    }

    pub(crate) fn from_entry(entry: &'a FsEntry, next: ListPosition) -> Self {
        Self {
            name: &entry.name,
            flags: entry.flags,
            file_id: entry.file_id,
            kind: FileKind::from_metadata(&entry.metadata),
            metadata: Some(&entry.metadata),
            next,
        }
    }

    /// Returns whether a mounted volume shows the entry. It hides the short name of a file
    /// that also has a long one in this directory, and the files of the filesystem itself.
    #[must_use]
    pub const fn is_visible(&self) -> bool {
        !self
            .flags
            .intersects(FsEntryFlags::SHORT_ALIAS.union(FsEntryFlags::SYSTEM_FILE))
    }
}

/// Gives entries that are in memory to `visit`, from a position on. The position of an
/// entry is its place in the list. This is how
/// [`list_open_directory`](crate::TargetFilesystem::list_open_directory) works for a
/// filesystem that reads only whole directories.
pub fn list_entries(
    entries: &[FsEntry],
    from: ListPosition,
    visit: &mut dyn FnMut(&ListEntry<'_>) -> ControlFlow<()>,
) -> ListOutcome {
    let start = usize::try_from(from.to_raw()).unwrap_or(usize::MAX);
    for (entry, next) in entries.iter().zip(1_u64..).skip(start) {
        let entry = ListEntry::from_entry(entry, ListPosition::from_raw(next));
        if visit(&entry).is_break() {
            return ListOutcome::Stopped;
        }
    }
    ListOutcome::End
}
