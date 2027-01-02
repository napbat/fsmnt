//! Listings of a directory, in parts.

use std::ops::ControlFlow;
use std::sync::Arc;

use fsmnt_vfs::{
    DetailMask, FileRef, FsDetails, FsError, FsMetadata, FsResult, ListDetail, ListEntry,
    ListOutcome, ListPosition, OpenedDirectory, OpenedTarget, VolumeFeatures,
};
use fuser::{FileAttr, FileType, INodeNo};

use super::attributes::{Found, file_type};
use super::{Volume, unknown_inode};

/// The kernel gets each position of the filesystem plus two. The numbers before that are
/// the positions after `.` and after `..`.
const AFTER_DOT: u64 = 1;
const AFTER_DOTS: u64 = 2;

/// The entries whose attributes this reads at a time. An answer has room for about 25 to
/// 100, and it takes one for each that does not fit.
const BATCH: usize = 32;

/// An open directory.
pub(super) struct Listing {
    directory: Arc<OpenedDirectory>,
    /// Whether a pass started. The next one opens the directory again.
    is_started: bool,
}

/// An entry of a directory.
pub(in crate::fuse) struct Listed<'a> {
    pub(in crate::fuse) name: &'a str,
    pub(in crate::fuse) ino: u64,
    pub(in crate::fuse) kind: FileType,
    /// The offset after this entry.
    pub(in crate::fuse) next: u64,
}

/// An entry with its attributes. The kernel keeps a reference to its number.
pub(in crate::fuse) struct Described<'a> {
    pub(in crate::fuse) name: &'a str,
    pub(in crate::fuse) attr: FileAttr,
    /// Whether the kernel can use the attributes later. It asks again for a damaged file,
    /// and a program then gets the error.
    pub(in crate::fuse) is_valid: bool,
    pub(in crate::fuse) next: u64,
}

impl Volume {
    /// Open a directory and return the handle of its listing.
    pub(in crate::fuse) fn open_directory(&self, ino: u64) -> FsResult<u64> {
        let directory = self.opened_directory(ino)?;
        let mut state = self.state();
        let handle = state.next_listing;
        state.next_listing += 1;
        state.listings.insert(
            handle,
            Listing {
                directory,
                is_started: false,
            },
        );
        Ok(handle)
    }

    fn opened_directory(&self, ino: u64) -> FsResult<Arc<OpenedDirectory>> {
        let (_name, path) = self.share(ino)?;
        let directory = self.fs.open(&path).and_then(OpenedTarget::into_directory)?;
        Ok(Arc::new(directory))
    }

    pub(in crate::fuse) fn release_directory(&self, handle: u64) {
        let listing = self.state().listings.remove(&handle);
        drop(listing);
    }

    /// Return the directory of a handle. Offset zero starts a new pass, and then the
    /// directory is the one of now, as `rewinddir` expects.
    fn directory(&self, ino: u64, handle: u64, offset: u64) -> FsResult<Arc<OpenedDirectory>> {
        let (directory, was_started) = {
            let mut state = self.state();
            let listing = state.listings.get_mut(&handle);
            let listing = listing.ok_or_else(|| unknown_inode(ino))?;
            let was_started = std::mem::replace(&mut listing.is_started, true);
            (Arc::clone(&listing.directory), was_started)
        };
        if offset != 0 || !was_started {
            return Ok(directory);
        }
        let new = match self.opened_directory(ino) {
            Ok(new) => new,
            // The directory was removed, and the handle still works.
            Err(FsError::NotFound(_)) => return Ok(directory),
            Err(error) => return Err(error),
        };
        if let Some(listing) = self.state().listings.get_mut(&handle) {
            listing.directory = Arc::clone(&new);
        }
        Ok(new)
    }

    /// Give `.` and `..` to `add` if `offset` is before them, until it returns `false`.
    /// Returns where the entries of the filesystem go on.
    fn list_dots(
        &self,
        ino: u64,
        offset: u64,
        mut add: impl FnMut(Listed<'_>) -> bool,
    ) -> Option<ListPosition> {
        let parent = self.state().inodes.parent(ino);
        for (name, ino, next) in [(".", ino, AFTER_DOT), ("..", parent, AFTER_DOTS)] {
            let entry = Listed {
                name,
                ino,
                kind: FileType::Directory,
                next,
            };
            if offset < next && !add(entry) {
                return None;
            }
        }
        let position = offset.saturating_sub(AFTER_DOTS);
        Some(ListPosition::from_raw(position))
    }

    /// Give the entries from `offset` on to `add`, until it returns `false`. It then did not
    /// take the entry.
    pub(in crate::fuse) fn list(
        &self,
        ino: u64,
        handle: u64,
        offset: u64,
        mut add: impl FnMut(Listed<'_>) -> bool,
    ) -> FsResult<()> {
        let directory = self.directory(ino, handle, offset)?;
        let Some(from) = self.list_dots(ino, offset, &mut add) else {
            return Ok(());
        };
        let mut is_empty = offset >= AFTER_DOTS;
        let result =
            self.fs
                .list_open_directory(&directory, from, ListDetail::Names, &mut |entry| {
                    if !entry.is_visible() {
                        return ControlFlow::Continue(());
                    }
                    let kind = self.listed_kind(&directory, entry);
                    let id = entry.file_id.filter(|_| self.has_unique_ids());
                    let number = self.state().inodes.listed(ino, entry.name, id);
                    let is_taken = add(Listed {
                        name: entry.name,
                        // The kernel still has a directory without a name.
                        ino: number.unwrap_or(ino),
                        kind,
                        next: entry.next.to_raw() + AFTER_DOTS,
                    });
                    is_empty &= !is_taken;
                    if is_taken {
                        ControlFlow::Continue(())
                    } else {
                        ControlFlow::Break(())
                    }
                });
        match result {
            // The program gets the entries first, and the error with its next request.
            Err(error) if is_empty => Err(error),
            _ => Ok(()),
        }
    }

    fn listed_kind(&self, directory: &OpenedDirectory, entry: &ListEntry<'_>) -> FileType {
        let kind = entry.kind.or_else(|| {
            if self.info.has(VolumeFeatures::SPECIAL_FILES) != Some(true) {
                return None;
            }
            let path = match directory.path() {
                "" => entry.name.to_string(),
                parent => format!("{parent}/{}", entry.name),
            };
            let details = self.fs.details(FileRef::Path(&path), DetailMask::KIND);
            details.ok()?.kind.known()
        });
        kind.map_or(FileType::RegularFile, file_type)
    }

    /// Do the same as [`list`](Self::list) with the attributes of each entry. For each entry
    /// that `add` takes, the kernel has a reference as after a [`lookup`](Self::lookup).
    pub(in crate::fuse) fn list_described(
        &self,
        ino: u64,
        handle: u64,
        offset: u64,
        mut add: impl FnMut(Described<'_>) -> bool,
    ) -> FsResult<()> {
        let directory = self.directory(ino, handle, offset)?;
        // The kernel uses only the numbers of `.` and `..`.
        let dots = self.damaged(ino);
        let from = self.list_dots(ino, offset, |entry| {
            add(Described {
                name: entry.name,
                attr: FileAttr {
                    ino: INodeNo(entry.ino),
                    kind: entry.kind,
                    ..dots
                },
                is_valid: false,
                next: entry.next,
            })
        });
        let Some(mut from) = from else {
            return Ok(());
        };
        let mut is_empty = offset >= AFTER_DOTS;
        loop {
            let mut batch = Vec::with_capacity(BATCH);
            let outcome =
                self.fs
                    .list_open_directory(&directory, from, ListDetail::Names, &mut |entry| {
                        if batch.len() == BATCH {
                            return ControlFlow::Break(());
                        }
                        from = entry.next;
                        if entry.is_visible() {
                            batch.push((entry.name.to_string(), entry.next));
                        }
                        ControlFlow::Continue(())
                    });
            // A lookup waits for its name, so it cannot run during the listing.
            for (name, next) in batch {
                let (attr, is_valid) = match self.lookup(ino, &name) {
                    Ok(attr) => (attr, true),
                    // Another program removed it in between.
                    Err(FsError::NotFound(_)) => continue,
                    Err(_) => (self.remember_damaged(ino, &name), false),
                };
                let is_taken = add(Described {
                    name: &name,
                    attr,
                    is_valid,
                    next: next.to_raw() + AFTER_DOTS,
                });
                if !is_taken {
                    self.forget(attr.ino.0, 1);
                    return Ok(());
                }
                is_empty = false;
            }
            match outcome {
                Err(error) if is_empty => return Err(error),
                Ok(ListOutcome::Stopped) => {}
                _ => return Ok(()),
            }
        }
    }

    /// Return the attributes of an entry that the filesystem cannot describe. The name is
    /// still there.
    fn damaged(&self, ino: u64) -> FileAttr {
        let found = Found {
            metadata: FsMetadata::default(),
            details: FsDetails::default(),
        };
        self.file_attr(&self.state(), ino, &found)
    }

    fn remember_damaged(&self, parent: u64, name: &str) -> FileAttr {
        let number = {
            let mut state = self.state();
            let number = state.inodes.listed(parent, name, None);
            number.inspect(|ino| state.inodes.remember(*ino))
        };
        self.damaged(number.unwrap_or(parent))
    }
}
