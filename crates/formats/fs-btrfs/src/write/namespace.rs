//! Creates, removes and moves files and directories.

use core::sync::atomic::Ordering;

use super::commit::Need;
use super::directory::Entry;
use super::extents::{FileId, INLINE_HEADER};
use super::file::BtrfsHandle;
use super::inode::{
    BtrfsAttributeChange, BtrfsCreate, MODE_DIRECTORY, MODE_FILE, MODE_LINK, check_links,
    entry_type, is_directory,
};
use super::layout::ITEM;
use super::path::{Target, root_of};
use super::state::{Change, View};
use super::{BtrfsWriter, check_writable};
use crate::io::{ReadAt, WriteAt};
use crate::item::INODE_ITEM_KEY;
use crate::item::raw::RawInodeItem;
use crate::{BtrfsError, BtrfsTimestamp, DiskKey, Result};
use zerocopy::{U32, U64};

/// The number of extents that one operation removes at most.
pub(super) const CUT_EXTENTS: usize = 1000;

/// What is left of a file after one of its names is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Removal {
    /// It has other names, or all of it is gone.
    Done,
    /// It has items that must go later.
    Orphan(FileId),
}

/// What an operation does after its first part.
type Rest = Option<BtrfsHandle>;

const fn inode_key(inode: u64) -> DiskKey {
    DiskKey::range_start(inode, INODE_ITEM_KEY)
}

impl Change<'_> {
    /// Gives a file a name, which the directory does not have.
    #[inline(never)]
    fn link(&mut self, target: &Target<'_>, file: FileId, mode: u32) -> Result<()> {
        let parent = target.parent;
        let kind = entry_type(mode);
        let index = self.add_entry(parent, target.name, inode_key(file.inode), kind)?;
        self.add_name(file, parent.inode, index, target.name)?;
        self.touch_root(parent.tree)
    }

    /// Takes a name from a file.
    #[inline(never)]
    fn unlink(&mut self, parent: FileId, name: &[u8], file: FileId) -> Result<()> {
        let index = self.remove_name(file, parent.inode, name)?;
        self.remove_entry(parent, name, index)?;
        self.touch_root(parent.tree)
    }

    /// Counts one name less. Without a name, the file goes, or it becomes an orphan if
    /// somebody uses it or if it is large.
    #[inline(never)]
    fn drop_link(&mut self, file: FileId, is_open: bool) -> Result<Removal> {
        let raw = self.view().inode(file)?;
        let count = if is_directory(&raw) {
            0
        } else {
            raw.link_count.get().saturating_sub(1)
        };
        if count == 0 && !is_open && self.cut_file(file, 0)? {
            self.remove_inode(file)?;
            return Ok(Removal::Done);
        }
        let time = self.time.to_raw();
        self.edit_inode(file, |raw| {
            raw.link_count = U32::new(count);
            raw.changed = time;
        })?;
        if count > 0 {
            return Ok(Removal::Done);
        }
        self.add_orphan(file)?;
        Ok(Removal::Orphan(file))
    }

    /// Removes the last extents of a file, down to the sector after `size`. Returns
    /// whether all of them are gone. If not, the file ends before the removed ones.
    pub(super) fn cut_file(&mut self, file: FileId, size: u64) -> Result<bool> {
        let start = self.geometry().sector_end(size)?;
        let (bytes, free) = self.drop_extents(file, start, u64::MAX, CUT_EXTENTS)?;
        let is_done = free <= start;
        self.edit_inode(file, |raw| {
            let new = if is_done { size } else { free };
            raw.size = U64::new(raw.size.get().min(new));
            raw.allocated_bytes = U64::new(raw.allocated_bytes.get().saturating_sub(bytes));
        })?;
        Ok(is_done)
    }

    /// Checks a directory that gets or loses a name.
    #[inline(never)]
    fn check_parent(&self, parent: FileId, adds: bool) -> Result<RawInodeItem> {
        check_writable(self.view(), parent)?;
        let raw = self.view().inode(parent)?;
        let refused = if adds {
            super::inode::flags::IMMUTABLE
        } else {
            super::inode::flags::IMMUTABLE | super::inode::flags::APPEND
        };
        if raw.flags.get() & refused != 0 {
            return Err(BtrfsError::ReadOnlyInode {
                reason: "it is immutable",
            });
        }
        if raw.link_count.get() == 0 {
            return Err(BtrfsError::NotFound);
        }
        Ok(raw)
    }

    /// Creates an inode with a name.
    #[inline(never)]
    fn create(
        &mut self,
        subvolume: u64,
        path: &[u8],
        create: &BtrfsCreate,
        kind: u32,
    ) -> Result<FileId> {
        let target = self.view().target(subvolume, path)?;
        if target.entry.is_some() {
            return Err(BtrfsError::AlreadyExists);
        }
        let parent = self.check_parent(target.parent, true)?;
        let file = self.add_inode(target.parent.tree, &parent, create, kind)?;
        self.link(&target, file, kind)?;
        Ok(file)
    }

    /// Gives a file a second name.
    #[inline(never)]
    fn link_path(&mut self, subvolume: u64, existing: &[u8], path: &[u8]) -> Result<()> {
        let file = self.view().find(subvolume, existing)?;
        let raw = self.view().inode(file)?;
        if is_directory(&raw) {
            return Err(BtrfsError::IsADirectory);
        }
        check_links(&raw)?;
        let target = self.view().target(subvolume, path)?;
        if target.entry.is_some() {
            return Err(BtrfsError::AlreadyExists);
        }
        if target.parent.tree != file.tree {
            return Err(BtrfsError::OtherSubvolume);
        }
        self.check_parent(target.parent, true)?;
        self.add_link(file, &raw)?;
        self.link(&target, file, raw.mode.get())
    }

    /// Does one step to free a file without a name. Returns whether it was the last one.
    #[inline(never)]
    fn free_step(&mut self, file: FileId) -> Result<bool> {
        let (links, size) = match self.view().inode(file) {
            Ok(raw) => (raw.link_count.get(), raw.size.get()),
            Err(BtrfsError::NotFound) => {
                self.remove_orphan(file)?;
                return Ok(true);
            }
            Err(error) => return Err(error),
        };
        // With a name, an old system wanted to cut the file, and did not finish that.
        let has_name = links > 0;
        let is_done = self.cut_file(file, if has_name { size } else { 0 })?;
        if is_done && has_name {
            self.remove_orphan(file)?;
        } else if is_done {
            self.remove_inode(file)?;
        }
        Ok(is_done)
    }

    #[inline(never)]
    fn remove_path(
        &mut self,
        subvolume: u64,
        path: &[u8],
        wants_directory: bool,
    ) -> Result<FileId> {
        let (target, file) = self.plan_removal(subvolume, path, wants_directory)?;
        self.unlink(target.parent, target.name, file)?;
        Ok(file)
    }

    #[inline(never)]
    fn plan_removal<'p>(
        &self,
        subvolume: u64,
        path: &'p [u8],
        wants_directory: bool,
    ) -> Result<(Target<'p>, FileId)> {
        let target = self.view().target(subvolume, path)?;
        let Entry { file, is_subvolume } = target.existing()?;
        if is_subvolume {
            return Err(BtrfsError::IsASubvolume);
        }
        let raw = self.view().inode(file)?;
        self.check_parent(target.parent, false)?;
        match (wants_directory, is_directory(&raw)) {
            (true, false) => return Err(BtrfsError::NotADirectory),
            (false, true) => return Err(BtrfsError::IsADirectory),
            _ => {}
        }
        if wants_directory && !self.view().is_empty_directory(file)? {
            return Err(BtrfsError::DirectoryNotEmpty);
        }
        check_links(&raw)?;
        Ok((target, file))
    }
}

/// A move of a file or directory.
struct Move<'p> {
    source: Target<'p>,
    target: Target<'p>,
    file: FileId,
    mode: u32,
}

impl Change<'_> {
    /// Moves a name. Returns the file that lost its name for that.
    #[inline(never)]
    fn rename(
        &mut self,
        subvolume: u64,
        from: &[u8],
        to: &[u8],
        replace: bool,
    ) -> Result<Option<FileId>> {
        let Some(moved) = plan_move(self, subvolume, from, to, replace)? else {
            return Ok(None);
        };
        let victim = moved.target.entry.map(|entry| entry.file);
        if let Some(victim) = victim {
            self.unlink(moved.target.parent, moved.target.name, victim)?;
        }
        self.unlink(moved.source.parent, moved.source.name, moved.file)?;
        self.link(&moved.target, moved.file, moved.mode)?;
        self.touch(moved.file, false)?;
        Ok(victim)
    }
}

/// Finds what a move changes. Returns `None` if there is nothing to do.
#[inline(never)]
fn plan_move<'p>(
    change: &Change<'_>,
    subvolume: u64,
    from: &'p [u8],
    to: &'p [u8],
    replace: bool,
) -> Result<Option<Move<'p>>> {
    let view: View<'_> = change.view();
    let source = view.target(subvolume, from)?;
    let target = view.target(subvolume, to)?;
    let Entry { file, is_subvolume } = source.existing()?;
    if is_subvolume {
        return Err(BtrfsError::IsASubvolume);
    }
    let raw = view.inode(file)?;
    if target.chain.contains(&file) {
        return Err(BtrfsError::MoveIntoItself);
    }
    let same_name = source.parent == target.parent && source.name == target.name;
    if same_name || replace && target.entry.is_some_and(|entry| entry.file == file) {
        return Ok(None);
    }
    if source.parent.tree != target.parent.tree {
        return Err(BtrfsError::OtherSubvolume);
    }
    if let Some(victim) = target.entry {
        if !replace {
            return Err(BtrfsError::AlreadyExists);
        }
        if victim.is_subvolume {
            return Err(BtrfsError::IsASubvolume);
        }
        let old = view.inode(victim.file)?;
        match (is_directory(&raw), is_directory(&old)) {
            (true, false) => return Err(BtrfsError::NotADirectory),
            (false, true) => return Err(BtrfsError::IsADirectory),
            (true, true) if !view.is_empty_directory(victim.file)? => {
                return Err(BtrfsError::DirectoryNotEmpty);
            }
            _ => {}
        }
        check_links(&old)?;
    }
    check_links(&raw)?;
    change.check_parent(source.parent, false)?;
    change.check_parent(target.parent, target.entry.is_none())?;
    Ok(Some(Move {
        source,
        target,
        file,
        mode: raw.mode.get(),
    }))
}

impl<R: ReadAt + WriteAt> BtrfsWriter<R> {
    /// Creates an empty file and opens it. `time` becomes all its times.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::AlreadyExists`] if the path exists,
    /// [`BtrfsError::NotFound`] if its directory does not exist,
    /// [`BtrfsError::DiskFull`] if the volume is full, and an error if the directory
    /// cannot be changed.
    pub fn create_file(
        &self,
        path: impl AsRef<[u8]>,
        create: &BtrfsCreate,
        time: BtrfsTimestamp,
    ) -> Result<BtrfsHandle> {
        self.create(path.as_ref(), create, MODE_FILE, time, |_, _| Ok(()))
    }

    /// Creates an empty directory. `time` becomes all its times.
    ///
    /// # Errors
    ///
    /// See [`create_file`](Self::create_file).
    pub fn create_directory(
        &self,
        path: impl AsRef<[u8]>,
        create: &BtrfsCreate,
        time: BtrfsTimestamp,
    ) -> Result<()> {
        self.create(path.as_ref(), create, MODE_DIRECTORY, time, |_, _| Ok(()))
            .map(drop)
    }

    /// Creates a symbolic link to `target`. The link has all permissions, as in Linux.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::InvalidName`] for an empty or long target. See also
    /// [`create_file`](Self::create_file).
    pub fn create_symlink(
        &self,
        path: impl AsRef<[u8]>,
        target: impl AsRef<[u8]>,
        create: &BtrfsCreate,
        time: BtrfsTimestamp,
    ) -> Result<()> {
        let target = target.as_ref();
        // Linux has at most 4095 bytes in a path, and the target must fit in a sector.
        let geometry = &self.volume.geometry;
        let most = (geometry.leaf_capacity() - ITEM - INLINE_HEADER)
            .min(geometry.sector_size - 1)
            .min(4095);
        if target.is_empty() || target.len() > most || target.contains(&0) {
            return Err(BtrfsError::InvalidName);
        }
        let create = BtrfsCreate {
            mode: 0o777,
            ..*create
        };
        let fill = |change: &mut Change<'_>, file| {
            change.add_inline(file, target)?;
            change.edit_inode(file, |raw| {
                let length = U64::new(target.len() as u64);
                raw.size = length;
                raw.allocated_bytes = length;
            })
        };
        self.create(path.as_ref(), &create, MODE_LINK, time, fill)
            .map(drop)
    }

    fn create(
        &self,
        path: &[u8],
        create: &BtrfsCreate,
        kind: u32,
        time: BtrfsTimestamp,
        fill: impl Fn(&mut Change<'_>, FileId) -> Result<()>,
    ) -> Result<BtrfsHandle> {
        let operation = |change: &mut Change<'_>| {
            let file = change.create(self.subvolume, path, create, kind)?;
            fill(change, file)?;
            // Without memory for the handle, there is no file.
            self.add_file(file)
        };
        self.run(time, Need::Space, operation, |_| {})
    }

    /// Gives the file at `existing` a second name.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::IsADirectory`] for a directory,
    /// [`BtrfsError::OtherSubvolume`] if the names are in two subvolumes, and
    /// [`BtrfsError::TooManyLinks`] if the file has the largest number of names. See
    /// also [`create_file`](Self::create_file).
    pub fn create_link(
        &self,
        existing: impl AsRef<[u8]>,
        path: impl AsRef<[u8]>,
        time: BtrfsTimestamp,
    ) -> Result<()> {
        let (existing, path) = (existing.as_ref(), path.as_ref());
        let link = |change: &mut Change<'_>| change.link_path(self.subvolume, existing, path);
        self.run(time, Need::Space, link, |()| {})
    }

    /// Changes the mode, the owner or the times of an open file or directory. `time`
    /// becomes the time of the attribute change.
    ///
    /// The writer does not change an access control list, which is an extended
    /// attribute.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::ReadOnlyInode`] for an immutable file, and an error if the
    /// handle belongs to another volume.
    pub fn set_attributes(
        &self,
        handle: &BtrfsHandle,
        attributes: &BtrfsAttributeChange,
        time: BtrfsTimestamp,
    ) -> Result<()> {
        let file = self.node(handle)?.file;
        let set = |change: &mut Change<'_>| {
            check_writable(change.view(), file)?;
            check_links(&change.view().inode(file)?)?;
            change.touch_root(file.tree)?;
            let changed = change.time.to_raw();
            change.edit_inode(file, |raw| {
                attributes.apply(raw);
                raw.changed = changed;
            })
        };
        self.run(time, Need::Space, set, |()| {})
    }

    /// Removes a name of a file or a symbolic link. Without another name, its space
    /// becomes free when its last handle is gone.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::IsADirectory`] for a directory, and an error if the file
    /// does not exist or if its directory cannot be changed.
    pub fn remove_file(&self, path: impl AsRef<[u8]>, time: BtrfsTimestamp) -> Result<()> {
        self.remove(path.as_ref(), false, time)
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::DirectoryNotEmpty`] if it has entries,
    /// [`BtrfsError::NotADirectory`] for a file, [`BtrfsError::IsASubvolume`] for the
    /// root of another subvolume, [`BtrfsError::InvalidName`] for the root directory,
    /// and an error if it does not exist or if its directory cannot be changed.
    pub fn remove_directory(&self, path: impl AsRef<[u8]>, time: BtrfsTimestamp) -> Result<()> {
        self.remove(path.as_ref(), true, time)
    }

    fn remove(&self, path: &[u8], is_directory: bool, time: BtrfsTimestamp) -> Result<()> {
        let rest = self.remove_name(path, is_directory, time)?;
        self.end_removal(rest, time)
    }

    #[inline(never)]
    fn remove_name(&self, path: &[u8], is_directory: bool, time: BtrfsTimestamp) -> Result<Rest> {
        let remove = |change: &mut Change<'_>| {
            let file = change.remove_path(self.subvolume, path, is_directory)?;
            self.drop_link(change, file)
        };
        self.run(time, Need::Release, remove, |rest| self.note_removal(rest))
    }

    /// Removes a link of a file. Returns a handle if the rest of the file must go later.
    #[inline(never)]
    fn drop_link(&self, change: &mut Change<'_>, file: FileId) -> Result<Rest> {
        match change.drop_link(file, self.is_open(file))? {
            Removal::Done => Ok(None),
            Removal::Orphan(file) => self.add_file(file).map(Some),
        }
    }

    /// Runs after a removal, before another operation.
    fn note_removal(&self, rest: &Rest) {
        if let Some(node) = rest.as_ref().and_then(|handle| self.node(handle).ok()) {
            node.mark_removed();
        }
    }

    /// Does the rest of a removal after its first operation.
    fn end_removal(&self, rest: Rest, time: BtrfsTimestamp) -> Result<()> {
        if let Some(handle) = rest {
            drop(handle);
            self.release_leftovers(time)?;
        }
        Ok(())
    }

    /// Frees the removed files that no handle uses.
    #[inline(never)]
    pub(super) fn release_leftovers(&self, time: BtrfsTimestamp) -> Result<()> {
        while let Some(file) = self.take_leftover() {
            let result = self.free_file(file, time);
            self.end_leftover(file, result.is_ok());
            result?;
        }
        Ok(())
    }

    /// Frees a file without a name.
    fn free_file(&self, file: FileId, time: BtrfsTimestamp) -> Result<()> {
        let free = || self.free_once(file, time);
        while !self.with_space(time, Need::Release, free)? {}
        Ok(())
    }

    /// Does one step to free a file. Returns whether it was the last one.
    #[inline(never)]
    fn free_once(&self, file: FileId, time: BtrfsTimestamp) -> Result<bool> {
        let free = |change: &mut Change<'_>| change.free_step(file);
        self.run_once(time, Need::Release, free, |_| {})
    }

    /// Frees parts of the removed files until a commit is necessary. Returns whether that
    /// made space.
    #[inline(never)]
    pub(super) fn shrink_leftovers(&self, time: BtrfsTimestamp) -> Result<bool> {
        let mut found = false;
        while !self.must_commit.load(Ordering::Relaxed)
            && let Some(file) = self.take_leftover()
        {
            let result = self.free_once(file, time);
            self.end_leftover(file, matches!(result, Ok(true)));
            match result {
                Ok(_) => found = true,
                Err(BtrfsError::DiskFull) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(found)
    }

    /// Moves a file or directory to another name.
    ///
    /// With `replace`, it takes the place of an existing file or an empty directory of
    /// the same kind. Two names of one file stay as they are, as in POSIX.
    ///
    /// # Errors
    ///
    /// Returns [`BtrfsError::AlreadyExists`] if `to` exists and `replace` is not set,
    /// [`BtrfsError::MoveIntoItself`] if a directory would be inside itself,
    /// [`BtrfsError::OtherSubvolume`] if the names are in two subvolumes,
    /// [`BtrfsError::DirectoryNotEmpty`], [`BtrfsError::IsADirectory`],
    /// [`BtrfsError::NotADirectory`] or [`BtrfsError::IsASubvolume`] if `to` cannot be
    /// replaced, and an error if `from` does not exist or if a directory cannot be
    /// changed.
    pub fn rename(
        &self,
        from: impl AsRef<[u8]>,
        to: impl AsRef<[u8]>,
        replace: bool,
        time: BtrfsTimestamp,
    ) -> Result<()> {
        let rest = self.move_name(from.as_ref(), to.as_ref(), replace, time)?;
        self.end_removal(rest, time)
    }

    #[inline(never)]
    fn move_name(
        &self,
        from: &[u8],
        to: &[u8],
        replace: bool,
        time: BtrfsTimestamp,
    ) -> Result<Rest> {
        let rename = |change: &mut Change<'_>| {
            let victim = change.rename(self.subvolume, from, to, replace)?;
            victim.map_or(Ok(None), |victim| self.drop_link(change, victim))
        };
        self.run(time, Need::Space, rename, |rest| self.note_removal(rest))
    }

    /// Finds the file of a path. It does not follow symbolic links.
    pub(super) fn find(&self, view: View<'_>, path: &[u8]) -> Result<FileId> {
        if path.iter().all(|&byte| byte == b'/') {
            return Ok(root_of(self.subvolume));
        }
        view.find(self.subvolume, path)
    }
}
