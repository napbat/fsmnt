//! Changes to the tree: create, remove and move files and directories.

use fsmnt_parser_core::iter::FsTryIterator;

use super::ExtWriter;
use super::change::Change;
use super::directory::entry_type;
use super::file::ExtHandle;
use super::inode::{
    ACCESSED, CHANGED, CREATED, MODIFIED, TYPE_DIRECTORY, TYPE_MASK, TYPE_REGULAR, TYPE_SYMLINK,
    set_owner, set_size, set_time,
};
use super::metadata::{Metadata, View};
use super::path::{self, Target};
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::inode::{ExtDeviceId, ExtInode, InodeFlags};
use crate::io::{Read, Seek, Write};
use crate::orphan::release_inodes;
use crate::time::ExtTimestamp;

/// The space for the target of a symbolic link in the inode, with one zero.
const SHORT_TARGET: usize = 60;

/// The attributes of a new file, directory or symbolic link.
///
/// As in Linux, a default access control list of the directory limits the mode and
/// goes to the new file. If the directory has the set-group-ID bit, the file gets its
/// group.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExtCreate {
    /// The permission bits. The file type bits have no effect.
    pub mode: u16,
    /// The user that owns the file.
    pub uid: u32,
    /// The group that owns the file.
    pub gid: u32,
    /// The time of the last access. `None` is the time of the operation.
    pub accessed: Option<ExtTimestamp>,
    /// The time of the last content change. `None` is the time of the operation.
    pub modified: Option<ExtTimestamp>,
    /// The creation time. `None` is the time of the operation.
    pub created: Option<ExtTimestamp>,
}

/// A file without data of its own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtSpecialFile {
    /// A named pipe.
    Pipe,
    /// A socket.
    Socket,
    /// A device that gives characters.
    CharDevice(ExtDeviceId),
    /// A device that gives blocks.
    BlockDevice(ExtDeviceId),
}

impl ExtSpecialFile {
    /// The type bits of the mode, and the start of the block map, which has the
    /// number of the device (`ext4_iget`).
    fn parts(self) -> Result<(u16, [u32; 2])> {
        let (kind, device) = match self {
            Self::Pipe => (0x1000, None),
            Self::Socket => (0xC000, None),
            Self::CharDevice(device) => (0x2000, Some(device)),
            Self::BlockDevice(device) => (0x6000, Some(device)),
        };
        let map = match device {
            None => [0, 0],
            Some(ExtDeviceId { major, minor }) if major < 256 && minor < 256 => {
                [major << 8 | minor, 0]
            }
            Some(ExtDeviceId { major, minor }) if major < 1 << 12 && minor < 1 << 20 => {
                [0, minor & 0xFF | major << 8 | (minor & !0xFF) << 12]
            }
            Some(_) => return Err(ExtError::InvalidDevice),
        };
        Ok((kind, map))
    }
}

/// The attributes that [`ExtWriter::set_attributes`] changes. `None` keeps the
/// value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExtAttributeChange {
    /// New permission bits. The file type bits have no effect.
    pub mode: Option<u16>,
    /// New user that owns the file.
    pub uid: Option<u32>,
    /// New group that owns the file.
    pub gid: Option<u32>,
    /// New time of the last access.
    pub accessed: Option<ExtTimestamp>,
    /// New time of the last content change.
    pub modified: Option<ExtTimestamp>,
    /// New creation time. An inode of 128 bytes has none.
    pub created: Option<ExtTimestamp>,
}

/// What is left of an inode after one of its names is gone, with a handle if a
/// part of it is left without a name.
type Rest = (Removal, Option<ExtHandle>);

impl ExtWriter {
    /// Creates an inode and its name. `fill` writes its content.
    fn create<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &[u8],
        (kind, create): (u16, &ExtCreate),
        time: ExtTimestamp,
        fill: impl Fn(&mut Change<'_>, &mut View<'_, '_, T>, u32, u32) -> Result<()>,
    ) -> Result<ExtHandle> {
        let create = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
            let target = new_name(&self.ext, view, path)?;
            let parent = target.parent();
            let number = change.new_inode(view, parent, kind, create)?;
            // Nothing can fail after the change.
            let handle = self.add_file(number)?;
            fill(change, view, number, parent)?;
            change.mutator.barrier()?;
            change.add_entry(view, parent, target.name, (number, entry_type(kind)))?;
            if kind == TYPE_DIRECTORY {
                change.add_link(view, parent)?;
            }
            change.touch(view, parent, true)?;
            Ok(handle)
        };
        self.run(fs, time, create, |_, _| {})
    }

    /// Creates an empty file, and opens it.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::AlreadyExists`] if the name exists,
    /// [`ExtError::NotFound`] if the parent does not exist,
    /// [`ExtError::InvalidName`] for a name that ext cannot store,
    /// [`ExtError::ReadOnlyInode`] for a directory with encrypted or folded
    /// names, and an error if the volume is full or if a write fails.
    pub fn create_file<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: impl AsRef<[u8]>,
        create: &ExtCreate,
        time: ExtTimestamp,
    ) -> Result<ExtHandle> {
        let fill = |_: &mut Change<'_>, _: &mut View<'_, '_, T>, _, _| Ok(());
        self.create(fs, path.as_ref(), (TYPE_REGULAR, create), time, fill)
    }

    /// Creates a directory, and opens it.
    ///
    /// # Errors
    ///
    /// See [`create_file`](Self::create_file).
    pub fn create_directory<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: impl AsRef<[u8]>,
        create: &ExtCreate,
        time: ExtTimestamp,
    ) -> Result<ExtHandle> {
        let fill = |change: &mut Change<'_>, view: &mut View<'_, '_, T>, number, parent| {
            change.fill_directory(view, number, parent)
        };
        self.create(fs, path.as_ref(), (TYPE_DIRECTORY, create), time, fill)
    }

    /// Creates a symbolic link to `target`, and opens it. The mode is always
    /// `0o777`, as in Linux.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::InvalidName`] if the target is empty, has a zero
    /// byte, or does not fit in a block. See also
    /// [`create_file`](Self::create_file).
    pub fn create_symlink<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: impl AsRef<[u8]>,
        target: impl AsRef<[u8]>,
        create: &ExtCreate,
        time: ExtTimestamp,
    ) -> Result<ExtHandle> {
        /// `PATH_MAX` of Linux, which counts the zero at the end.
        const MAX_TARGET: usize = 4096;

        let target = target.as_ref();
        let most = MAX_TARGET.min(self.ext.block_size() as usize);
        if target.is_empty() || target.len() >= most || target.contains(&0) {
            return Err(ExtError::InvalidName);
        }
        let create = ExtCreate {
            mode: 0o777,
            ..*create
        };
        let fill = |change: &mut Change<'_>, view: &mut View<'_, '_, T>, number, _| {
            change.fill_symlink(view, number, target)
        };
        self.create(fs, path.as_ref(), (TYPE_SYMLINK, &create), time, fill)
    }

    /// Creates a pipe, a socket or a device, and opens it.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::InvalidDevice`] for a major number from 4096 or a minor
    /// number from 2^20. See also [`create_file`](Self::create_file).
    pub fn create_special<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: impl AsRef<[u8]>,
        special: ExtSpecialFile,
        create: &ExtCreate,
        time: ExtTimestamp,
    ) -> Result<ExtHandle> {
        let (kind, [old, new]) = special.parts()?;
        let fill = |change: &mut Change<'_>, view: &mut View<'_, '_, T>, number, _| {
            change.edit_inode(view, number, |bytes| {
                bytes[0x28..0x2C].copy_from_slice(&old.to_le_bytes());
                bytes[0x2C..0x30].copy_from_slice(&new.to_le_bytes());
            })
        };
        self.create(fs, path.as_ref(), (kind, create), time, fill)
    }

    /// Gives an open file or symbolic link another name.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::IsADirectory`] for a directory,
    /// [`ExtError::NotFound`] if no name leads to the file any more, and
    /// [`ExtError::TooManyLinks`] if the file has the largest number of names.
    /// See also [`create_file`](Self::create_file).
    pub fn create_link<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        file: &ExtHandle,
        path: impl AsRef<[u8]>,
        time: ExtTimestamp,
    ) -> Result<()> {
        let (number, path) = (self.node(file)?.inode, path.as_ref());
        let link = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
            let inode = self.ext.inode(view, number)?;
            if inode.links_count() == 0 {
                return Err(ExtError::NotFound);
            }
            if inode.is_directory() {
                return Err(ExtError::IsADirectory { inode: number });
            }
            check_links(&inode)?;
            let target = new_name(&self.ext, view, path)?;
            let parent = target.parent();
            change.add_link(view, number)?;
            change.touch(view, number, false)?;
            change.mutator.barrier()?;
            let entry = (number, entry_type(inode.mode()));
            change.add_entry(view, parent, target.name, entry)?;
            change.touch(view, parent, true)
        };
        self.run(fs, time, link, |(), _| {})
    }

    /// Changes the mode, the owner or the times of an open file or directory. An
    /// access control list gets the new mode too, as in Linux.
    /// `time` becomes the time of the attribute change.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::ReadOnlyInode`] for an immutable file, and an error if
    /// the handle belongs to another volume or if a write fails.
    pub fn set_attributes<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &ExtHandle,
        attributes: &ExtAttributeChange,
        time: ExtTimestamp,
    ) -> Result<()> {
        let number = self.node(handle)?.inode;
        let set = |change: &mut Change<'_>, view: &mut View<'_, '_, T>| {
            let inode = self.ext.inode(view, number)?;
            check_links(&inode)?;
            if let Some(mode) = attributes.mode {
                let mode = inode.mode() & TYPE_MASK | mode & !TYPE_MASK;
                change.change_mode(view, number, mode)?;
            }
            change.edit_inode(view, number, |bytes| {
                set_owner(bytes, attributes.uid, attributes.gid);
                for (field, time) in [
                    (ACCESSED, attributes.accessed),
                    (MODIFIED, attributes.modified),
                    (CREATED, attributes.created),
                    (CHANGED, Some(time)),
                ] {
                    if let Some(time) = time {
                        set_time(bytes, field, time);
                    }
                }
            })
        };
        self.run(fs, time, set, |(), _| {})
    }

    /// Removes a name of a file or a symbolic link. Without another name, its
    /// blocks become free when its last handle is gone.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::IsADirectory`] for a directory, and an error if the
    /// file does not exist or if a write fails.
    pub fn remove_file<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: impl AsRef<[u8]>,
        time: ExtTimestamp,
    ) -> Result<()> {
        self.remove(fs, path.as_ref(), false, time)
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::DirectoryNotEmpty`] if it has entries,
    /// [`ExtError::NotADirectory`] for a file, [`ExtError::InvalidName`] for the
    /// root directory, and an error if it does not exist or if a write fails.
    pub fn remove_directory<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: impl AsRef<[u8]>,
        time: ExtTimestamp,
    ) -> Result<()> {
        self.remove(fs, path.as_ref(), true, time)
    }

    fn remove<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &[u8],
        is_directory: bool,
        time: ExtTimestamp,
    ) -> Result<()> {
        let remove = |change: &mut Change<'_>, view: &mut View<'_, '_, T>, limit| {
            let target = path::target(&self.ext, view, path)?;
            let (parent, number) = (target.parent(), target.existing()?);
            let inode = self.ext.inode(view, number)?;
            if is_directory {
                check_empty(&self.ext, view, number)?;
            } else if inode.is_directory() {
                return Err(ExtError::IsADirectory { inode: number });
            }
            check_directory(&self.ext, view, parent, false)?;
            check_links(&inode)?;
            change.remove_entry(view, parent, target.name)?;
            change.touch(view, parent, true)?;
            if is_directory {
                change.remove_directory_link(view, parent)?;
            }
            change.mutator.barrier()?;
            self.drop_link(change, view, number, limit)
        };
        let rest = self.run_with_limit(fs, time, remove, |rest, _| self.note_removal(rest))?;
        self.end_removal(fs, rest, time)
    }

    /// Removes a link of an inode, and frees the inode if it was the last one and
    /// if it has no handle.
    fn drop_link<T: Read + Seek>(
        &self,
        change: &mut Change<'_>,
        view: &mut View<'_, '_, T>,
        number: u32,
        limit: u32,
    ) -> Result<Rest> {
        let removal = change.drop_link(view, number, self.is_open(number), limit)?;
        let handle = match removal {
            Removal::Linked | Removal::Freed => None,
            Removal::Orphan => Some(self.add_file(number)?),
        };
        Ok((removal, handle))
    }

    /// Runs after a removal, before another operation.
    fn note_removal(&self, (_, handle): &Rest) {
        if let Some(node) = handle.as_ref().and_then(|handle| self.node(handle).ok()) {
            node.mark_removed();
        }
    }

    /// Does the rest of a removal after its first transaction.
    fn end_removal<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        rest: Rest,
        time: ExtTimestamp,
    ) -> Result<()> {
        if let (_, Some(handle)) = rest {
            drop(handle);
            self.release_leftovers(fs, time)?;
        }
        Ok(())
    }

    /// Frees the removed files that no handle uses. Returns whether there was
    /// one.
    pub(super) fn release_leftovers<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        time: ExtTimestamp,
    ) -> Result<bool> {
        let mut found = false;
        while let Some(number) = self.take_leftover() {
            self.free_leftover(fs, number, time)?;
            found = true;
        }
        Ok(found)
    }

    /// Frees a removed file that this thread has claimed.
    pub(super) fn free_leftover<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        number: u32,
        time: ExtTimestamp,
    ) -> Result<()> {
        self.free_inode(fs, number, time, None)
            .inspect_err(|_| self.release_claim(number))
    }

    /// Frees an inode without a name and its blocks. `slot` is its place in the
    /// orphan file: the block of the volume, and the index.
    pub(super) fn free_inode<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        number: u32,
        time: ExtTimestamp,
        slot: Option<(u64, u32)>,
    ) -> Result<()> {
        let free = |change: &mut Change<'_>, view: &mut View<'_, '_, T>, limit| {
            if !change.free_inode(view, number, limit)? {
                return Ok(false);
            }
            if let Some(slot) = slot {
                change.clear_orphan_slot(view, slot)?;
            }
            Ok(true)
        };
        let note = |is_free: &bool, _: &mut Metadata| {
            if *is_free {
                self.mark_freed(number);
            }
        };
        while !self.run_with_limit(fs, time, free, note)? {}
        Ok(())
    }

    /// Moves a file or directory to another name.
    ///
    /// With `replace`, it takes the place of an existing file or an empty
    /// directory of the same kind. Two names of one file stay as they are, as in
    /// POSIX.
    ///
    /// # Errors
    ///
    /// Returns [`ExtError::AlreadyExists`] if `to` exists and `replace` is not
    /// set, [`ExtError::MoveIntoItself`] if a directory would be inside itself,
    /// [`ExtError::DirectoryNotEmpty`], [`ExtError::IsADirectory`] or
    /// [`ExtError::NotADirectory`] if `to` cannot be replaced, and an error if
    /// `from` does not exist or if a write fails.
    pub fn rename<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        from: impl AsRef<[u8]>,
        to: impl AsRef<[u8]>,
        replace: bool,
        time: ExtTimestamp,
    ) -> Result<()> {
        let (from, to) = (from.as_ref(), to.as_ref());
        let rename = |change: &mut Change<'_>, view: &mut View<'_, '_, T>, limit| {
            let Some(paths) = self.check_rename(view, from, to, replace)? else {
                return Ok((Removal::Linked, None));
            };
            change.rename(view, &paths)?;
            match paths.target.inode {
                Some(victim) => self.drop_link(change, view, victim, limit),
                None => Ok((Removal::Linked, None)),
            }
        };
        loop {
            match self.run_with_limit(fs, time, rename, |rest, _| self.note_removal(rest)) {
                Err(ExtError::DiskFull) if self.release_leftovers(fs, time)? => {}
                result => return self.end_removal(fs, result?, time),
            }
        }
    }

    /// Finds what a move changes. Returns `None` if there is nothing to do.
    fn check_rename<'p, T: Read + Seek>(
        &self,
        view: &mut View<'_, '_, T>,
        from: &'p [u8],
        to: &'p [u8],
        replace: bool,
    ) -> Result<Option<Move<'p>>> {
        let ext = &self.ext;
        let source = path::target(ext, view, from)?;
        let target = path::target(ext, view, to)?;
        let number = source.existing()?;
        let inode = ext.inode(view, number)?;
        let is_directory = inode.is_directory();
        if is_directory && target.chain.contains(&number) {
            return Err(ExtError::MoveIntoItself);
        }
        let same_name = source.parent() == target.parent() && source.name == target.name;
        if same_name || replace && target.inode == Some(number) {
            return Ok(None);
        }
        if let Some(victim) = target.inode {
            if !replace {
                return Err(ExtError::AlreadyExists);
            }
            let victim = ext.inode(view, victim)?;
            if is_directory {
                check_empty(ext, view, victim.inode_number())?;
            } else if victim.is_directory() {
                return Err(ExtError::IsADirectory {
                    inode: victim.inode_number(),
                });
            }
            check_links(&victim)?;
        }
        check_links(&inode)?;
        check_directory(ext, view, source.parent(), false)?;
        check_directory(ext, view, target.parent(), target.inode.is_none())?;
        Ok(Some(Move {
            source,
            target,
            number,
            file_type: entry_type(inode.mode()),
            is_directory,
        }))
    }
}

/// Checks that the entries of a directory can change. `adds` means that it only
/// gets a new one.
fn check_directory<T: Read + Seek>(ext: &Ext, fs: &mut T, number: u32, adds: bool) -> Result<()> {
    let flags = ext.inode(fs, number)?.flags();
    let refuse = |reason| {
        Err(ExtError::ReadOnlyInode {
            inode: number,
            reason,
        })
    };
    if flags.contains(InodeFlags::ENCRYPT_FL) {
        return refuse("its names are encrypted");
    }
    if flags.contains(InodeFlags::CASEFOLD_FL) {
        return refuse("its names do not depend on the case");
    }
    if flags.contains(InodeFlags::IMMUTABLE_FL) || flags.contains(InodeFlags::APPEND_FL) && !adds {
        return refuse("it is immutable");
    }
    Ok(())
}

/// Checks that the links of an inode can change.
pub(super) fn check_links(inode: &ExtInode<'_>) -> Result<()> {
    if inode
        .flags()
        .intersects(InodeFlags::IMMUTABLE_FL | InodeFlags::APPEND_FL)
    {
        return Err(ExtError::ReadOnlyInode {
            inode: inode.inode_number(),
            reason: "it is immutable",
        });
    }
    Ok(())
}

fn check_empty<T: Read + Seek>(ext: &Ext, fs: &mut T, number: u32) -> Result<()> {
    if !ext.inode(fs, number)?.is_directory() {
        return Err(ExtError::NotADirectory { inode: number });
    }
    let mut entries = ext.directory_at(number).raw_entries(fs)?;
    if entries.try_next(fs)?.is_some() {
        return Err(ExtError::DirectoryNotEmpty);
    }
    Ok(())
}

/// Finds the place for a new name.
fn new_name<'p, T: Read + Seek>(ext: &Ext, fs: &mut T, path: &'p [u8]) -> Result<Target<'p>> {
    let target = path::target(ext, fs, path)?;
    if target.inode.is_some() {
        return Err(ExtError::AlreadyExists);
    }
    check_directory(ext, fs, target.parent(), true)?;
    Ok(target)
}

/// A move of a file or directory.
struct Move<'p> {
    source: Target<'p>,
    target: Target<'p>,
    number: u32,
    file_type: u8,
    is_directory: bool,
}

/// What is left of an inode after one of its names is gone.
#[derive(Clone, Copy)]
enum Removal {
    /// It has other names.
    Linked,
    /// Its blocks are free.
    Freed,
    /// It has blocks that must become free later.
    Orphan,
}

impl Change<'_> {
    fn fill_symlink<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        target: &[u8],
    ) -> Result<()> {
        if target.len() < SHORT_TARGET {
            return self.edit_inode(fs, number, |bytes| {
                bytes[0x28..0x28 + target.len()].copy_from_slice(target);
                set_size(bytes, target.len() as u64);
            });
        }
        let ext = self.ext;
        self.edit_inode(fs, number, |bytes| {
            super::inode::set_empty_map(ext, bytes);
            set_size(bytes, target.len() as u64);
        })?;
        let block =
            self.count_blocks(fs, number, |change, fs| change.add_first_block(fs, number))?;
        self.put_data(block, target)
    }

    /// Removes a link of an inode, and frees the inode if it was the last one.
    fn drop_link<T: Read + Seek>(
        &mut self,
        fs: &mut T,
        number: u32,
        is_open: bool,
        limit: u32,
    ) -> Result<Removal> {
        let inode = self.inode(fs, number)?;
        let links = if inode.is_directory() {
            0
        } else {
            inode.links_count().saturating_sub(1)
        };
        self.set_links(fs, number, links)?;
        self.touch(fs, number, false)?;
        if links > 0 {
            return Ok(Removal::Linked);
        }
        if is_open || !self.free_inode(fs, number, limit)? {
            self.add_orphan(fs, number)?;
            return Ok(Removal::Orphan);
        }
        Ok(Removal::Freed)
    }

    /// Frees the last blocks of an inode without a name. Returns whether all
    /// of it is free.
    fn free_inode<T: Read + Seek>(&mut self, fs: &mut T, number: u32, limit: u32) -> Result<bool> {
        if self.inode(fs, number)?.maps_blocks() && self.cut(fs, number, 0, limit)? {
            return Ok(false);
        }
        self.remove_orphan(fs, number)?;
        // The field has only 32 bits, and zero means that the inode is in use.
        let time = u32::try_from(self.time.seconds).unwrap_or(u32::MAX).max(1);
        release_inodes(self.ext, fs, &mut self.mutator, &[number], time)?;
        Ok(true)
    }

    /// Moves a name. A replaced inode keeps its link.
    fn rename<T: Read + Seek>(&mut self, fs: &mut T, moved: &Move<'_>) -> Result<()> {
        let Move {
            source,
            target,
            number,
            ..
        } = moved;
        let number = *number;
        let (old_parent, new_parent) = (source.parent(), target.parent());
        let entry = (number, moved.file_type);
        // For a short time, two names lead to the file.
        let counts_both = !self.has_journal() && !moved.is_directory;
        if counts_both {
            self.add_link(fs, number)?;
            self.mutator.barrier()?;
        }
        if target.inode.is_some() {
            self.replace_entry(fs, new_parent, target.name, entry)?;
        } else {
            self.add_entry(fs, new_parent, target.name, entry)?;
        }
        self.mutator.barrier()?;
        self.remove_entry(fs, old_parent, source.name)?;
        if moved.is_directory {
            // The count of the new parent stays if an old directory goes.
            if target.inode.is_none() && old_parent != new_parent {
                self.add_link(fs, new_parent)?;
            }
            if target.inode.is_some() || old_parent != new_parent {
                self.remove_directory_link(fs, old_parent)?;
            }
            if old_parent != new_parent {
                self.replace_entry(fs, number, b"..", (new_parent, 2))?;
            }
        }
        for parent in [old_parent, new_parent] {
            self.touch(fs, parent, true)?;
        }
        self.mutator.barrier()?;
        if counts_both {
            let links = self.inode(fs, number)?.links_count();
            self.set_links(fs, number, links.saturating_sub(1))?;
        }
        self.touch(fs, number, false)
    }
}
