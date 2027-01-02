//! Changes to the names: create, remove, link and move files and directories.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_to_vec};

use super::Qnx6Writer;
use super::change::{Blocks, Change, View};
use super::directory::{Entry, Names, inode_of, is_empty, search, visit_slots};
use super::file::{Qnx6Handle, Qnx6Object};
use super::name::{check, long_name_of, read_name};
use super::tree::Cursor;
use crate::fs::Qnx6DirectoryEntry;
use crate::inode::{QNX6_INODE_SIZE, Qnx6Inode, STATUS_ALLOCATED, STATUS_CREATED};
use crate::io::{ReadAt, WriteAt};
use crate::tree::TreeDescriptor;
use crate::{QNX6_ROOT_INODE, Qnx6Error, Result};

/// The longest target of a symbolic link, from the `PATH_MAX` of QNX.
pub(super) const MAX_TARGET: usize = 1023;

/// QNX keeps this inode for its boot directory, and refuses to remove it.
const BOOT_INODE: u32 = 2;

const DIRECTORY: u16 = 0o040_000;
const REGULAR: u16 = 0o100_000;
const SYMBOLIC_LINK: u16 = 0o120_000;
const PERMISSIONS: u16 = 0o7777;
const WRITE: u16 = 0o222;
const WRITE_BY_OWNER: u16 = 0o200;

/// The attributes of a new file, directory or symbolic link.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Qnx6NewObject {
    /// The permissions, with the special bits. Other bits have no effect.
    pub permissions: u16,
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
    /// The time of the creation, in seconds since 1970.
    pub time: u32,
    /// Other times for the object. `None` is the time of the creation.
    pub times: Qnx6Times,
}

/// The times of an object, in seconds since 1970.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Qnx6Times {
    /// The creation.
    pub created: Option<u32>,
    /// The last content change.
    pub modified: Option<u32>,
    /// The last access.
    pub accessed: Option<u32>,
}

/// The attributes that [`Qnx6Writer::set_attributes`] changes. `None` keeps a value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Qnx6AttributeChange {
    /// New permissions, with the special bits. Other bits have no effect.
    pub permissions: Option<u16>,
    /// Takes the right to write from everyone, or gives it to the owner if nobody has
    /// it. This comes after the new permissions.
    pub read_only: Option<bool>,
    /// New owner.
    pub uid: Option<u32>,
    /// New group.
    pub gid: Option<u32>,
    /// New times.
    pub times: Qnx6Times,
}

/// Splits a path into the path of its directory and its name.
fn split(path: &[u8]) -> Result<(&[u8], &[u8])> {
    let end = path.iter().rposition(|&byte| byte != b'/');
    let path = &path[..end.map_or(0, |end| end + 1)];
    let (parent, name) = match path.iter().rposition(|&byte| byte == b'/') {
        Some(slash) => (&path[..slash], &path[slash + 1..]),
        None => (&path[..0], path),
    };
    if matches!(name, b"" | b"." | b"..") {
        return Err(Qnx6Error::InvalidName);
    }
    Ok((parent, name))
}

/// Finds the inode of a path. It does not follow symbolic links.
fn resolve<B: Blocks>(blocks: &B, names: Names<'_>, path: &[u8]) -> Result<Qnx6Inode> {
    let mut current = blocks.inode(QNX6_ROOT_INODE)?;
    for name in path.split(|&byte| byte == b'/') {
        if matches!(name, b"" | b".") {
            continue;
        }
        let found = search(blocks, names, &current, name)?;
        let entry = found.entry.ok_or(Qnx6Error::NotFound)?;
        current = blocks.inode(entry.inode)?;
    }
    Ok(current)
}

impl<S: ReadAt> View<'_, S> {
    pub(super) fn resolve(&self, path: &[u8]) -> Result<Qnx6Inode> {
        let names = Names {
            tree: &self.metadata.long_names,
            has_checksums: self.metadata.has_checksums,
        };
        resolve(self, names, path)
    }
}

impl<S: WriteAt> Qnx6Writer<S> {
    pub(super) fn find_in(&self, view: &View<'_, S>, object: Qnx6Object<'_>) -> Result<Qnx6Inode> {
        match object {
            Qnx6Object::Path(path) => view.resolve(path),
            Qnx6Object::Handle(handle) => view.inode(self.number_of(handle)?),
        }
    }

    fn find_for(&self, change: &Change<'_, S>, object: Qnx6Object<'_>) -> Result<Qnx6Inode> {
        match object {
            Qnx6Object::Path(path) => change.resolve(path),
            Qnx6Object::Handle(handle) => change.inode(self.number_of(handle)?),
        }
    }

    /// Reads the inode of an object.
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::NotFound`] if the object does not exist, also if it has an
    /// open handle, and another error if it cannot be read.
    pub fn inode<'a>(&self, object: impl Into<Qnx6Object<'a>>) -> Result<Qnx6Inode> {
        let object = object.into();
        self.view(|view| self.find_in(view, object))
    }

    /// Calls `visit` with the name and the inode of each entry of a directory, without
    /// `.` and `..`. No metadata changes in between, and `visit` must not use the writer.
    ///
    /// # Errors
    ///
    /// Returns the first error of `visit`, and the errors of
    /// [`read_directory`](Self::read_directory).
    pub fn visit_directory<'a>(
        &self,
        directory: impl Into<Qnx6Object<'a>>,
        mut visit: impl FnMut(&[u8], &Qnx6Inode) -> Result<()>,
    ) -> Result<()> {
        let directory = directory.into();
        self.view(|view| {
            let directory = self.find_in(view, directory)?;
            let mut cursor = Cursor::try_new()?;
            let mut buffer = Vec::new();
            visit_slots(view, &directory, |index, slot| {
                if let Some(inode) = inode_of(view, index, slot)? {
                    let names = &view.metadata.long_names;
                    let name = read_name(view, names, slot, &mut cursor, &mut buffer)?;
                    if !matches!(name, b"." | b"..") {
                        visit(name, &view.inode(inode)?)?;
                    }
                }
                Ok(true)
            })
        })
    }

    /// Lists a directory, with `.` and `..`.
    ///
    /// # Errors
    ///
    /// Returns an error if the object is no directory or cannot be read.
    pub fn read_directory<'a>(
        &self,
        directory: impl Into<Qnx6Object<'a>>,
    ) -> Result<Vec<Qnx6DirectoryEntry>> {
        let directory = directory.into();
        self.view(|view| {
            let directory = self.find_in(view, directory)?;
            let mut entries = Vec::new();
            let mut cursor = Cursor::try_new()?;
            let mut buffer = Vec::new();
            visit_slots(view, &directory, |index, slot| {
                if let Some(inode) = inode_of(view, index, slot)? {
                    let names = &view.metadata.long_names;
                    let name = read_name(view, names, slot, &mut cursor, &mut buffer)?;
                    let name = try_to_vec(name)?;
                    let long_name = long_name_of(view, slot);
                    let entry = Qnx6DirectoryEntry::present(inode, name, long_name, index);
                    try_push(&mut entries, entry)?;
                }
                Ok(true)
            })?;
            Ok(entries)
        })
    }

    /// Creates an empty regular file and opens it.
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::AlreadyExists`] if the path exists, [`Qnx6Error::InvalidName`]
    /// for a name that QNX does not permit, and another error if the volume has no space.
    pub fn create_file(&self, path: &[u8], new: &Qnx6NewObject) -> Result<Qnx6Handle> {
        let handle = self.new_handle()?;
        self.create_at(&handle, path, new)?;
        Ok(handle)
    }

    /// Creates an empty regular file for a handle of [`new_handle`](Self::new_handle).
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::UnknownHandle`] if the handle has a file already. See also
    /// [`create_file`](Self::create_file).
    pub fn create_at(&self, handle: &Qnx6Handle, path: &[u8], new: &Qnx6NewObject) -> Result<()> {
        self.change(new.time, |change| {
            self.check_new(handle)?;
            let number = change.create(path, REGULAR, new, TreeDescriptor::EMPTY)?;
            change.created = Some((handle.clone(), number));
            Ok(())
        })
    }

    /// Creates an empty directory.
    ///
    /// # Errors
    ///
    /// See [`create_file`](Self::create_file).
    pub fn create_directory(&self, path: &[u8], new: &Qnx6NewObject) -> Result<()> {
        self.change(new.time, |change| {
            let number = change.create(path, DIRECTORY, new, TreeDescriptor::EMPTY)?;
            let (parent, _) = split(path)?;
            let parent = change.resolve(parent)?.number();
            let order = change.geometry().order;
            let mut tree = TreeDescriptor::EMPTY;
            let block = change.edit_leaf(&mut tree, 0)?;
            tree.size = change.geometry().block_size.into();
            let bytes = change.bytes(block)?;
            for (slot, (inode, length)) in [(number, 1), (parent, 2)].into_iter().enumerate() {
                let slot = &mut bytes[slot * 32..][..32];
                order.write_u32(slot, 0, inode);
                slot[4] = length;
                slot[5..5 + usize::from(length)].fill(b'.');
            }
            change.store_tree(number, &tree)?;
            change.change_links(number, 1)?;
            change.change_links(parent, 1)
        })
    }

    /// Creates a symbolic link to `target`.
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::InvalidLinkTarget`] if `target` is empty, has a null byte or
    /// has more than 1023 bytes. See also [`create_file`](Self::create_file).
    pub fn create_symbolic_link(
        &self,
        path: &[u8],
        target: &[u8],
        new: &Qnx6NewObject,
    ) -> Result<()> {
        if target.is_empty() || target.len() > MAX_TARGET || target.contains(&0) {
            return Err(Qnx6Error::InvalidLinkTarget);
        }
        self.change(new.time, |change| {
            change.keep_reserve();
            let mut tree = TreeDescriptor::EMPTY;
            for (index, part) in (0..).zip(target.chunks(change.geometry().size())) {
                let block = change.edit_leaf(&mut tree, index)?;
                change.bytes(block)?[..part.len()].copy_from_slice(part);
            }
            tree.size = target.len() as u64;
            change.create(path, SYMBOLIC_LINK, new, tree)?;
            Ok(())
        })
    }

    /// Gives an object that is no directory another name. `time` becomes the time of its
    /// last attribute change.
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::TooManyLinks`] if it has 65535 names, and the errors of
    /// [`create_file`](Self::create_file).
    pub fn create_link<'a>(
        &self,
        existing: impl Into<Qnx6Object<'a>>,
        path: &[u8],
        time: u32,
    ) -> Result<()> {
        let existing = existing.into();
        self.change(time, |change| {
            change.keep_reserve();
            let inode = self.find_for(change, existing)?;
            if inode.file_type().is_directory() {
                return Err(Qnx6Error::NotAFile(inode.number()));
            }
            change.add_name(path, inode.number(), time)?;
            change.change_links(inode.number(), 1)?;
            change.set_time(inode.number(), 28, time)
        })
    }

    /// Removes the name of an object that is no directory. With its last name, the object
    /// goes too, but its open handles can still use the data.
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::NotAFile`] for a directory, and another error if the path does
    /// not exist or its blocks are damaged.
    pub fn remove_file(&self, path: &[u8], time: u32) -> Result<()> {
        self.change(time, |change| {
            let (parent, entry, inode) = change.find(path)?;
            if inode.file_type().is_directory() {
                return Err(Qnx6Error::NotAFile(inode.number()));
            }
            change.remove_entry(parent.number(), &entry)?;
            change.touch(parent.number(), time)?;
            change.drop_link(&inode, time)
        })
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::DirectoryNotEmpty`] if it has entries,
    /// [`Qnx6Error::NotADirectory`] for another object, [`Qnx6Error::InvalidName`] for the
    /// root directory and [`Qnx6Error::SystemInode`] for the boot directory of QNX.
    pub fn remove_directory(&self, path: &[u8], time: u32) -> Result<()> {
        self.change(time, |change| {
            let (parent, entry, inode) = change.find(path)?;
            Change::<S>::check_removable(&inode)?;
            if !is_empty(change, &inode)? {
                return Err(Qnx6Error::DirectoryNotEmpty);
            }
            change.remove_entry(parent.number(), &entry)?;
            change.touch(parent.number(), time)?;
            change.change_links(parent.number(), -1)?;
            change.remove_object(&inode)
        })
    }

    /// Changes the attributes of an object. `time` becomes the time of the last attribute
    /// change.
    ///
    /// # Errors
    ///
    /// Returns an error if the object does not exist or cannot be read.
    pub fn set_attributes<'a>(
        &self,
        object: impl Into<Qnx6Object<'a>>,
        attributes: &Qnx6AttributeChange,
        time: u32,
    ) -> Result<()> {
        let object = object.into();
        self.change(time, |change| {
            let inode = self.find_for(change, object)?;
            let order = change.geometry().order;
            let record = change.inode_bytes(inode.number())?;
            let words = [
                (8, attributes.uid),
                (12, attributes.gid),
                (16, attributes.times.created),
                (20, attributes.times.modified),
                (24, attributes.times.accessed),
                (28, Some(time)),
            ];
            for (offset, value) in words {
                if let Some(value) = value {
                    order.write_u32(record, offset, value);
                }
            }
            let permissions = attributes.permissions.unwrap_or(inode.permissions());
            let permissions = match attributes.read_only {
                Some(true) => permissions & !WRITE,
                Some(false) if permissions & WRITE == 0 => permissions | WRITE_BY_OWNER,
                _ => permissions,
            };
            let mode = inode.mode() & !PERMISSIONS | permissions & PERMISSIONS;
            order.write_u16(record, 32, mode);
            Ok(())
        })
    }

    /// Moves an object to a new path. Its handles stay valid.
    ///
    /// With `replace`, a directory can take the place of an empty directory, and another
    /// object the place of an object that is no directory. The name `to` exists at each
    /// moment. If both paths are names of the same object, nothing happens.
    ///
    /// # Errors
    ///
    /// Returns [`Qnx6Error::AlreadyExists`] if `to` exists and `replace` is not set,
    /// [`Qnx6Error::MoveIntoItself`] if `to` is below `from`, and another error if the
    /// move is not possible.
    pub fn rename(&self, from: &[u8], to: &[u8], replace: bool, time: u32) -> Result<()> {
        self.change(time, |change| change.rename(from, to, replace, time))
    }
}

impl<S: ReadAt> Change<'_, S> {
    fn resolve(&self, path: &[u8]) -> Result<Qnx6Inode> {
        let names = Names {
            tree: &self.long_names,
            has_checksums: self.metadata.has_checksums,
        };
        resolve(self, names, path)
    }

    /// Finds a name: its directory, its entry and its object.
    fn find(&self, path: &[u8]) -> Result<(Qnx6Inode, Entry, Qnx6Inode)> {
        let (parent, name) = split(path)?;
        let parent = self.resolve(parent)?;
        let entry = self.search(&parent, name)?.entry;
        let entry = entry.ok_or(Qnx6Error::NotFound)?;
        let inode = self.inode(entry.inode)?;
        Ok((parent, entry, inode))
    }

    /// Adds a name for an inode, and returns the directory.
    fn add_name(&mut self, path: &[u8], inode: u32, time: u32) -> Result<u32> {
        let (parent, name) = split(path)?;
        check(name)?;
        let parent = self.resolve(parent)?;
        let found = self.search(&parent, name)?;
        if found.entry.is_some() {
            return Err(Qnx6Error::AlreadyExists);
        }
        self.add_entry(parent.number(), &found, name, inode)?;
        self.touch(parent.number(), time)?;
        Ok(parent.number())
    }

    /// Creates an object with one name, and returns its inode.
    fn create(
        &mut self,
        path: &[u8],
        kind: u16,
        new: &Qnx6NewObject,
        tree: TreeDescriptor,
    ) -> Result<u32> {
        self.keep_reserve();
        let number = self.find_free_inode()?;
        self.add_name(path, number, new.time)?;
        let order = self.geometry().order;
        let record = self.inode_bytes(number)?;
        record.fill(0);
        tree.store(record, 0, 36, 100, order);
        order.write_u32(record, 8, new.uid);
        order.write_u32(record, 12, new.gid);
        let Qnx6Times {
            created,
            modified,
            accessed,
        } = new.times;
        for (offset, time) in [(16, created), (20, modified), (24, accessed), (28, None)] {
            order.write_u32(record, offset, time.unwrap_or(new.time));
        }
        order.write_u16(record, 32, kind | new.permissions & PERMISSIONS);
        order.write_u16(record, 34, 1);
        record[101] = STATUS_ALLOCATED | STATUS_CREATED;
        self.free_inodes = self.free_inodes.saturating_sub(1);
        self.next_inode = number + 1;
        Ok(number)
    }

    fn find_free_inode(&self) -> Result<u32> {
        let in_block = self.geometry().inodes_in_block();
        let mut buffer = Vec::new();
        let mut number = self.next_inode;
        while number <= self.inode_count() {
            let (block, offset) = self.inode_place(number)?;
            let bytes = self.inode_block(block, &mut buffer)?;
            let (records, _) = bytes[offset..].as_chunks::<QNX6_INODE_SIZE>();
            for (number, record) in (number..=self.inode_count()).zip(records) {
                if record[101] & STATUS_ALLOCATED == 0 {
                    return Ok(number);
                }
            }
            number = (block + 1) * in_block + 1;
        }
        Err(Qnx6Error::NoFreeInode)
    }

    /// Changes the number of names of an object.
    fn change_links(&mut self, number: u32, change: i16) -> Result<()> {
        let count = self.inode(number)?.link_count();
        let count = if change < 0 {
            // A damaged counter must not stop a removal.
            count.saturating_add_signed(change)
        } else {
            count
                .checked_add_signed(change)
                .ok_or(Qnx6Error::TooManyLinks(number))?
        };
        let order = self.geometry().order;
        order.write_u16(self.inode_bytes(number)?, 34, count);
        Ok(())
    }

    fn set_time(&mut self, number: u32, offset: usize, time: u32) -> Result<()> {
        let order = self.geometry().order;
        order.write_u32(self.inode_bytes(number)?, offset, time);
        Ok(())
    }

    /// Notes a change of the content.
    fn touch(&mut self, number: u32, time: u32) -> Result<()> {
        self.set_time(number, 20, time)?;
        self.set_time(number, 28, time)
    }

    fn check_removable(inode: &Qnx6Inode) -> Result<()> {
        if matches!(inode.number(), QNX6_ROOT_INODE | BOOT_INODE) {
            return Err(Qnx6Error::SystemInode(inode.number()));
        }
        Ok(())
    }

    /// Takes one name from an object that is no directory.
    fn drop_link(&mut self, inode: &Qnx6Inode, time: u32) -> Result<()> {
        if inode.link_count() > 1 {
            self.change_links(inode.number(), -1)?;
            return self.set_time(inode.number(), 28, time);
        }
        Self::check_removable(inode)?;
        self.remove_object(inode)
    }

    /// Frees the inode and the blocks of an object without a name.
    fn remove_object(&mut self, inode: &Qnx6Inode) -> Result<()> {
        let number = inode.number();
        let has_blocks = self.release_blocks(inode)?;
        let order = self.geometry().order;
        let record = self.inode_bytes(number)?;
        record[101] = STATUS_CREATED;
        order.write_u16(record, 34, 0);
        self.free_inodes = (self.free_inodes + 1).min(self.inode_count());
        self.next_inode = self.next_inode.min(number);
        self.removed = Some((number, has_blocks));
        Ok(())
    }

    fn rename(&mut self, from: &[u8], to: &[u8], replace: bool, time: u32) -> Result<()> {
        self.keep_half();
        let (old_parent, source, inode) = self.find(from)?;
        Self::check_removable(&inode)?;
        let (parent, name) = split(to)?;
        let parent = self.resolve(parent)?;
        let is_directory = inode.file_type().is_directory();
        if is_directory {
            self.check_not_below(&parent, inode.number())?;
        }
        let found = self.search(&parent, name)?;
        if let Some(target) = found.entry {
            if target.inode == inode.number() {
                return Ok(());
            }
            if !replace {
                return Err(Qnx6Error::AlreadyExists);
            }
            let old = self.inode(target.inode)?;
            self.point_entry(parent.number(), target.slot, inode.number())?;
            match (is_directory, old.file_type().is_directory()) {
                (false, false) => self.drop_link(&old, time)?,
                (true, true) => {
                    Self::check_removable(&old)?;
                    if !is_empty(self, &old)? {
                        return Err(Qnx6Error::DirectoryNotEmpty);
                    }
                    self.change_links(parent.number(), -1)?;
                    self.remove_object(&old)?;
                }
                (true, false) => return Err(Qnx6Error::NotADirectory(old.number())),
                (false, true) => return Err(Qnx6Error::NotAFile(old.number())),
            }
        } else {
            check(name)?;
            self.add_entry(parent.number(), &found, name, inode.number())?;
        }
        self.remove_entry(old_parent.number(), &source)?;
        if is_directory && parent.number() != old_parent.number() {
            let dots = self.search(&inode, b"..")?.entry;
            let dots = dots.ok_or(Qnx6Error::NotFound)?;
            self.point_entry(inode.number(), dots.slot, parent.number())?;
            self.change_links(old_parent.number(), -1)?;
            self.change_links(parent.number(), 1)?;
        }
        self.touch(old_parent.number(), time)?;
        self.touch(parent.number(), time)?;
        self.set_time(inode.number(), 28, time)
    }

    /// Checks that `directory` is not `inode`, and is not below it.
    fn check_not_below(&self, directory: &Qnx6Inode, inode: u32) -> Result<()> {
        let mut number = directory.number();
        // A damaged volume can have a circle of directories.
        for _ in 0..self.inode_count() {
            if number == inode {
                return Err(Qnx6Error::MoveIntoItself);
            }
            if number == QNX6_ROOT_INODE {
                return Ok(());
            }
            let current = self.inode(number)?;
            let parent = self.search(&current, b"..")?.entry;
            number = parent.ok_or(Qnx6Error::NotFound)?.inode;
        }
        Err(Qnx6Error::NotFound)
    }
}
