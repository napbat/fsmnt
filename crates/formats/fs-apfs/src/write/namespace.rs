//! Changes to the names: create, remove, link and move files and directories, and their
//! attributes.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::ControlFlow;

use fsmnt_parser_core::memory::{try_lossy_string, try_push, try_to_vec};

use super::bytes::{put, u16_at, u64_at};
use super::change::{Change, Nodes, Tree, View};
use super::extent::extents_of;
use super::file::{ApfsHandle, ApfsObject};
use super::record::{
    ACCESSED, CHANGED, CREATED, EntryRecord, GROUP, InodeRecord, MAX_NAME, MODIFIED, NameRule,
    OWNER, attribute_key, key, mode_of, name_key, name_of, numbered_key, sibling,
};
use super::{ApfsWriter, Room};
use crate::catalog::{JKey, JObjType};
use crate::directory::{DirEntry, DirEntryType};
use crate::error::{ApfsError, Result};
use crate::extended_field::INO_EXT_TYPE_RDEV;
use crate::inode::{FileType, Inode, InodeFlags, MIN_USER_INO_NUM, ROOT_DIR_INO_NUM};
use crate::io::{ReadAt, WriteAt};
use crate::traverse::SYMLINK_XATTR_NAME as SYMLINK_XATTR;
use crate::unicode::{has_new_case, names_equal};
use crate::xattr::{Xattr, XattrFlags, XattrValue, parse_xattr};

const WRITE: u16 = 0o222;
const WRITE_BY_OWNER: u16 = 0o200;
/// The longest target of a symbolic link, from the `PATH_MAX` of macOS.
const MAX_TARGET: usize = 1023;
/// The longest value that an attribute record can have.
const MAX_VALUE: usize = 3804;
const RESOURCE_FORK: &str = "com.apple.ResourceFork";
const SECURITY: &str = "com.apple.system.Security";

/// What [`ApfsWriter::create`] makes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApfsNewKind<'a> {
    /// An empty directory.
    Directory,
    /// A symbolic link to a target.
    SymbolicLink(&'a [u8]),
    /// A named pipe.
    Pipe,
    /// A socket.
    Socket,
    /// A device that gives characters, with its number as in
    /// [`ExtendedFields::device`](crate::ExtendedFields::device).
    CharDevice(u32, u32),
    /// A device that gives blocks.
    BlockDevice(u32, u32),
}

/// The times of an object, in nanoseconds since 1970.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApfsTimes {
    /// The creation.
    pub created: Option<u64>,
    /// The last content change.
    pub modified: Option<u64>,
    /// The last access.
    pub accessed: Option<u64>,
}

/// The attributes of a new object.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApfsNewObject {
    /// The permissions, with the special bits. Other bits have no effect.
    pub permissions: u16,
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
    /// The time of the creation, in nanoseconds since 1970.
    pub time: u64,
    /// Other times for the object. `None` is the time of the creation.
    pub times: ApfsTimes,
}

/// The attributes that [`ApfsWriter::set_attributes`] changes. `None` keeps a value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ApfsAttributeChange {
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
    pub times: ApfsTimes,
}

/// Splits a path into the path of its directory and its name.
fn split(path: &str) -> Result<(&str, &str)> {
    let path = path.trim_end_matches('/');
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    if matches!(name, "" | "." | "..") || name.len() > MAX_NAME || name.contains('\0') {
        return Err(ApfsError::InvalidName);
    }
    Ok((parent, name))
}

/// Whether the hash of a letter is sure. Nobody knows what macOS does with letters that got
/// a case after the format, and the kernel module of Linux hangs with an iota subscript.
fn has_known_case(letter: char) -> bool {
    let has_subscript = matches!(letter, '\u{345}' | '\u{1F80}'..='\u{1FFF}');
    letter.is_ascii() || !has_new_case(letter) && !has_subscript
}

/// An entry of a directory, with its key.
pub(super) struct Found {
    key: Vec<u8>,
    record: EntryRecord,
}

/// Lookups that a read and a change both do.
pub(super) trait Lookup: Nodes + Sized {
    fn inode(&self, number: u64) -> Result<InodeRecord> {
        let value = self.get(Tree::Catalog, &key(number, JObjType::Inode))?;
        InodeRecord::parse(value.ok_or(ApfsError::NotFound { what: "inode" })?)
    }

    /// Finds a name in a directory.
    fn find_name(&self, directory: u64, name: &str) -> Result<Option<Found>> {
        let rule = self.metadata().names;
        let wanted = name_key(directory, name, rule)?;
        if !rule.is_hashed {
            let value = self.get(Tree::Catalog, &wanted)?;
            return Ok(value.map(|value| Found {
                key: wanted,
                record: EntryRecord(value),
            }));
        }
        // Names with the same hash follow each other. The low bits of the hash are the length,
        // which can differ for two forms of the same name.
        let mut start = [0; 12];
        start.copy_from_slice(&wanted[..12]);
        start[8] = 0;
        start[9] &= 0xFC;
        let found = self.scan_names(&start, name, rule, |key| {
            key.get(..12).is_some_and(|key| {
                key[..8] == start[..8] && key[9] & 0xFC == start[9] && key[10..] == start[10..]
            })
        })?;
        if found.is_some() || !rule.folds_case || name.chars().all(has_known_case) {
            return Ok(found);
        }
        let start = key(directory, JObjType::DirRec);
        self.scan_names(&start, name, rule, |key| key.starts_with(&start))
    }

    fn scan_names(
        &self,
        start: &[u8],
        name: &str,
        rule: NameRule,
        is_possible: impl Fn(&[u8]) -> bool,
    ) -> Result<Option<Found>> {
        let mut found = None;
        self.scan(Tree::Catalog, start, |key, value| {
            if !is_possible(key) {
                return Ok(ControlFlow::Break(()));
            }
            let is_same = core::str::from_utf8(name_of(key, rule))
                .is_ok_and(|own| names_equal(own, name, rule.folds_case));
            if !is_same {
                return Ok(ControlFlow::Continue(()));
            }
            found = Some(Found {
                key: try_to_vec(key)?,
                record: EntryRecord(try_to_vec(value)?),
            });
            Ok(ControlFlow::Break(()))
        })?;
        Ok(found)
    }

    /// Finds the inode of a path. It does not follow symbolic links.
    fn resolve(&self, path: &str) -> Result<(u64, InodeRecord)> {
        let mut number = ROOT_DIR_INO_NUM;
        let mut inode = self.inode(number)?;
        for name in path.split('/').filter(|name| !matches!(*name, "" | ".")) {
            if !inode.is_directory() {
                return Err(ApfsError::NotADirectory);
            }
            number = if name == ".." {
                inode.parent().max(ROOT_DIR_INO_NUM)
            } else {
                let found = self.find_name(number, name)?;
                let found = found.ok_or(ApfsError::NotFound { what: "file" })?;
                found.record.object()?
            };
            inode = self.inode(number)?;
        }
        Ok((number, inode))
    }

    fn resolve_directory(&self, path: &str) -> Result<(u64, InodeRecord)> {
        let (number, inode) = self.resolve(path)?;
        if inode.is_directory() {
            Ok((number, inode))
        } else {
            Err(ApfsError::NotADirectory)
        }
    }

    /// Calls `visit` with each record of `object` that has the type `kind`.
    fn visit_records(
        &self,
        object: u64,
        kind: JObjType,
        mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.scan(Tree::Catalog, &key(object, kind), |key, value| {
            let header = JKey::parse(key)?;
            if header.obj_id != object || header.kind != kind {
                return Ok(ControlFlow::Break(()));
            }
            visit(key, value)?;
            Ok(ControlFlow::Continue(()))
        })
    }
}

impl<S: ReadAt> Lookup for View<'_, S> {}
impl<S: ReadAt> Lookup for Change<'_, S> {}

impl<S: WriteAt> ApfsWriter<S> {
    fn find_in(&self, nodes: &impl Lookup, object: ApfsObject<'_>) -> Result<(u64, InodeRecord)> {
        match object {
            ApfsObject::Path(path) => nodes.resolve(path),
            ApfsObject::Handle(handle) => {
                let number = self.number_of(handle)?;
                Ok((number, nodes.inode(number)?))
            }
        }
    }

    /// Reads the inode of an object, and its number.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NotFound`] if the object does not exist, also if it has an
    /// open handle, and another error if it cannot be read.
    pub fn inode<'a>(&self, object: impl Into<ApfsObject<'a>>) -> Result<(u64, Inode)> {
        let object = object.into();
        self.view(|view| {
            let (number, inode) = self.find_in(view, object)?;
            Ok((number, Inode::parse(&inode.0)?))
        })
    }

    /// Calls `visit` with each entry of a directory and its inode. No metadata changes in
    /// between, and `visit` must not use the writer.
    ///
    /// # Errors
    ///
    /// Returns the first error of `visit`, [`ApfsError::NotADirectory`] for another object,
    /// and an error if the directory cannot be read.
    pub fn visit_directory<'a>(
        &self,
        directory: impl Into<ApfsObject<'a>>,
        mut visit: impl FnMut(&DirEntry, &Inode) -> Result<()>,
    ) -> Result<()> {
        let directory = directory.into();
        self.view(|view| {
            let (number, inode) = self.find_in(view, directory)?;
            if !inode.is_directory() {
                return Err(ApfsError::NotADirectory);
            }
            let rule = view.metadata.names;
            view.visit_records(number, JObjType::DirRec, |key, value| {
                let entry = EntryRecord(try_to_vec(value)?);
                let inode = Inode::parse(&view.inode(entry.object()?)?.0)?;
                let entry = DirEntry {
                    name: try_lossy_string(name_of(key, rule))?,
                    file_id: entry.object()?,
                    date_added: u64_at(value, 8)?,
                    file_type: DirEntryType::from_flags(u16_at(value, 16)?),
                    name_hash: None,
                    xfields: Vec::new(),
                };
                visit(&entry, &inode)
            })
        })
    }

    /// Creates an empty regular file and opens it.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::AlreadyExists`] if the path exists, [`ApfsError::InvalidName`]
    /// for a name that is empty or has more than 255 bytes, [`ApfsError::Unsupported`] for
    /// a name whose case is not sure on a volume that ignores the case, and another error
    /// if the directory does not exist or the container is full.
    pub fn create_file(&self, path: &str, new: &ApfsNewObject) -> Result<ApfsHandle> {
        let handle = self.new_handle()?;
        self.create_at(&handle, path, new)?;
        Ok(handle)
    }

    /// Creates an empty regular file for a handle of [`new_handle`](Self::new_handle).
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::UnknownHandle`] if the handle has a file already. See also
    /// [`create_file`](Self::create_file).
    pub fn create_at(&self, handle: &ApfsHandle, path: &str, new: &ApfsNewObject) -> Result<()> {
        self.change(new.time, |change| {
            self.check_new(handle)?;
            let (number, _) = change.create(path, FileType::Regular, new)?;
            change.created = Some((handle.clone(), number));
            Ok(())
        })
    }

    /// Creates an object that is no regular file.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::InvalidLinkTarget`] if the target of a link is empty, has more
    /// than 1023 bytes or has a zero. See also [`create_file`](Self::create_file).
    pub fn create(&self, path: &str, kind: ApfsNewKind<'_>, new: &ApfsNewObject) -> Result<()> {
        let (file_type, device) = match kind {
            ApfsNewKind::Directory => (FileType::Directory, None),
            ApfsNewKind::SymbolicLink(target) => {
                if target.is_empty() || target.len() > MAX_TARGET || target.contains(&0) {
                    return Err(ApfsError::InvalidLinkTarget);
                }
                (FileType::Symlink, None)
            }
            ApfsNewKind::Pipe => (FileType::Fifo, None),
            ApfsNewKind::Socket => (FileType::Socket, None),
            ApfsNewKind::CharDevice(major, minor) => (FileType::CharDevice, Some((major, minor))),
            ApfsNewKind::BlockDevice(major, minor) => (FileType::BlockDevice, Some((major, minor))),
        };
        self.change(new.time, |change| {
            let (number, mut inode) = change.create(path, file_type, new)?;
            if let Some((major, minor)) = device {
                if major > 0xFF || minor > 0x00FF_FFFF {
                    return Err(ApfsError::Unsupported("a device with a large number"));
                }
                let device = (major << 24 | minor).to_le_bytes();
                inode.set_field(INO_EXT_TYPE_RDEV, Some((0, &device)))?;
                change.put_inode(number, &inode)?;
            }
            if let ApfsNewKind::SymbolicLink(target) = kind {
                let mut value = Vec::new();
                value.try_reserve_exact(target.len() + 1)?;
                value.extend_from_slice(target);
                value.push(0);
                let flags = XattrFlags::DATA_EMBEDDED | XattrFlags::FILE_SYSTEM_OWNED;
                change.put_attribute(number, SYMLINK_XATTR, flags, &value)?;
            }
            Ok(())
        })
    }

    /// Returns the target of a symbolic link.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::InvalidLinkTarget`] if the object is no symbolic link or has
    /// no target, and an error if the object cannot be read.
    pub fn read_link<'a>(&self, object: impl Into<ApfsObject<'a>>) -> Result<Vec<u8>> {
        let object = object.into();
        self.view(|view| {
            let (number, _) = self.find_in(view, object)?;
            let value = view.get(Tree::Catalog, &attribute_key(number, SYMLINK_XATTR)?)?;
            let value = value.ok_or(ApfsError::InvalidLinkTarget)?;
            let mut target = try_to_vec(value.get(4..).unwrap_or_default())?;
            let length = target.iter().position(|&byte| byte == 0);
            target.truncate(length.unwrap_or(target.len()));
            Ok(target)
        })
    }

    /// Gives an object that is no directory another name.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NotAFile`] for a directory. See also
    /// [`create_file`](Self::create_file).
    pub fn create_link<'a>(
        &self,
        existing: impl Into<ApfsObject<'a>>,
        path: &str,
        time: u64,
    ) -> Result<()> {
        let existing = existing.into();
        self.change(time, |change| {
            let (number, inode) = self.find_in(change, existing)?;
            change.link(number, inode, path, time)
        })
    }

    /// Removes the name of an object that is no directory. With its last name, the object
    /// goes too, but its open handles can still use the data.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NotAFile`] for a directory, and another error if the path does
    /// not exist or its records are damaged.
    pub fn remove_file(&self, path: &str, time: u64) -> Result<()> {
        self.change_with(time, Room::Reserve, |change| {
            let (parent, found) = change.find(path)?;
            if found.record.is_directory()? {
                return Err(ApfsError::NotAFile);
            }
            change.remove_name(parent, &found, time)
        })
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::NotEmpty`] if it has entries, and
    /// [`ApfsError::NotADirectory`] for another object.
    pub fn remove_directory(&self, path: &str, time: u64) -> Result<()> {
        self.change_with(time, Room::Reserve, |change| {
            let (parent, found) = change.find(path)?;
            if !found.record.is_directory()? {
                return Err(ApfsError::NotADirectory);
            }
            change.remove_name(parent, &found, time)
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
        object: impl Into<ApfsObject<'a>>,
        attributes: &ApfsAttributeChange,
        time: u64,
    ) -> Result<()> {
        let object = object.into();
        self.change(time, |change| {
            let (number, mut inode) = self.find_in(change, object)?;
            let times = [
                (CREATED, attributes.times.created),
                (MODIFIED, attributes.times.modified),
                (ACCESSED, attributes.times.accessed),
                (CHANGED, Some(time)),
            ];
            for (offset, value) in times {
                if let Some(value) = value {
                    inode.set_u64(offset, value);
                }
            }
            for (offset, value) in [(OWNER, attributes.uid), (GROUP, attributes.gid)] {
                if let Some(value) = value {
                    inode.set_u32(offset, value);
                }
            }
            let permissions = attributes.permissions.unwrap_or(inode.mode());
            inode.set_permissions(match attributes.read_only {
                Some(true) => permissions & !WRITE,
                Some(false) if permissions & WRITE == 0 => permissions | WRITE_BY_OWNER,
                _ => permissions,
            });
            inode.count_change();
            change.put_inode(number, &inode)
        })
    }

    /// Reads all extended attributes of an object. Also returns the attributes that APFS
    /// uses for itself.
    ///
    /// # Errors
    ///
    /// Returns an error if the object does not exist or cannot be read.
    pub fn attributes<'a>(&self, object: impl Into<ApfsObject<'a>>) -> Result<Vec<Xattr>> {
        let object = object.into();
        self.view(|view| {
            let (number, _) = self.find_in(view, object)?;
            let mut list = Vec::new();
            view.visit_records(number, JObjType::Xattr, |key, value| {
                Ok(try_push(&mut list, parse_xattr(key, value)?)?)
            })?;
            Ok(list)
        })
    }

    /// Reads bytes of an extended attribute, and returns their number. Returns `None` if the
    /// object does not have it. No metadata changes during the read.
    ///
    /// # Errors
    ///
    /// Returns an error if the object does not exist or cannot be read.
    pub fn read_attribute<'a>(
        &self,
        object: impl Into<ApfsObject<'a>>,
        name: &str,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<Option<usize>> {
        let object = object.into();
        self.view(|view| {
            let (number, _) = self.find_in(view, object)?;
            let key = attribute_key(number, name)?;
            let Some(value) = view.get(Tree::Catalog, &key)? else {
                return Ok(None);
            };
            let attribute = parse_xattr(&key, &value)?;
            let rest = attribute.len().saturating_sub(offset);
            let count = usize::try_from(rest).map_or(buffer.len(), |rest| rest.min(buffer.len()));
            let buffer = &mut buffer[..count];
            match &attribute.value {
                XattrValue::Embedded(value) => {
                    let start = value
                        .len()
                        .saturating_sub(usize::try_from(rest).unwrap_or(0));
                    buffer.copy_from_slice(&value[start..start + count]);
                }
                XattrValue::Stream { xattr_obj_id, .. } => {
                    self.read_data(&extents_of(view, *xattr_obj_id)?, offset, buffer)?;
                }
            }
            Ok(Some(count))
        })
    }

    /// Stores an extended attribute, or removes it with `None`. Returns whether the object
    /// had it before. `is_allowed` gets this fact first, and can refuse the change.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::InvalidName`] for a name that no attribute can have or that
    /// APFS uses for itself, and [`ApfsError::NoSpace`] for a value with more than 3804
    /// bytes, which would need blocks of its own.
    pub fn set_attribute<'a>(
        &self,
        object: impl Into<ApfsObject<'a>>,
        name: &str,
        value: Option<&[u8]>,
        is_allowed: impl Fn(bool) -> bool,
        time: u64,
    ) -> Result<bool> {
        let is_invalid = name.is_empty() || name.len() > MAX_NAME || name.contains('\0');
        if is_invalid || name.starts_with("com.apple.fs.") {
            return Err(ApfsError::InvalidName);
        }
        if value.is_some_and(|value| value.len() > MAX_VALUE) {
            return Err(ApfsError::NoSpace);
        }
        let object = object.into();
        self.change(time, |change| {
            let (number, mut inode) = self.find_in(change, object)?;
            let existed = change.has_attribute(number, name)?;
            if !is_allowed(existed) || value.is_none() && !existed {
                return Ok(existed);
            }
            Change::<S>::check_statistics(&inode)?;
            if existed {
                change.remove_attribute(number, name)?;
            }
            if let Some(value) = value {
                change.put_attribute(number, name, XattrFlags::DATA_EMBEDDED, value)?;
            }
            let mut flags = inode.flags();
            if name == RESOURCE_FORK {
                flags.set(InodeFlags::HAS_RSRC_FORK, value.is_some());
                flags.set(InodeFlags::NO_RSRC_FORK, value.is_none());
            } else if name == SECURITY {
                flags.set(InodeFlags::HAS_SECURITY_EA, value.is_some());
            }
            inode.set_flags(flags);
            inode.set_u64(CHANGED, time);
            inode.count_change();
            change.put_inode(number, &inode)?;
            Ok(existed)
        })
    }

    /// Moves an object to a new path. Its handles stay valid.
    ///
    /// With `replace`, a directory can take the place of an empty directory, and another
    /// object the place of an object that is no directory. The name `to` exists at each
    /// moment. If both paths are names of the same object, and no other spelling of the
    /// same name, nothing happens.
    ///
    /// # Errors
    ///
    /// Returns [`ApfsError::AlreadyExists`] if `to` exists and `replace` is not set,
    /// [`ApfsError::MoveIntoItself`] if `to` is below `from`, and another error if the
    /// move is not possible.
    pub fn rename(&self, from: &str, to: &str, replace: bool, time: u64) -> Result<()> {
        self.change(time, |change| change.rename(from, to, replace, time))
    }
}

impl<S: ReadAt> Change<'_, S> {
    pub(super) fn put_inode(&mut self, number: u64, inode: &InodeRecord) -> Result<()> {
        self.put(Tree::Catalog, &key(number, JObjType::Inode), &inode.0)
    }

    /// Refuses a file whose directories count the size of all files below them.
    pub(super) fn check_statistics(inode: &InodeRecord) -> Result<()> {
        let counted = InodeFlags::MAINTAIN_DIR_STATS | InodeFlags::DIR_STATS_ORIGIN;
        if inode.flags().intersects(counted) {
            return Err(ApfsError::Unsupported(
                "a change below a directory with statistics",
            ));
        }
        Ok(())
    }

    fn next_object(&mut self) -> u64 {
        let number = self.numbers.next_object;
        self.numbers.next_object += 1;
        number
    }

    /// Finds a name: its directory, and its entry.
    fn find(&self, path: &str) -> Result<(u64, Found)> {
        let (parent, name) = split(path)?;
        let (parent, _) = self.resolve_directory(parent)?;
        let found = self.find_name(parent, name)?;
        Ok((parent, found.ok_or(ApfsError::NotFound { what: "file" })?))
    }

    /// Notes a change of the entries of a directory.
    fn touch_directory(&mut self, number: u64, entries: i32, time: u64) -> Result<()> {
        let mut inode = self.inode(number)?;
        Self::check_statistics(&inode)?;
        let count = inode.links().checked_add_signed(entries);
        inode.set_links(count.ok_or(ApfsError::Malformed {
            structure: "j_inode_val_t",
            reason: "a directory has the wrong number of entries",
        })?);
        inode.set_u64(MODIFIED, time);
        inode.set_u64(CHANGED, time);
        inode.count_change();
        self.put_inode(number, &inode)
    }

    /// Adds a name that is not in the directory yet.
    fn add_name(&mut self, directory: u64, name: &str, record: &EntryRecord) -> Result<()> {
        let rule = self.metadata.names;
        if rule.folds_case && !name.chars().all(has_known_case) {
            return Err(ApfsError::Unsupported(
                "a new name with a letter whose case is not sure",
            ));
        }
        self.put(Tree::Catalog, &name_key(directory, name, rule)?, &record.0)
    }

    /// Creates an object with one name.
    fn create(
        &mut self,
        path: &str,
        kind: FileType,
        new: &ApfsNewObject,
    ) -> Result<(u64, InodeRecord)> {
        let (parent, name) = split(path)?;
        let (parent, _) = self.resolve_directory(parent)?;
        if self.find_name(parent, name)?.is_some() {
            return Err(ApfsError::AlreadyExists);
        }
        let number = self.next_object();
        let mode = mode_of(kind) | new.permissions & 0o7777;
        let mut inode = InodeRecord::new(number, parent, mode, name)?;
        for (offset, time) in [
            (CREATED, new.times.created),
            (MODIFIED, new.times.modified),
            (ACCESSED, new.times.accessed),
            (CHANGED, None),
        ] {
            inode.set_u64(offset, time.unwrap_or(new.time));
        }
        inode.set_u32(OWNER, new.uid);
        inode.set_u32(GROUP, new.gid);
        inode.set_links(u32::from(kind != FileType::Directory));
        self.put_inode(number, &inode)?;
        self.add_name(parent, name, &EntryRecord::new(number, kind, new.time)?)?;
        self.touch_directory(parent, 1, new.time)?;
        *self.counter(kind) += 1;
        Ok((number, inode))
    }

    fn counter(&mut self, kind: FileType) -> &mut u64 {
        match kind {
            FileType::Regular => &mut self.numbers.files,
            FileType::Directory => &mut self.numbers.directories,
            FileType::Symlink => &mut self.numbers.links,
            _ => &mut self.numbers.others,
        }
    }

    /// Gives a name of a file an identifier, which each name needs if there are several.
    fn add_sibling(
        &mut self,
        number: u64,
        directory: u64,
        name: &[u8],
        record: &mut EntryRecord,
    ) -> Result<()> {
        let id = self.next_object();
        record.set_sibling(id)?;
        self.put(
            Tree::Catalog,
            &numbered_key(number, JObjType::SiblingLink, id),
            &sibling(directory, name)?,
        )?;
        self.put(
            Tree::Catalog,
            &key(id, JObjType::SiblingMap),
            &number.to_le_bytes(),
        )
    }

    fn link(&mut self, number: u64, mut inode: InodeRecord, path: &str, time: u64) -> Result<()> {
        if inode.is_directory() {
            return Err(ApfsError::NotAFile);
        }
        let (parent, name) = split(path)?;
        let (parent, _) = self.resolve_directory(parent)?;
        if self.find_name(parent, name)?.is_some() {
            return Err(ApfsError::AlreadyExists);
        }
        // The first name has no identifier before it gets a second one.
        let (old_parent, old_name) = (inode.parent(), try_to_vec(inode.name()?)?);
        let text = core::str::from_utf8(&old_name).map_err(|_| ApfsError::InvalidName)?;
        let mut first = self
            .find_name(old_parent, text)?
            .ok_or(ApfsError::NotFound {
                what: "first name of a file",
            })?;
        if first.record.sibling()?.is_none() {
            self.add_sibling(number, old_parent, &old_name, &mut first.record)?;
            self.put(Tree::Catalog, &first.key, &first.record.0)?;
        }
        let mut record = EntryRecord::new(number, inode.kind(), time)?;
        self.add_sibling(number, parent, name.as_bytes(), &mut record)?;
        self.add_name(parent, name, &record)?;
        self.touch_directory(parent, 1, time)?;
        // A directory and a file can be the same object only in a damaged volume.
        inode.set_links(
            inode
                .links()
                .checked_add(1)
                .ok_or(ApfsError::TooManyLinks)?,
        );
        inode.set_u64(CHANGED, time);
        inode.count_change();
        self.put_inode(number, &inode)
    }

    /// Takes a name out of its directory. Without another name, the object goes too.
    fn remove_name(&mut self, directory: u64, found: &Found, time: u64) -> Result<()> {
        let number = found.record.object()?;
        let mut inode = self.inode(number)?;
        if number < MIN_USER_INO_NUM {
            return Err(ApfsError::SystemObject);
        }
        if inode.is_directory() && self.has_entries(number)? {
            return Err(ApfsError::NotEmpty);
        }
        self.delete(Tree::Catalog, &found.key)?;
        self.touch_directory(directory, -1, time)?;
        if inode.is_directory() || inode.links() <= 1 {
            return self.remove_object(number, &inode);
        }
        if let Some(id) = found.record.sibling()? {
            let link = numbered_key(number, JObjType::SiblingLink, id);
            self.delete(Tree::Catalog, &link)?;
            self.delete(Tree::Catalog, &key(id, JObjType::SiblingMap))?;
        }
        inode.set_links(inode.links() - 1);
        inode.set_u64(CHANGED, time);
        inode.count_change();
        self.use_first_name(number, &mut inode)?;
        self.put_inode(number, &inode)
    }

    /// Gives the inode the name with the lowest identifier.
    fn use_first_name(&self, number: u64, inode: &mut InodeRecord) -> Result<()> {
        let mut first = None;
        let start = key(number, JObjType::SiblingLink);
        self.scan(Tree::Catalog, &start, |key, value| {
            if key.starts_with(&start) {
                let length = usize::from(u16_at(value, 8)?);
                let name = value.get(10..10 + length).unwrap_or_default();
                let name = name.strip_suffix(&[0]).unwrap_or(name);
                first = Some((u64_at(value, 0)?, try_to_vec(name)?));
            }
            Ok(ControlFlow::Break(()))
        })?;
        match first {
            Some((parent, name)) => inode.set_name(parent, &name),
            None => Ok(()),
        }
    }

    fn has_entries(&self, directory: u64) -> Result<bool> {
        let start = key(directory, JObjType::DirRec);
        let mut found = false;
        self.scan(Tree::Catalog, &start, |key, _| {
            found = key.starts_with(&start);
            Ok(ControlFlow::Break(()))
        })?;
        Ok(found)
    }

    /// Removes the inode of an object without a name, with all that it has.
    fn remove_object(&mut self, number: u64, inode: &InodeRecord) -> Result<()> {
        Self::check_statistics(inode)?;
        let is_open = self.metadata.is_open(number);
        let mut names: Vec<String> = Vec::new();
        self.visit_records(number, JObjType::Xattr, |key, value| {
            Ok(try_push(&mut names, parse_xattr(key, value)?.name)?)
        })?;
        for name in &names {
            self.remove_attribute(number, name)?;
        }
        let mut siblings = Vec::new();
        self.visit_records(number, JObjType::SiblingLink, |key, _| {
            Ok(try_push(&mut siblings, u64_at(key, 8)?)?)
        })?;
        for id in siblings {
            let link = numbered_key(number, JObjType::SiblingLink, id);
            self.delete(Tree::Catalog, &link)?;
            self.delete(Tree::Catalog, &key(id, JObjType::SiblingMap))?;
        }
        if inode.size()?.is_some() {
            self.leave_stream(inode.stream_id(), is_open)?;
        }
        self.delete(Tree::Catalog, &key(number, JObjType::Inode))?;
        let count = self.counter(inode.kind());
        *count = count.saturating_sub(1);
        self.removed = Some(number);
        Ok(())
    }

    fn has_attribute(&self, number: u64, name: &str) -> Result<bool> {
        let value = self.get(Tree::Catalog, &attribute_key(number, name)?)?;
        Ok(value.is_some())
    }

    fn put_attribute(
        &mut self,
        number: u64,
        name: &str,
        flags: XattrFlags,
        data: &[u8],
    ) -> Result<()> {
        let length = u16::try_from(data.len()).map_err(|_| ApfsError::NoSpace)?;
        let mut value = Vec::new();
        value.try_reserve_exact(4 + data.len())?;
        value.resize(4, 0);
        put(&mut value, 0, flags.bits().to_le_bytes());
        put(&mut value, 2, length.to_le_bytes());
        value.extend_from_slice(data);
        self.put(Tree::Catalog, &attribute_key(number, name)?, &value)
    }

    /// Removes an attribute, with the blocks of a large one.
    fn remove_attribute(&mut self, number: u64, name: &str) -> Result<()> {
        let key = attribute_key(number, name)?;
        let value = self.get(Tree::Catalog, &key)?.unwrap_or_default();
        let flags = XattrFlags::from_bits_retain(u16_at(&value, 0)?);
        if flags.contains(XattrFlags::DATA_STREAM) {
            self.leave_stream(u64_at(&value, 4)?, false)?;
        }
        self.delete(Tree::Catalog, &key).map(drop)
    }

    /// Refuses a move of a directory into itself.
    fn check_not_below(&self, directory: u64, number: u64) -> Result<()> {
        let mut current = directory;
        let mut count = 0_u64;
        while current != ROOT_DIR_INO_NUM {
            // A loop of directories is damage.
            count += 1;
            if current == number || count > self.numbers.directories + 1 {
                return Err(ApfsError::MoveIntoItself);
            }
            current = self.inode(current)?.parent();
        }
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str, replace: bool, time: u64) -> Result<()> {
        let (old_parent, source) = self.find(from)?;
        let number = source.record.object()?;
        if number < MIN_USER_INO_NUM {
            return Err(ApfsError::SystemObject);
        }
        let (parent, name) = split(to)?;
        let (parent, _) = self.resolve_directory(parent)?;
        let is_directory = source.record.is_directory()?;
        if is_directory {
            self.check_not_below(parent, number)?;
        }
        if let Some(target) = self.find_name(parent, name)? {
            if target.record.object()? != number {
                if !replace {
                    return Err(ApfsError::AlreadyExists);
                }
                match (is_directory, target.record.is_directory()?) {
                    (true, false) => return Err(ApfsError::NotADirectory),
                    (false, true) => return Err(ApfsError::NotAFile),
                    _ => self.remove_name(parent, &target, time)?,
                }
            } else if target.key != source.key
                || name_of(&source.key, self.metadata.names) == name.as_bytes()
            {
                return Ok(());
            }
        }
        // The new name can have another case, so the old one goes first.
        self.delete(Tree::Catalog, &source.key)?;
        self.add_name(parent, name, &source.record)?;
        self.touch_directory(old_parent, -1, time)?;
        self.touch_directory(parent, 1, time)?;

        let mut inode = self.inode(number)?;
        Self::check_statistics(&inode)?;
        if let Some(id) = source.record.sibling()? {
            let link = numbered_key(number, JObjType::SiblingLink, id);
            self.put(Tree::Catalog, &link, &sibling(parent, name.as_bytes())?)?;
            self.use_first_name(number, &mut inode)?;
        } else {
            inode.set_name(parent, name.as_bytes())?;
        }
        inode.set_u64(CHANGED, time);
        inode.count_change();
        self.put_inode(number, &inode)
    }
}
