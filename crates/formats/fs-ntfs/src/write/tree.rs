//! Creates, removes and moves files and directories.

use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_parser_core::memory::{Shared, try_path_names, try_push, try_to_vec};

use super::attribute::{Attribute, kind};
use super::bytes::{put, u32_at};
use super::content::Content;
use super::directory::{
    Found, encode_name, encode_stream_name, file_attributes, searched_name, touch,
};
use super::index::FILE_NAMES;
use super::inode::{Inode, record_number};
use super::open::{Node, NtfsHandle, Place};
use super::reparse::{junction, symbolic_link};
use super::security::standard_information;
use super::volume::{Disk, FIRST_USER_RECORD, ROOT_RECORD, Volume};
use super::{Detached, Metadata, NtfsWriter};
use crate::error::{NtfsError, Result};
use crate::helpers::{utf16_to_string, utf16le_units};
use crate::io::{Read, Seek, Write};
use crate::structured_values::NtfsFileAttributeFlags as Flags;
use crate::time::NtfsTime;
use crate::types::NtfsPosition;
use crate::usn_journal::UsnReason;

const EXTEND_RECORD: u64 = 11;
/// The largest number of names that Windows gives one file.
const MAX_LINKS: usize = 1024;

/// The attributes that [`NtfsWriter::set_attributes`] changes. `None` and an
/// empty set keep the values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NtfsAttributeChange {
    /// New creation time.
    pub created: Option<NtfsTime>,
    /// New time of the last content change.
    pub modified: Option<NtfsTime>,
    /// New time of the last access.
    pub accessed: Option<NtfsTime>,
    /// Attributes to set. Only read-only, hidden, system, archive, temporary,
    /// offline and not-content-indexed can change.
    pub set: Flags,
    /// Attributes to clear, with the same limit.
    pub clear: Flags,
}

impl Default for NtfsAttributeChange {
    fn default() -> Self {
        Self {
            created: None,
            modified: None,
            accessed: None,
            set: Flags::empty(),
            clear: Flags::empty(),
        }
    }
}

/// An alternate data stream of a file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NtfsStream {
    /// The name, without the name of the file.
    pub name: String,
    /// The size in bytes.
    pub size: u64,
}

/// What a new file is.
enum New {
    File,
    Directory,
    /// A link with the value of its reparse point.
    Link {
        value: Vec<u8>,
        is_directory: bool,
    },
}

/// A directory on the volume, and the records on the way to it.
struct Location {
    /// The numbers of the records, from the root to the directory itself.
    way: Vec<u64>,
    directory: Inode,
}

impl Location {
    fn number(&self) -> u64 {
        self.directory.number
    }

    /// Whether Windows owns all that is in the directory.
    fn is_system(&self) -> bool {
        self.way.contains(&EXTEND_RECORD)
    }
}

fn components(path: &str) -> Result<Vec<&str>> {
    Ok(try_path_names(path, &['/', '\\'])?)
}

fn not_a_directory() -> NtfsError {
    NtfsError::NotADirectory {
        position: NtfsPosition::none(),
    }
}

fn is_system(location: &Location, number: u64) -> bool {
    location.is_system() || (number < FIRST_USER_RECORD && number != ROOT_RECORD)
}

impl Volume {
    fn locate<T: Read + Seek>(&self, fs: &mut T, names: &[&str]) -> Result<Location> {
        let mut way = Vec::new();
        try_push(&mut way, ROOT_RECORD)?;
        let mut directory = self.load_inode(fs, ROOT_RECORD)?;
        for name in names {
            let index = self.open_index(directory, FILE_NAMES)?;
            let found = self.find_name(fs, &index, &searched_name(name)?)?;
            directory = self.load_reference(fs, found.ok_or(NtfsError::NotFound)?.reference)?;
            if !directory.is_directory() {
                return Err(not_a_directory());
            }
            try_push(&mut way, directory.number)?;
        }
        Ok(Location { way, directory })
    }

    fn find_in<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: u64,
        name: &[u8],
    ) -> Result<Option<Found>> {
        let index = self.open_index(self.load_inode(fs, directory)?, FILE_NAMES)?;
        self.find_name(fs, &index, name)
    }

    /// Finds the file of a path, and the way to its directory. The root directory
    /// has no name.
    fn find_path<T: Read + Seek>(
        &self,
        fs: &mut T,
        path: &str,
    ) -> Result<(Location, Option<Found>)> {
        let names = components(path)?;
        let Some((name, parents)) = names.split_last() else {
            return Ok((self.locate(fs, &[])?, None));
        };
        let location = self.locate(fs, parents)?;
        let found = self.find_in(fs, location.number(), &searched_name(name)?)?;
        Ok((location, Some(found.ok_or(NtfsError::NotFound)?)))
    }

    /// Finds a file that the writer can change.
    fn find_file<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<(Location, Inode)> {
        let (location, found) = self.find_path(fs, path)?;
        let inode = match found {
            Some(found) => self.load_reference(fs, found.reference)?,
            None => self.load_inode(fs, ROOT_RECORD)?,
        };
        if is_system(&location, inode.number) {
            return Err(NtfsError::SystemFile);
        }
        Ok((location, inode))
    }

    /// Finds the place for a new name, which must not exist.
    fn find_place<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<(Location, Vec<u8>)> {
        let names = components(path)?;
        let (name, parents) = names.split_last().ok_or(NtfsError::AlreadyExists)?;
        let location = self.locate(fs, parents)?;
        if location.is_system() {
            return Err(NtfsError::SystemFile);
        }
        Ok((location, encode_name(name)?))
    }

    /// Makes a file in `location`, and returns it stored.
    fn create<T: Disk>(&mut self, fs: &mut T, path: &str, new: &New, time: u64) -> Result<Inode> {
        let (location, name) = self.find_place(fs, path)?;
        if self.find_in(fs, location.number(), &name)?.is_some() {
            return Err(NtfsError::AlreadyExists);
        }
        let is_directory = match new {
            New::File => false,
            New::Directory => true,
            New::Link { is_directory, .. } => *is_directory,
        };
        let security = self.inherited_security(fs, &location.directory, is_directory)?;
        let (number, header) = self.allocate_record(fs)?;
        let mut inode = Inode::new(number, header);

        let mut flags = file_attributes(&location.directory) & Flags::NOT_CONTENT_INDEXED;
        if !is_directory {
            flags |= Flags::ARCHIVE;
        }
        if let New::Link { value, .. } = new {
            flags |= Flags::REPARSE_POINT;
            let point = Attribute::resident(kind::REPARSE_POINT, Vec::new(), try_to_vec(value)?);
            self.add_attribute(&mut inode, point)?;
            self.add_reparse_point(fs, value, inode.reference())?;
        }
        let information = standard_information(time, flags.bits(), security)?;
        let information = Attribute::resident(kind::STANDARD_INFORMATION, Vec::new(), information);
        self.add_attribute(&mut inode, information)?;
        if is_directory {
            inode.set_directory();
            let root = location.directory.find(kind::INDEX_ROOT, FILE_NAMES);
            let root = root.and_then(Attribute::value).unwrap_or(&[]);
            let size = u32_at(root, 8).unwrap_or(4096);
            let root = self.empty_index(super::bytes::narrow(u64::from(size))?)?;
            let root = Attribute::resident(kind::INDEX_ROOT, try_to_vec(FILE_NAMES)?, root);
            self.add_attribute(&mut inode, root)?;
        } else {
            let data = Attribute::resident(kind::DATA, Vec::new(), Vec::new());
            self.add_attribute(&mut inode, data)?;
        }
        self.add_name(fs, location.number(), &mut inode, &name, time)?;
        let mut reason = UsnReason::FILE_CREATE;
        if !matches!(new, New::File) {
            reason |= UsnReason::CLOSE;
        }
        self.log(fs, &mut inode, reason, time)?;
        self.store_inode(fs, &mut inode)?;
        self.update_entries(fs, &inode)?;
        self.update_entries_of(fs, location.number())?;
        Ok(inode)
    }

    /// Checks that a file can go: a directory must be empty.
    fn check_removable<T: Read + Seek>(&self, fs: &mut T, inode: &Inode) -> Result<()> {
        if inode.is_directory() {
            let index = self.open_index(inode.try_clone()?, FILE_NAMES)?;
            if !index.is_empty(self, fs)? {
                return Err(NtfsError::DirectoryNotEmpty);
            }
        }
        Ok(())
    }
}

impl Metadata {
    /// Removes one name of a file, and the file if it has no other one. Returns
    /// the file if it must stay in memory for its handles.
    fn remove<T: Disk>(
        &mut self,
        fs: &mut T,
        found: &Found,
        parent: u64,
        time: u64,
        is_open: impl Fn(u64) -> bool,
    ) -> Result<Option<Inode>> {
        let volume = &mut self.volume;
        let mut inode = volume.load_reference(fs, found.reference)?;
        volume.remove_name(fs, &mut inode, &found.key, time)?;
        touch(&mut inode, time, false);
        let is_last = inode.of_kind(kind::FILE_NAME).next().is_none();
        let reason = if is_last {
            UsnReason::FILE_DELETE
        } else {
            UsnReason::HARD_LINK_CHANGE
        };
        volume.log_name(fs, &mut inode, &found.key, reason | UsnReason::CLOSE, time)?;
        if !is_last {
            volume.store_inode(fs, &mut inode)?;
            volume.update_entries(fs, &inode)?;
            volume.update_entries_of(fs, parent)?;
            return Ok(None);
        }
        volume.forget_file(fs, &inode)?;
        volume.free_inode(fs, &mut inode)?;
        volume.update_entries_of(fs, parent)?;
        if is_open(inode.reference()) {
            self.detached.try_reserve(1)?;
            return Ok(Some(inode));
        }
        volume.free_attributes(&inode)?;
        Ok(None)
    }

    /// Keeps a removed file in memory, and returns its new place.
    fn detach(&mut self, inode: Inode) -> Place {
        let number = self.next_detached;
        self.next_detached += 1;
        // `remove` made the space.
        self.detached.push(Detached { number, inode });
        Place::Detached(number)
    }
}

impl NtfsWriter {
    /// Opens a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn open<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<NtfsHandle> {
        self.open_stream(fs, path, "")
    }

    /// Opens an alternate data stream of a file or directory. An empty name is the
    /// file itself.
    ///
    /// # Errors
    ///
    /// Returns an error if the path or the stream does not exist or cannot be
    /// read.
    pub fn open_stream<T: Read + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        stream: &str,
    ) -> Result<NtfsHandle> {
        let metadata = self.metadata.share();
        let volume = &metadata.volume;
        let (location, found) = volume.find_path(fs, path)?;
        let inode = match found {
            Some(found) => volume.load_reference(fs, found.reference)?,
            None => volume.load_inode(fs, ROOT_RECORD)?,
        };
        let name = encode_stream_name(stream)?;
        let data = inode
            .attributes
            .iter()
            .filter(|attribute| attribute.kind == kind::DATA);
        let mut same = data.filter(|attribute| {
            volume
                .compare_names_without_case(&attribute.name, &name)
                .is_eq()
        });
        let name = same.next().map_or(&name, |attribute| &attribute.name);
        let content = Content::of(volume, fs, &inode, name)?;
        let is_system = is_system(&location, inode.number);
        let node = Node::new(self.locks, inode.reference(), (name, is_system), content)?;
        // The guard is still there, so nobody removes the file meanwhile.
        self.files.open(Shared::try_new(node)?)
    }

    fn create_new<T: Disk>(
        &self,
        fs: &mut T,
        path: &str,
        new: &New,
        time: NtfsTime,
    ) -> Result<NtfsHandle> {
        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let inode = volume.create(fs, path, new, time)?;
                let content = Content::of(volume, fs, &inode, &[])?;
                let node = Node::new(self.locks, inode.reference(), (&[], false), content)?;
                self.files.reserve()?;
                Ok(Shared::try_new(node)?)
            },
            |metadata, node| {
                if matches!(new, New::File) && metadata.volume.services.journal.is_some() {
                    let done = node.unfinished();
                    node.finish(&done, UsnReason::FILE_CREATE);
                }
                self.files.open(node)
            },
        )?
    }

    /// Creates an empty file and opens it. `time` becomes all its times.
    ///
    /// The file gets the security descriptor that Windows makes from the one of
    /// the directory.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::AlreadyExists`] if the path exists, and another error
    /// if the name is invalid or the volume has no space.
    pub fn create_file<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        time: NtfsTime,
    ) -> Result<NtfsHandle> {
        self.create_new(fs, path, &New::File, time)
    }

    /// Creates an empty directory. `time` becomes all its times.
    ///
    /// # Errors
    ///
    /// See [`create_file`](Self::create_file).
    pub fn create_directory<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        time: NtfsTime,
    ) -> Result<()> {
        self.create_new(fs, path, &New::Directory, time).map(drop)
    }

    /// Creates a symbolic link. `target` is a path from the directory of the link,
    /// or an absolute path that starts with a drive letter or a server.
    /// `is_directory` tells whether the target is a directory, because Windows
    /// needs that.
    ///
    /// # Errors
    ///
    /// See [`create_file`](Self::create_file). An empty or too long target gives
    /// [`NtfsError::InvalidName`].
    pub fn create_symbolic_link<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        target: &str,
        is_directory: bool,
        time: NtfsTime,
    ) -> Result<()> {
        let new = New::Link {
            value: symbolic_link(target)?,
            is_directory,
        };
        self.create_new(fs, path, &new, time).map(drop)
    }

    /// Creates a junction, a directory that leads to another one. `target` is an
    /// absolute path that starts with a drive letter.
    ///
    /// # Errors
    ///
    /// See [`create_symbolic_link`](Self::create_symbolic_link).
    pub fn create_junction<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        target: &str,
        time: NtfsTime,
    ) -> Result<()> {
        let new = New::Link {
            value: junction(target)?,
            is_directory: true,
        };
        self.create_new(fs, path, &new, time).map(drop)
    }

    /// Gives the file `existing` a second name.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::IsADirectory`] for a directory,
    /// [`NtfsError::TooManyLinks`] if the file has 1024 names, and the errors of
    /// [`create_file`](Self::create_file).
    pub fn create_hard_link<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        existing: &str,
        path: &str,
        time: NtfsTime,
    ) -> Result<()> {
        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let (_, mut inode) = volume.find_file(fs, existing)?;
                if inode.is_directory() {
                    return Err(NtfsError::IsADirectory);
                }
                // A new name can be two names.
                if inode.of_kind(kind::FILE_NAME).count() + 2 > MAX_LINKS {
                    return Err(NtfsError::TooManyLinks);
                }
                let (location, name) = volume.find_place(fs, path)?;
                if volume.find_in(fs, location.number(), &name)?.is_some() {
                    return Err(NtfsError::AlreadyExists);
                }
                volume.add_name(fs, location.number(), &mut inode, &name, time)?;
                touch(&mut inode, time, false);
                let reason = UsnReason::HARD_LINK_CHANGE | UsnReason::CLOSE;
                volume.log(fs, &mut inode, reason, time)?;
                volume.store_inode(fs, &mut inode)?;
                volume.update_entries(fs, &inode)?;
                volume.update_entries_of(fs, location.number())
            },
            |_, ()| (),
        )
    }

    /// Removes a name of a file. The file goes with its last name, and its open
    /// handles can still use the data.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::IsADirectory`] for a directory, and another error if
    /// the file does not exist or its structures are damaged.
    pub fn remove_file<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        time: NtfsTime,
    ) -> Result<()> {
        self.remove(fs, path, false, time)
    }

    /// Removes an empty directory, a junction, or a symbolic link to a directory.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::DirectoryNotEmpty`] if it has entries,
    /// [`NtfsError::NotADirectory`] for a file, and [`NtfsError::InvalidName`] for
    /// the root directory.
    pub fn remove_directory<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        time: NtfsTime,
    ) -> Result<()> {
        self.remove(fs, path, true, time)
    }

    fn remove<T: Disk>(
        &self,
        fs: &mut T,
        path: &str,
        is_directory: bool,
        time: NtfsTime,
    ) -> Result<()> {
        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let (location, found) = volume.find_path(fs, path)?;
                let found = found.ok_or(NtfsError::InvalidName)?;
                if is_system(&location, record_number(found.reference)) {
                    return Err(NtfsError::SystemFile);
                }
                let inode = volume.load_reference(fs, found.reference)?;
                match (is_directory, inode.is_directory()) {
                    (true, false) => return Err(not_a_directory()),
                    (false, true) => return Err(NtfsError::IsADirectory),
                    _ => volume.check_removable(fs, &inode)?,
                }
                let is_open = |reference| self.is_open(reference);
                let parent = location.number();
                let detached = metadata.remove(fs, &found, parent, time, is_open)?;
                Ok((inode.reference(), detached))
            },
            |metadata, (reference, detached)| self.detach(metadata, reference, detached),
        )
    }

    fn is_open(&self, reference: u64) -> bool {
        self.files
            .is_open(|node| node.place() == Place::Linked(reference))
    }

    /// Tells the handles of a removed file where it is now.
    fn detach(&self, metadata: &mut Metadata, reference: u64, detached: Option<Inode>) {
        let Some(inode) = detached else {
            return;
        };
        let place = metadata.detach(inode);
        self.files.for_each(|node| {
            if node.place() == Place::Linked(reference) {
                node.set_place(place);
            }
        });
    }

    /// Changes the times and the attributes of a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or a write fails.
    pub fn set_attributes<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        change: &NtfsAttributeChange,
        time: NtfsTime,
    ) -> Result<()> {
        const CHANGEABLE: Flags = Flags::READ_ONLY
            .union(Flags::HIDDEN)
            .union(Flags::SYSTEM)
            .union(Flags::ARCHIVE)
            .union(Flags::TEMPORARY)
            .union(Flags::OFFLINE)
            .union(Flags::NOT_CONTENT_INDEXED);

        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let (_, mut inode) = volume.find_file(fs, path)?;
                let old = file_attributes(&inode);
                touch(&mut inode, time, false);
                let damaged = inode.damaged("it has no standard information");
                let information = inode.value_mut(kind::STANDARD_INFORMATION, &[]);
                let information = information
                    .filter(|value| value.len() >= 48)
                    .ok_or(damaged)?;
                let times = [
                    (0, change.created),
                    (8, change.modified),
                    (24, change.accessed),
                ];
                for (at, time) in times {
                    if let Some(time) = time {
                        put(information, at, &time.nt_timestamp().to_le_bytes());
                    }
                }
                let flags = old.difference(change.clear & CHANGEABLE) | (change.set & CHANGEABLE);
                // This flag is only for a file without another one.
                let flags = flags.difference(Flags::NORMAL);
                put(information, 32, &flags.bits().to_le_bytes());
                let reason = UsnReason::BASIC_INFO_CHANGE | UsnReason::CLOSE;
                volume.log(fs, &mut inode, reason, time)?;
                volume.store_inode(fs, &mut inode)?;
                volume.update_entries(fs, &inode)
            },
            |_, ()| (),
        )
    }

    /// Moves a file or directory to a new path. The handles stay valid.
    ///
    /// With `replace`, a file can take the place of a file, and a directory the
    /// place of an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::AlreadyExists`] if `to` exists and `replace` is not
    /// set, [`NtfsError::MoveIntoItself`] if `to` is below `from`, and another
    /// error if the move is not possible.
    pub fn rename<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        from: &str,
        to: &str,
        replace: bool,
        time: NtfsTime,
    ) -> Result<()> {
        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                metadata.volume.time = time;
                let volume = &metadata.volume;
                let (source_location, source) = volume.find_path(fs, from)?;
                let source = source.ok_or(NtfsError::InvalidName)?;
                if is_system(&source_location, record_number(source.reference)) {
                    return Err(NtfsError::SystemFile);
                }
                let (location, name) = volume.find_place(fs, to)?;
                if location.way.contains(&record_number(source.reference)) {
                    return Err(NtfsError::MoveIntoItself);
                }
                let (old_parent, parent) = (source_location.number(), location.number());
                let inode = volume.load_reference(fs, source.reference)?;
                let mut target = volume.find_in(fs, parent, &name)?;
                let is_same_name = old_parent == parent
                    && target.as_ref().is_some_and(|target| {
                        target.reference == source.reference
                            && is_same_link(&target.key, &source.key)
                    });
                if is_same_name
                    && let Some(found) = target.take()
                    && super::index::key_name(&found.key) == name
                {
                    return Ok(None);
                }

                let mut replaced = None;
                if let Some(target) = &target {
                    if !replace {
                        return Err(NtfsError::AlreadyExists);
                    }
                    if is_system(&location, record_number(target.reference)) {
                        return Err(NtfsError::SystemFile);
                    }
                    let other = volume.load_reference(fs, target.reference)?;
                    match (inode.is_directory(), other.is_directory()) {
                        (true, false) => return Err(not_a_directory()),
                        (false, true) => return Err(NtfsError::IsADirectory),
                        _ => volume.check_removable(fs, &other)?,
                    }
                    let is_open = |reference| self.is_open(reference);
                    let detached = metadata.remove(fs, target, parent, time, is_open)?;
                    replaced = Some((other.reference(), detached));
                }
                metadata.move_name(fs, &source, (old_parent, parent), &name, time)?;
                Ok(replaced)
            },
            |metadata, replaced| {
                if let Some((reference, detached)) = replaced {
                    self.detach(metadata, reference, detached);
                }
            },
        )
    }

    /// Creates an empty alternate data stream of a file or directory, and opens
    /// it.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::AlreadyExists`] if the file has the stream, and
    /// another error if the name is invalid or the volume has no space.
    pub fn create_stream<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        stream: &str,
        time: NtfsTime,
    ) -> Result<NtfsHandle> {
        let name = encode_stream_name(stream)?;
        if name.is_empty() {
            return Err(NtfsError::InvalidName);
        }
        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let (_, mut inode) = volume.find_file(fs, path)?;
                if volume.find_stream(&inode, &name).is_some() {
                    return Err(NtfsError::AlreadyExists);
                }
                let data = Attribute::resident(kind::DATA, try_to_vec(&name)?, Vec::new());
                volume.add_attribute(&mut inode, data)?;
                volume.store_streams(fs, &mut inode, time)?;
                let content = Content::of(volume, fs, &inode, &name)?;
                let node = Node::new(self.locks, inode.reference(), (&name, false), content)?;
                self.files.reserve()?;
                Ok(Shared::try_new(node)?)
            },
            |_, node| self.files.open(node),
        )?
    }

    /// Removes an alternate data stream. Its open handles can still use the data.
    ///
    /// # Errors
    ///
    /// Returns [`NtfsError::NotFound`] if the file does not have the stream.
    pub fn remove_stream<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        stream: &str,
        time: NtfsTime,
    ) -> Result<()> {
        let name = encode_stream_name(stream)?;
        if name.is_empty() {
            return Err(NtfsError::InvalidName);
        }
        let time = time.nt_timestamp();
        self.change(
            fs,
            |metadata, fs| {
                let volume = &mut metadata.volume;
                volume.time = time;
                let (_, mut inode) = volume.find_file(fs, path)?;
                let index = volume
                    .find_stream(&inode, &name)
                    .ok_or(NtfsError::NotFound)?;
                let removed = inode.attributes.remove(index);
                volume.store_streams(fs, &mut inode, time)?;
                let reference = inode.reference();
                let is_open = self.files.is_open(|node| {
                    node.place() == Place::Linked(reference) && node.name == removed.name
                });
                let name = try_to_vec(&removed.name)?;
                let mut detached = Inode::new(inode.number, Vec::new());
                try_push(&mut detached.attributes, removed)?;
                if is_open {
                    metadata.detached.try_reserve(1)?;
                } else {
                    volume.free_attributes(&detached)?;
                }
                Ok((reference, name, is_open.then_some(detached)))
            },
            |metadata, (reference, name, detached)| {
                let place = match detached {
                    Some(inode) => metadata.detach(inode),
                    None => Place::Closed,
                };
                self.files.for_each(|node| {
                    if node.place() == Place::Linked(reference) && node.name == name {
                        node.set_place(place);
                    }
                });
            },
        )
    }

    /// Returns the alternate data streams of a file or directory.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or cannot be read.
    pub fn streams<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<Vec<NtfsStream>> {
        let metadata = self.metadata.share();
        let volume = &metadata.volume;
        let inode = match volume.find_path(fs, path)? {
            (_, Some(found)) => volume.load_reference(fs, found.reference)?,
            (_, None) => volume.load_inode(fs, ROOT_RECORD)?,
        };
        let mut streams = Vec::new();
        for data in inode
            .of_kind(kind::DATA)
            .filter(|data| !data.name.is_empty())
        {
            let stream = NtfsStream {
                name: utf16_to_string(utf16le_units(&data.name))?,
                size: data.size(),
            };
            try_push(&mut streams, stream)?;
        }
        Ok(streams)
    }
}

impl Metadata {
    /// Gives a file another name, and removes the one of `source`.
    fn move_name<T: Disk>(
        &mut self,
        fs: &mut T,
        source: &Found,
        (old_parent, parent): (u64, u64),
        name: &[u8],
        time: u64,
    ) -> Result<()> {
        let volume = &mut self.volume;
        let mut inode = volume.load_reference(fs, source.reference)?;
        volume.log_name(
            fs,
            &mut inode,
            &source.key,
            UsnReason::RENAME_OLD_NAME,
            time,
        )?;
        if old_parent == parent {
            volume.remove_name(fs, &mut inode, &source.key, time)?;
            volume.add_name(fs, parent, &mut inode, name, time)?;
        } else {
            // The writes go in this order, so the file always has a name.
            volume.add_name(fs, parent, &mut inode, name, time)?;
            volume.store_inode(fs, &mut inode)?;
            volume.remove_name(fs, &mut inode, &source.key, time)?;
        }
        touch(&mut inode, time, false);
        let reason = UsnReason::RENAME_NEW_NAME | UsnReason::CLOSE;
        let mut names = inode.of_kind(kind::FILE_NAME).filter_map(Attribute::value);
        let new = names.find(|key| super::index::key_name(key) == name);
        let new = try_to_vec(new.unwrap_or(&source.key))?;
        drop(names);
        volume.log_name(fs, &mut inode, &new, reason, time)?;
        volume.store_inode(fs, &mut inode)?;
        volume.update_entries(fs, &inode)?;
        volume.update_entries_of(fs, parent)?;
        if old_parent != parent {
            volume.update_entries_of(fs, old_parent)?;
        }
        Ok(())
    }
}

/// Whether two names of one file in one directory are the long and the short
/// form of each other, or the same.
fn is_same_link(left: &[u8], right: &[u8]) -> bool {
    use super::directory::namespace::{LONG, SHORT};

    let spaces = [left.get(65), right.get(65)];
    super::index::key_name(left) == super::index::key_name(right)
        || spaces == [Some(&LONG), Some(&SHORT)]
        || spaces == [Some(&SHORT), Some(&LONG)]
}

impl Volume {
    /// The index of a stream in the attributes of a file.
    fn find_stream(&self, inode: &Inode, name: &[u8]) -> Option<usize> {
        inode.attributes.iter().position(|attribute| {
            attribute.kind == kind::DATA
                && self
                    .compare_names_without_case(&attribute.name, name)
                    .is_eq()
        })
    }

    /// Stores a file that got or lost a stream.
    fn store_streams<T: Disk>(&mut self, fs: &mut T, inode: &mut Inode, time: u64) -> Result<()> {
        touch(inode, time, false);
        let reason = UsnReason::STREAM_CHANGE | UsnReason::CLOSE;
        self.log(fs, inode, reason, time)?;
        self.store_inode(fs, inode)?;
        self.update_entries(fs, inode)
    }
}
