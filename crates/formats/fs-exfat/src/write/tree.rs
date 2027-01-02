//! Changes to the tree: create, remove and move files and directories.

use alloc::vec::Vec;

use fsmnt_parser_core::io::{Rank, Staged};
use fsmnt_parser_core::memory::try_path_names;

use super::directory::{Directory, IN_USE, Located, Place};
use super::file::{ExFatHandle, Node, SetPlace};
use super::set::{DataPlace, EntrySet, NewName, SlotBytes, is_forbidden};
use super::stream::Stream;
use super::{ExFatWriter, Metadata};
use crate::dir_entry::{DIR_ENTRY_SIZE, ENTRY_TYPE_VOLUME_LABEL, ExFatFileAttributes};
use crate::error::{ExFatError, Result};
use crate::io::{Read, Seek, Write};
use crate::time::ExFatTimestamp;

/// The attributes that [`ExFatWriter::set_attributes`] changes. `None` and an
/// empty set keep the values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExFatAttributeChange {
    /// New creation time.
    pub created: Option<ExFatTimestamp>,
    /// New time of the last content change.
    pub modified: Option<ExFatTimestamp>,
    /// New time of the last access. exFAT stores it in steps of two seconds.
    pub accessed: Option<ExFatTimestamp>,
    /// Attributes to set. The directory attribute cannot change.
    pub set: ExFatFileAttributes,
    /// Attributes to clear, with the same limit.
    pub clear: ExFatFileAttributes,
}

impl Default for ExFatAttributeChange {
    fn default() -> Self {
        Self {
            created: None,
            modified: None,
            accessed: None,
            set: ExFatFileAttributes::empty(),
            clear: ExFatFileAttributes::empty(),
        }
    }
}

/// Splits a path into names.
pub(super) fn components(path: &str) -> Result<Vec<&str>> {
    Ok(try_path_names(path, &['/', '\\'])?)
}

impl ExFatWriter {
    /// Creates an empty file and opens it. `time` becomes all its times.
    ///
    /// # Errors
    ///
    /// Returns [`ExFatError::AlreadyExists`] if the path exists, and another error
    /// if the name is invalid or the directory has no space.
    pub fn create_file<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        time: ExFatTimestamp,
    ) -> Result<ExFatHandle> {
        // The file must not exist already when an allocation fails.
        let handle = self.new_handle()?;
        self.create_at(fs, &handle, path, time)?;
        Ok(handle)
    }

    /// Creates an empty file for a handle of [`new_handle`](Self::new_handle).
    ///
    /// # Errors
    ///
    /// Returns [`ExFatError::UnknownHandle`] if the handle has a file already. See
    /// also [`create_file`](Self::create_file).
    pub fn create_at<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &ExFatHandle,
        path: &str,
        time: ExFatTimestamp,
    ) -> Result<()> {
        let node = self.node(handle)?;
        self.metadata
            .lock()
            .create_file(&mut self.stage.on(fs), node, path, time)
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
        time: ExFatTimestamp,
    ) -> Result<()> {
        self.metadata
            .lock()
            .create_directory(&mut self.stage.on(fs), path, time)
    }

    /// Removes a file. Its open handles can still use the data.
    ///
    /// # Errors
    ///
    /// Returns [`ExFatError::IsADirectory`] for a directory, and another error
    /// if the file does not exist or its clusters are damaged.
    pub fn remove_file<T: Read + Write + Seek>(&self, fs: &mut T, path: &str) -> Result<()> {
        self.metadata
            .lock()
            .remove_file(&mut self.stage.on(fs), path)
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`ExFatError::DirectoryNotEmpty`] if it has entries,
    /// [`ExFatError::NotADirectory`] for a file, and [`ExFatError::InvalidName`]
    /// for the root directory.
    pub fn remove_directory<T: Read + Write + Seek>(&self, fs: &mut T, path: &str) -> Result<()> {
        self.metadata
            .lock()
            .remove_directory(&mut self.stage.on(fs), path)
    }

    /// Changes the times and the attributes of a file or directory.
    ///
    /// The root directory has no attributes, so it ignores the change.
    ///
    /// # Errors
    ///
    /// Returns an error if the path does not exist or a write fails.
    pub fn set_attributes<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        change: &ExFatAttributeChange,
    ) -> Result<()> {
        self.metadata
            .lock()
            .set_attributes(&mut self.stage.on(fs), path, change)
    }

    /// Changes the label of the volume. An empty text removes it.
    ///
    /// # Errors
    ///
    /// Returns [`ExFatError::InvalidName`] if the label has more than 11 UTF-16 code units
    /// or a character that a name cannot have, and another error if the root directory has
    /// no space.
    pub fn set_label<T: Read + Write + Seek>(&self, fs: &mut T, label: &str) -> Result<()> {
        self.metadata
            .lock()
            .set_label(&mut self.stage.on(fs), label)
    }

    /// Moves a file or directory to a new path. The handles stay valid.
    ///
    /// With `replace`, a file can take the place of a file, and a directory the
    /// place of an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`ExFatError::AlreadyExists`] if `to` exists and `replace` is not
    /// set, [`ExFatError::MoveIntoItself`] if `to` is below `from`, and another
    /// error if the move is not possible.
    pub fn rename<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<()> {
        self.metadata
            .lock()
            .rename(&mut self.stage.on(fs), from, to, replace)
    }
}

/// Makes the slot of a label. It is not in use if the label is empty.
fn label_slot(label: &str) -> Result<SlotBytes> {
    if label.contains(is_forbidden) {
        return Err(ExFatError::InvalidName);
    }
    let mut slot = [0; DIR_ENTRY_SIZE];
    slot[0] = ENTRY_TYPE_VOLUME_LABEL;
    let (units, _) = slot[2..24].as_chunks_mut::<2>();
    let mut places = units.iter_mut();
    let mut count = 0;
    for unit in label.encode_utf16() {
        *places.next().ok_or(ExFatError::InvalidName)? = unit.to_le_bytes();
        count += 1;
    }
    slot[1] = count;
    if count == 0 {
        slot[0] &= !IN_USE;
    }
    Ok(slot)
}

impl Metadata {
    fn set_label<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        label: &str,
    ) -> Result<()> {
        let slot = label_slot(label)?;
        if let Some(offset) = self.find_label(fs)? {
            return self.change(fs, |_, fs| Ok(fs.put(Rank::Head, offset, &slot)?));
        }
        if label.is_empty() {
            return Ok(());
        }
        let mut root = self.root_directory();
        let mut place = self.find_place(fs, &root, 1, &[])?;
        self.change(fs, |volume, fs| {
            volume.reserve(fs, &mut root, &mut place)?;
            Self::store_label(fs, &place, &slot)
        })
    }

    fn create_file<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        path: &str,
        time: ExFatTimestamp,
    ) -> Result<()> {
        if !node.is_new() {
            return Err(ExFatError::UnknownHandle);
        }
        let (mut directory, name) = self.new_name(fs, path)?;
        let mut set = EntrySet::new(&name, ExFatFileAttributes::ARCHIVE, time)?;
        let mut place = self.find_place(fs, &directory, set.slots().len(), &[])?;
        self.change(fs, |volume, fs| {
            volume.reserve(fs, &mut directory, &mut place)?;
            let slots = volume.store(fs, &place, &mut set)?;
            node.set_place(SetPlace::At(slots));
            Ok(())
        })
    }

    fn create_directory<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        path: &str,
        time: ExFatTimestamp,
    ) -> Result<()> {
        let (mut directory, name) = self.new_name(fs, path)?;
        let mut set = EntrySet::new(&name, ExFatFileAttributes::DIRECTORY, time)?;
        let place = self.find_place(fs, &directory, set.slots().len(), &[])?;
        self.change(fs, |volume, fs| {
            // An extension of the parent is useless without the new cluster.
            if volume.clusters_for(&place)? >= volume.space.bitmap.free_count() {
                return Err(ExFatError::DiskFull);
            }
            let mut stream = Stream::empty();
            stream.grow_with_zeros(&mut volume.space, fs, 1)?;
            let size = volume.space.bytes(1);
            set.set_data(DataPlace {
                first: stream.first(),
                contiguous: true,
                size,
                valid: size,
            });
            let result = volume.add_set(fs, &mut directory, place, &mut set);
            if result.is_err() {
                // No entry set uses the cluster. Report the first error.
                let _ = stream.cut(&mut volume.space, fs, 0);
            }
            result
        })
    }

    fn add_set<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        directory: &mut Directory,
        mut place: Place,
        set: &mut EntrySet,
    ) -> Result<()> {
        self.reserve(fs, directory, &mut place)?;
        self.store(fs, &place, set).map(|_| ())
    }

    /// Checks that `path` is a new name, and finds its directory.
    fn new_name<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<(Directory, NewName)> {
        let components = components(path)?;
        // The root directory exists always.
        let (name, parent) = components.split_last().ok_or(ExFatError::AlreadyExists)?;
        let directory = self.directory(fs, parent, None)?;
        if self.lookup(fs, &directory, name)?.is_some() {
            return Err(ExFatError::AlreadyExists);
        }
        Ok((directory, self.parse_name(name)?))
    }

    fn parse_name(&self, name: &str) -> Result<NewName> {
        let upcase = self
            .exfat
            .upcase_table()
            .ok_or(ExFatError::MetadataNotLoaded)?;
        NewName::parse(name, upcase)
    }

    fn remove_file<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        path: &str,
    ) -> Result<()> {
        let entry = self.find(fs, path)?.ok_or(ExFatError::IsADirectory)?;
        if entry.set.is_directory() {
            return Err(ExFatError::IsADirectory);
        }
        self.remove(fs, &entry)
    }

    fn remove_directory<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        path: &str,
    ) -> Result<()> {
        let entry = self.find(fs, path)?.ok_or(ExFatError::InvalidName)?;
        if !entry.set.is_directory() {
            return Err(ExFatError::NotADirectory);
        }
        self.check_empty(fs, &entry)?;
        self.remove(fs, &entry)
    }

    /// Finds the entry set of a path. The root directory has none.
    fn find<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<Option<Located>> {
        let components = components(path)?;
        let Some((name, parent)) = components.split_last() else {
            return Ok(None);
        };
        let directory = self.directory(fs, parent, None)?;
        let entry = self.lookup(fs, &directory, name)?;
        entry.ok_or(ExFatError::NotFound).map(Some)
    }

    fn check_empty<T: Read + Seek>(&self, fs: &mut T, entry: &Located) -> Result<()> {
        let stream = self.stream_of(&entry.set)?;
        if self.is_empty(fs, &stream)? {
            Ok(())
        } else {
            Err(ExFatError::DirectoryNotEmpty)
        }
    }

    fn remove<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        entry: &Located,
    ) -> Result<()> {
        self.check_clusters(fs, entry)?;
        self.change(fs, |volume, fs| {
            Self::erase(fs, entry)?;
            volume.release(fs, entry)
        })
    }

    fn set_attributes<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        path: &str,
        change: &ExFatAttributeChange,
    ) -> Result<()> {
        let Some(entry) = self.find(fs, path)? else {
            return Ok(());
        };
        self.change(fs, |volume, fs| {
            volume.forget_stamp(entry.slots[0]);
            Self::edit_set(fs, Rank::Head, &entry.slots, |set| {
                if let Some(created) = change.created {
                    set.set_created(created);
                }
                if let Some(modified) = change.modified {
                    set.set_modified(modified);
                }
                if let Some(accessed) = change.accessed {
                    set.set_accessed(accessed);
                }
                let changeable = ExFatFileAttributes::DIRECTORY.complement();
                set.change_attributes(change.set & changeable, change.clear & changeable);
            })
        })
    }

    fn rename<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<()> {
        let (from, to) = (components(from)?, components(to)?);
        let (from_name, from_parent) = from.split_last().ok_or(ExFatError::InvalidName)?;
        let (name, to_parent) = to.split_last().ok_or(ExFatError::InvalidName)?;

        let source_directory = self.directory(fs, from_parent, None)?;
        let source = self
            .lookup(fs, &source_directory, from_name)?
            .ok_or(ExFatError::NotFound)?;
        let moving = if source.set.is_directory() {
            self.stream_of(&source.set)?.first()
        } else {
            None
        };
        let target_directory = self.directory(fs, to_parent, moving)?;
        let mut target = self.lookup(fs, &target_directory, name)?;
        if let Some(found) = target.take_if(|found| found.slots[0] == source.slots[0])
            && found.same_case
        {
            return Ok(());
        }
        let Some(target) = target else {
            return self.move_to_name(fs, &source, None, target_directory, name);
        };
        if !replace {
            return Err(ExFatError::AlreadyExists);
        }
        match (source.set.is_directory(), target.set.is_directory()) {
            (true, false) => return Err(ExFatError::NotADirectory),
            (false, true) => return Err(ExFatError::IsADirectory),
            (true, true) => self.check_empty(fs, &target)?,
            (false, false) => {}
        }
        self.check_clusters(fs, &target)?;
        let has_vendor = |entry: &Located| !entry.set.vendor_entries().is_empty();
        if target.same_case && !has_vendor(&source) && !has_vendor(&target) {
            self.move_over(fs, &source, &target)
        } else {
            self.move_to_name(fs, &source, Some(&target), target_directory, name)
        }
    }

    /// Moves an object to an entry set with the right name. One write changes
    /// it, so the name always has the old or the new data.
    fn move_over<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        source: &Located,
        target: &Located,
    ) -> Result<()> {
        let mut set = source.set.try_clone()?;
        set.take_name(&target.set)?;
        self.change(fs, |volume, fs| {
            let moved = Self::erase(fs, source)
                .and_then(|()| Self::write_head(fs, Rank::Head, &target.slots, &mut set));
            if let Err(error) = moved {
                return Err(volume.undo_move(fs, &[source, target], error));
            }
            volume.release(fs, target)?;
            volume.move_node(source.slots[0], target.slots);
            Ok(())
        })
    }

    /// Moves an object to a new entry set, and removes `target`, which has the
    /// same name in another case.
    fn move_to_name<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        source: &Located,
        target: Option<&Located>,
        mut directory: Directory,
        name: &str,
    ) -> Result<()> {
        let mut set = source.set.try_clone()?;
        set.rename(&self.parse_name(name)?)?;
        let both = [source, target.unwrap_or(source)];
        let leaving = &both[..=usize::from(target.is_some())];
        let mut place = self.find_place(fs, &directory, set.slots().len(), leaving)?;
        self.change(fs, |volume, fs| {
            volume.reserve(fs, &mut directory, &mut place)?;
            let moved = leaving
                .iter()
                .try_for_each(|entry| Self::erase(fs, entry))
                .and_then(|()| volume.store(fs, &place, &mut set));
            let slots = match moved {
                Ok(slots) => slots,
                Err(error) => return Err(volume.undo_move(fs, leaving, error)),
            };
            // The new entry set can have the slots of the old target.
            if let Some(target) = target {
                volume.release(fs, target)?;
            }
            volume.move_node(source.slots[0], slots);
            Ok(())
        })
    }

    /// Writes the old entry sets again after a failed move, and returns its
    /// error.
    fn undo_move<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        entries: &[&Located],
        error: ExFatError,
    ) -> ExFatError {
        for entry in entries {
            // The source fails already, so a second error tells nothing new.
            let _ = self.restore(fs, entry);
        }
        error
    }
}
