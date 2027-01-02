//! Changes to the tree: create, remove and move files and directories.

use alloc::vec::Vec;

use fsmnt_parser_core::io::{Rank, Staged};
use fsmnt_parser_core::memory::try_path_names;
use zerocopy::{FromZeros, IntoBytes};

use super::directory::{Located, Place};
use super::file::{EntryPlace, FatHandle, Node};
use super::name::NewName;
use super::slots::Directory;
use super::{FatWriter, Metadata, read_at, write_at, write_zeros};
use crate::dir_entry::{
    DIR_ENTRY_DELETED, DIR_ENTRY_SIZE, DirFileEntryData, FatAttributes, SFN_SIZE,
};
use crate::error::{FatError, Result};
use crate::fat::FatType;
use crate::io::{Read, Seek, Write};
use crate::time::FatTime;

/// The attributes that [`FatWriter::set_attributes`] changes. `None` and an
/// empty set keep the values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FatAttributeChange {
    /// New creation time.
    pub created: Option<FatTime>,
    /// New time of the last content change.
    pub modified: Option<FatTime>,
    /// New time of the last access. FAT stores only the date.
    pub accessed: Option<FatTime>,
    /// Attributes to set. Only read-only, hidden, system and archive can change.
    pub set: FatAttributes,
    /// Attributes to clear, with the same limit.
    pub clear: FatAttributes,
}

impl Default for FatAttributeChange {
    fn default() -> Self {
        Self {
            created: None,
            modified: None,
            accessed: None,
            set: FatAttributes::empty(),
            clear: FatAttributes::empty(),
        }
    }
}

/// What the boot sector has if the volume has no label.
const NO_LABEL: &[u8; SFN_SIZE] = b"NO NAME    ";

/// Splits a path into names.
pub(super) fn components(path: &str) -> Result<Vec<&str>> {
    Ok(try_path_names(path, &['/', '\\'])?)
}

/// The bytes of a label, as an entry and the boot sector store it.
fn label_bytes(label: &str) -> Result<[u8; SFN_SIZE]> {
    let is_valid =
        |byte: u8| matches!(byte, b' '..=b'~') && !br#""*+,./:;<=>?[\]|"#.contains(&byte);
    if label.len() > SFN_SIZE || label.starts_with(' ') || !label.bytes().all(is_valid) {
        return Err(FatError::InvalidName);
    }
    let mut bytes = [b' '; SFN_SIZE];
    bytes[..label.len()].copy_from_slice(label.as_bytes());
    bytes.make_ascii_uppercase();
    Ok(bytes)
}

/// A move to check and to run.
struct Move<'n> {
    source: Located,
    source_directory: Directory,
    target: Option<Located>,
    target_directory: Directory,
    name: &'n str,
}

impl FatWriter {
    /// Creates an empty file and opens it. `time` becomes all its times.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::AlreadyExists`] if the path exists, and another error
    /// if the name is invalid or the directory has no space.
    pub fn create_file<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        path: &str,
        time: FatTime,
    ) -> Result<FatHandle> {
        // The file must not exist already when an allocation fails.
        let handle = self.new_handle()?;
        self.create_at(fs, &handle, path, time)?;
        Ok(handle)
    }

    /// Creates an empty file for a handle of [`new_handle`](Self::new_handle).
    ///
    /// # Errors
    ///
    /// Returns [`FatError::UnknownHandle`] if the handle has a file already. See
    /// also [`create_file`](Self::create_file).
    pub fn create_at<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        handle: &FatHandle,
        path: &str,
        time: FatTime,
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
        time: FatTime,
    ) -> Result<()> {
        self.metadata
            .lock()
            .create_directory(&mut self.stage.on(fs), path, time)
    }

    /// Removes a file. Its open handles can still use the data.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::IsADirectory`] for a directory, and another error if
    /// the file does not exist or its clusters are damaged.
    pub fn remove_file<T: Read + Write + Seek>(&self, fs: &mut T, path: &str) -> Result<()> {
        self.metadata
            .lock()
            .remove_file(&mut self.stage.on(fs), path)
    }

    /// Removes an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::DirectoryNotEmpty`] if it has entries,
    /// [`FatError::NotADirectory`] for a file, and [`FatError::InvalidName`] for
    /// the root directory.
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
        change: &FatAttributeChange,
    ) -> Result<()> {
        self.metadata
            .lock()
            .set_attributes(&mut self.stage.on(fs), path, change)
    }

    /// Changes the label of the volume, also in the boot sector and its copy. An empty
    /// text removes it. Small letters become capital letters, as Windows stores them.
    ///
    /// `time` becomes the time of the entry in the root directory.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::InvalidName`] if the label has more than 11 characters or one
    /// that FAT does not permit. This writer permits only ASCII, because the code page of
    /// the volume is not known. Returns another error if the root directory has no space.
    pub fn set_label<T: Read + Write + Seek>(
        &self,
        fs: &mut T,
        label: &str,
        time: FatTime,
    ) -> Result<()> {
        self.metadata
            .lock()
            .set_label(&mut self.stage.on(fs), label, time)
    }

    /// Moves a file or directory to a new path. The handles stay valid.
    ///
    /// With `replace`, a file can take the place of a file, and a directory the
    /// place of an empty directory.
    ///
    /// # Errors
    ///
    /// Returns [`FatError::AlreadyExists`] if `to` exists and `replace` is not
    /// set, [`FatError::MoveIntoItself`] if `to` is below `from`, and another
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

impl Metadata {
    fn create_file<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        node: &Node,
        path: &str,
        time: FatTime,
    ) -> Result<()> {
        if !node.is_new() {
            return Err(FatError::UnknownHandle);
        }
        let (_, name, place) = self.prepare_new(fs, path)?;
        let data = new_entry(FatAttributes::ARCHIVE, time);
        self.change(fs, |volume, fs| {
            let offset = volume.add_entry(fs, place, &name, data)?;
            node.set_place(EntryPlace::At(offset));
            Ok(())
        })
    }

    fn create_directory<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        path: &str,
        time: FatTime,
    ) -> Result<()> {
        let (directory, name, place) = self.prepare_new(fs, path)?;
        self.change(fs, |volume, fs| {
            // An extension of the parent is useless without the new cluster.
            if volume.clusters_for(&place)? >= volume.table.free_count() {
                return Err(FatError::DiskFull);
            }
            let cluster = volume.table.allocate(fs, 1, None)?.first;
            let mut data = new_entry(FatAttributes::DIRECTORY, time);
            data.set_first_cluster(Some(cluster));
            let result = volume
                .fill_directory(fs, cluster, directory, &data)
                .and_then(|()| volume.add_entry(fs, place, &name, data));
            if let Err(error) = result {
                // No entry uses the cluster. Report the first error.
                let _ = volume.table.free_chain(fs, cluster);
                return Err(error);
            }
            Ok(())
        })
    }

    /// Checks that `path` is a new name, and finds its place.
    fn prepare_new<T: Read + Seek>(
        &self,
        fs: &mut T,
        path: &str,
    ) -> Result<(Directory, NewName, Place)> {
        let components = components(path)?;
        // The root directory exists always.
        let (name, parent) = components.split_last().ok_or(FatError::AlreadyExists)?;
        let directory = self.directory(fs, parent, None)?;
        if self.lookup(fs, directory, name)?.is_some() {
            return Err(FatError::AlreadyExists);
        }
        let name = NewName::parse(name)?;
        let place = self.find_place(fs, directory, &name, &[])?;
        Ok((directory, name, place))
    }

    /// Writes the entry of a new object, and returns its offset.
    fn add_entry<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        mut place: Place,
        name: &NewName,
        data: DirFileEntryData,
    ) -> Result<u64> {
        self.reserve(fs, &mut place)?;
        self.store(fs, &place, name, data)
    }

    /// Writes the content of a new directory: `.` and `..`.
    fn fill_directory<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        cluster: u32,
        parent: Directory,
        entry: &DirFileEntryData,
    ) -> Result<()> {
        let start = self.fat.cluster_offset(cluster)?;
        write_zeros(fs, start, u64::from(self.fat.cluster_size()))?;
        let mut dot = entry.clone();
        dot.name = *b".          ";
        let mut dot_dot = entry.clone();
        dot_dot.name = *b"..         ";
        dot_dot.set_first_cluster(self.parent_cluster(parent));
        write_at(fs, start, [dot, dot_dot].as_bytes())
    }

    /// The cluster that `..` states. The root directory is 0, also on FAT32.
    fn parent_cluster(&self, parent: Directory) -> Option<u32> {
        match parent {
            Directory::Chain(cluster) if parent != self.root() => Some(cluster),
            _ => None,
        }
    }

    fn remove_file<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        path: &str,
    ) -> Result<()> {
        let entry = self.find(fs, path)?.ok_or(FatError::IsADirectory)?;
        if entry.data.is_directory() {
            return Err(FatError::IsADirectory);
        }
        self.remove(fs, &entry)
    }

    fn remove_directory<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        path: &str,
    ) -> Result<()> {
        let entry = self.find(fs, path)?.ok_or(FatError::InvalidName)?;
        if !entry.data.is_directory() {
            return Err(FatError::NotADirectory);
        }
        self.check_empty(fs, &entry)?;
        self.remove(fs, &entry)
    }

    /// Finds the entry of a path. The root directory has none.
    fn find<T: Read + Seek>(&self, fs: &mut T, path: &str) -> Result<Option<Located>> {
        let components = components(path)?;
        let Some((name, parent)) = components.split_last() else {
            return Ok(None);
        };
        let directory = self.directory(fs, parent, None)?;
        let entry = self.lookup(fs, directory, name)?;
        entry.ok_or(FatError::NotFound).map(Some)
    }

    fn check_empty<T: Read + Seek>(&self, fs: &mut T, entry: &Located) -> Result<()> {
        match self.first_cluster(&entry.data)? {
            Some(cluster) if !self.is_empty(fs, Directory::Chain(cluster))? => {
                Err(FatError::DirectoryNotEmpty)
            }
            _ => Ok(()),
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
        change: &FatAttributeChange,
    ) -> Result<()> {
        const CHANGEABLE: FatAttributes = FatAttributes::READ_ONLY
            .union(FatAttributes::HIDDEN)
            .union(FatAttributes::SYSTEM)
            .union(FatAttributes::ARCHIVE);

        let Some(entry) = self.find(fs, path)? else {
            return Ok(());
        };
        self.change(fs, |volume, fs| {
            volume.forget_stamp(entry.offset);
            Self::edit_entry(fs, Rank::Head, entry.offset, |data| {
                if let Some(created) = change.created {
                    data.set_created(created);
                }
                if let Some(modified) = change.modified {
                    data.set_modified(modified);
                }
                if let Some(accessed) = change.accessed {
                    data.access_date = accessed.raw_date().into();
                }
                data.attributes &= !(change.clear & CHANGEABLE).bits();
                data.attributes |= (change.set & CHANGEABLE).bits();
            })
        })
    }

    fn set_label<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        label: &str,
        time: FatTime,
    ) -> Result<()> {
        let bytes = label_bytes(label)?;
        let old = self.find_label(fs)?;
        if label.is_empty() {
            return self.change(fs, |volume, fs| {
                if let Some(offset) = old {
                    fs.put(Rank::Head, offset, &[DIR_ENTRY_DELETED])?;
                }
                volume.write_boot_label(fs, *NO_LABEL)
            });
        }
        let edit = |data: &mut DirFileEntryData| {
            data.name = bytes;
            data.set_modified(time);
        };
        if let Some(offset) = old {
            return self.change(fs, |volume, fs| {
                Self::edit_entry(fs, Rank::Head, offset, edit)?;
                volume.write_boot_label(fs, bytes)
            });
        }
        let mut place = self.find_place(fs, self.root(), &NewName::label(bytes), &[])?;
        self.change(fs, |volume, fs| {
            volume.reserve(fs, &mut place)?;
            let mut data = new_entry(FatAttributes::VOLUME_ID, time);
            edit(&mut data);
            Self::store_label(fs, &place, &data)?;
            volume.write_boot_label(fs, bytes)
        })
    }

    /// Writes the label to the boot sector and its copy, if they have a place for it.
    /// Windows ignores it there, but other tools compare it.
    fn write_boot_label<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        label: [u8; SFN_SIZE],
    ) -> Result<()> {
        // The signature is before the serial number, and the label after it.
        let signature = match self.fat.fat_type() {
            FatType::Fat12 | FatType::Fat16 => 0x26,
            FatType::Fat32 => 0x42,
        };
        for sector in [Some(0), self.fat.backup_boot_sector()]
            .into_iter()
            .flatten()
        {
            let start = u64::from(sector) * u64::from(self.fat.sector_size());
            let mut bytes = [0];
            read_at(fs, start + signature, &mut bytes)?;
            if bytes == [0x29] {
                fs.put(Rank::Head, start + signature + 5, &label)?;
            }
        }
        Ok(())
    }

    fn rename<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<()> {
        let (from, to) = (components(from)?, components(to)?);
        let (from_name, from_parent) = from.split_last().ok_or(FatError::InvalidName)?;
        let (name, to_parent) = to.split_last().ok_or(FatError::InvalidName)?;

        let source_directory = self.directory(fs, from_parent, None)?;
        let source = self
            .lookup(fs, source_directory, from_name)?
            .ok_or(FatError::NotFound)?;
        let moving = self
            .first_cluster(&source.data)?
            .filter(|_| source.data.is_directory());
        let target_directory = self.directory(fs, to_parent, moving)?;
        let mut target = self.lookup(fs, target_directory, name)?;
        if let Some(found) = target.take_if(|found| found.offset == source.offset)
            && found.same_case
        {
            return Ok(());
        }
        if let Some(target) = &target {
            if !replace {
                return Err(FatError::AlreadyExists);
            }
            match (source.data.is_directory(), target.data.is_directory()) {
                (true, false) => return Err(FatError::NotADirectory),
                (false, true) => return Err(FatError::IsADirectory),
                (true, true) => self.check_empty(fs, target)?,
                (false, false) => {}
            }
            self.check_clusters(fs, target)?;
        }
        self.run_move(
            fs,
            Move {
                source,
                source_directory,
                target,
                target_directory,
                name,
            },
        )
    }

    fn run_move<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        plan: Move<'_>,
    ) -> Result<()> {
        let Move {
            source,
            source_directory,
            target,
            target_directory,
            name,
        } = plan;
        let parents = (source_directory, target_directory);

        // An entry with the same name can stay, so the name never disappears.
        if let Some(target) = target.as_ref().filter(|target| target.same_case) {
            return self.change(fs, |volume, fs| {
                let mut data = source.data.clone();
                data.name = target.data.name;
                data.nt_reserved = target.data.nt_reserved;
                Self::erase(fs, &source)?;
                let moved = volume
                    .set_parent(fs, &source, parents)
                    .and_then(|()| Ok(fs.put(Rank::Head, target.offset, data.as_bytes())?));
                if let Err(error) = moved {
                    return Err(volume.undo_move(fs, &[&source, target], parents, error));
                }
                volume.release(fs, target)?;
                volume.move_node(source.offset, target.offset);
                Ok(())
            });
        }

        let name = NewName::parse(name)?;
        let both = [Some(&source), target.as_ref()];
        let both = both.map(|entry| entry.unwrap_or(&source));
        let leaving = &both[..=usize::from(target.is_some())];
        let mut place = self.find_place(fs, target_directory, &name, leaving)?;
        self.change(fs, |volume, fs| {
            volume.reserve(fs, &mut place)?;
            let moved = leaving
                .iter()
                .try_for_each(|entry| Self::erase(fs, entry))
                .and_then(|()| volume.set_parent(fs, &source, parents))
                .and_then(|()| volume.store(fs, &place, &name, source.data.clone()));
            let offset = match moved {
                Ok(offset) => offset,
                Err(error) => return Err(volume.undo_move(fs, leaving, parents, error)),
            };
            // The new entry can have the slot of the old target.
            if let Some(target) = &target {
                volume.release(fs, target)?;
            }
            volume.move_node(source.offset, offset);
            Ok(())
        })
    }

    /// Puts all back after a failed move, and returns its error. The first of
    /// `entries` is the source, and `parents` are the ones of the move.
    fn undo_move<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        entries: &[&Located],
        parents: (Directory, Directory),
        error: FatError,
    ) -> FatError {
        // The volume fails already, so a second error tells nothing new.
        if let Some(source) = entries.first() {
            let _ = self.set_parent(fs, source, (parents.1, parents.0));
        }
        for entry in entries {
            let _ = Self::restore(fs, entry);
        }
        error
    }

    /// Stores the parent of a directory that moves from the first of `parents`
    /// to the second one.
    fn set_parent<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        entry: &Located,
        parents: (Directory, Directory),
    ) -> Result<()> {
        let (old, parent) = parents;
        if old == parent || !entry.data.is_directory() {
            return Ok(());
        }
        let Some(cluster) = self.first_cluster(&entry.data)? else {
            return Ok(());
        };
        let parent = self.parent_cluster(parent);
        // `..` is the second slot.
        let slot = u64::try_from(DIR_ENTRY_SIZE).map_err(|_| FatError::BpbOverflow)?;
        // Between the old entry and the new one, no entry leads to the directory.
        let offset = self.fat.cluster_offset(cluster)? + slot;
        Self::edit_entry(fs, Rank::Tail, offset, |data| {
            if data.is_dot_or_dotdot() {
                data.set_first_cluster(parent);
            }
        })
    }
}

/// An entry without a name and without clusters.
fn new_entry(attributes: FatAttributes, time: FatTime) -> DirFileEntryData {
    let mut entry = DirFileEntryData::new_zeroed();
    entry.attributes = attributes.bits();
    entry.set_created(time);
    entry.set_modified(time);
    entry.access_date = time.raw_date().into();
    entry
}
