//! The entries of a directory: find, add and remove.

use alloc::vec::Vec;

use fsmnt_parser_core::io::{Rank, Staged};
use fsmnt_parser_core::memory::OutOfMemory;
use zerocopy::{FromBytes, IntoBytes};

use super::name::{NewName, ShortNames};
use super::slots::{Directory, Slot, SlotWalk};
use super::{Metadata, read_at, write_zeros};
use crate::dir_entry::{
    DIR_ENTRY_DELETED, DIR_ENTRY_END, DIR_ENTRY_SIZE, DIR_MAX_SLOTS, DirFileEntryData, SFN_SIZE,
};
use crate::error::{FatError, Result};
use crate::fat::FatType;
use crate::io::{Read, Seek, Write};

/// An entry, and where its slots are.
#[derive(Debug)]
pub(super) struct Located {
    /// The slots of the long name, with their first bytes.
    long: Vec<(u64, u8)>,
    /// The offset in the volume of the short entry.
    pub(super) offset: u64,
    pub(super) data: DirFileEntryData,
    /// Whether the name has the requested upper and lower case too.
    pub(super) same_case: bool,
}

impl Located {
    fn has_slot(&self, offset: u64) -> bool {
        self.offset == offset || self.long.iter().any(|&(long, _)| long == offset)
    }
}

/// The place for a new entry in a directory.
#[derive(Debug)]
pub(super) struct Place {
    /// The offsets of the free slots. They can be fewer than the entry needs.
    slots: Vec<u64>,
    /// How many slots the entry needs.
    needed: usize,
    /// A slot that must get a 0, so that the directory ends after the entry.
    end: Option<u64>,
    /// The last cluster of the directory, for an extension.
    last_cluster: Option<u32>,
    short: [u8; SFN_SIZE],
}

impl Metadata {
    /// The root directory.
    pub(super) fn root(&self) -> Directory {
        match self.fat.fat_type() {
            FatType::Fat12 | FatType::Fat16 => Directory::FixedRoot,
            FatType::Fat32 => Directory::Chain(self.fat.root_cluster()),
        }
    }

    /// The first cluster that an entry states, if it has data.
    pub(super) fn first_cluster(&self, entry: &DirFileEntryData) -> Result<Option<u32>> {
        let cluster = entry.first_cluster();
        if cluster == 0 {
            return Ok(None);
        }
        if Directory::Chain(cluster) == self.root() {
            return Err(FatError::InvalidCluster { cluster });
        }
        self.fat.cluster_offset(cluster)?;
        Ok(Some(cluster))
    }

    /// Finds the directory at the end of `components`.
    ///
    /// The path must not go through the directory with the first cluster
    /// `moving`, because that directory would move into itself.
    pub(super) fn directory<T: Read + Seek>(
        &self,
        fs: &mut T,
        components: &[&str],
        moving: Option<u32>,
    ) -> Result<Directory> {
        let mut directory = self.root();
        for name in components {
            let entry = self
                .lookup(fs, directory, name)?
                .ok_or(FatError::NotFound)?;
            if !entry.data.is_directory() {
                return Err(FatError::NotADirectory);
            }
            let cluster = self
                .first_cluster(&entry.data)?
                .ok_or(FatError::InvalidCluster { cluster: 0 })?;
            if moving == Some(cluster) {
                return Err(FatError::MoveIntoItself);
            }
            directory = Directory::Chain(cluster);
        }
        Ok(directory)
    }

    /// Finds an entry by its long or its short name.
    pub(super) fn lookup<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: Directory,
        name: &str,
    ) -> Result<Option<Located>> {
        let mut walk = SlotWalk::new(&self.fat, directory);
        while let Some(slot) = walk.next(&self.fat, fs)? {
            match slot {
                Slot::Unused(..) => break,
                Slot::Entry(offset, data) if !data.is_volume_id() && walk.matches(&data, name) => {
                    return Ok(Some(Located {
                        offset,
                        same_case: walk.equals(&data, name),
                        long: walk.into_long_slots(),
                        data,
                    }));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Whether a directory has only the entries `.` and `..`.
    pub(super) fn is_empty<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: Directory,
    ) -> Result<bool> {
        let mut walk = SlotWalk::new(&self.fat, directory);
        while let Some(slot) = walk.next(&self.fat, fs)? {
            match slot {
                Slot::Unused(..) => break,
                Slot::Entry(_, data) if !data.is_dot_or_dotdot() => return Ok(false),
                _ => {}
            }
        }
        Ok(true)
    }

    /// Looks for free slots and a free short name. It changes nothing.
    ///
    /// The entries in `leaving` are about to go, so their slots and names count
    /// as free.
    pub(super) fn find_place<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: Directory,
        name: &NewName,
        leaving: &[&Located],
    ) -> Result<Place> {
        let needed = name.slot_count();
        let mut short_names = ShortNames::new(name);
        let mut slots = Vec::new();
        slots.try_reserve_exact(needed).map_err(OutOfMemory::from)?;
        let mut end = None;
        // Whether the last free slot is after the end of the directory.
        let mut beyond_end = false;
        let mut walk = SlotWalk::new(&self.fat, directory);
        while let Some(slot) = walk.next(&self.fat, fs)? {
            let found = slots.len() == needed;
            match slot {
                Slot::Unused(offset, first) => {
                    if found {
                        end = (beyond_end && first != 0).then_some(offset);
                        break;
                    }
                    slots.push(offset);
                    beyond_end = true;
                }
                Slot::Free(_) if found => {}
                Slot::Free(offset) => slots.push(offset),
                Slot::Long(offset) | Slot::Entry(offset, _)
                    if leaving.iter().any(|entry| entry.has_slot(offset)) =>
                {
                    if !found {
                        slots.push(offset);
                    }
                }
                Slot::Long(_) if found => {}
                Slot::Long(_) => slots.clear(),
                Slot::Entry(_, data) => {
                    if !found {
                        slots.clear();
                    }
                    if !data.is_volume_id() {
                        short_names.add(&data.name)?;
                    }
                }
            }
        }

        let missing = u32::try_from(needed - slots.len()).map_err(|_| FatError::DirectoryFull)?;
        if missing > 0 && walk.cluster().is_none() || walk.count() + missing > DIR_MAX_SLOTS {
            return Err(FatError::DirectoryFull);
        }
        Ok(Place {
            slots,
            needed,
            end,
            last_cluster: walk.cluster(),
            short: short_names.choose(),
        })
    }

    /// The number of clusters that [`reserve`](Self::reserve) needs.
    pub(super) fn clusters_for(&self, place: &Place) -> Result<u32> {
        let bytes = (place.needed - place.slots.len()) * DIR_ENTRY_SIZE;
        let bytes = u32::try_from(bytes).map_err(|_| FatError::DirectoryFull)?;
        Ok(bytes.div_ceil(self.fat.cluster_size()))
    }

    /// Makes sure that all slots of `place` exist.
    pub(super) fn reserve<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        place: &mut Place,
    ) -> Result<()> {
        let count = self.clusters_for(place)?;
        if let Some(directory_end) = place.last_cluster.filter(|_| count > 0) {
            let first = self.table.allocate(fs, count, None)?.first;
            if let Err(error) = self.add_clusters(fs, place, first) {
                // Nothing uses the clusters yet. Report the first error.
                let _ = self.table.free_chain(fs, first);
                return Err(error);
            }
            // The new slots must be zeros before the directory has them.
            self.table
                .link(fs, Rank::Link, directory_end, Some(first))?;
        }
        if let Some(end) = place.end.take() {
            let rank = self.rank_of(place, end);
            fs.put(rank, end, &[0; DIR_ENTRY_SIZE])?;
        }
        Ok(())
    }

    /// Clears the new clusters from `first` on and takes their slots.
    fn add_clusters<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        place: &mut Place,
        first: u32,
    ) -> Result<()> {
        let size = u64::from(self.fat.cluster_size());
        let mut next = Some(first);
        while let Some(cluster) = next {
            let start = self.fat.cluster_offset(cluster)?;
            write_zeros(fs, start, size)?;
            let missing = place.needed - place.slots.len();
            let offsets = (start..start + size).step_by(DIR_ENTRY_SIZE);
            place.slots.extend(offsets.take(missing));
            next = self.table.next(fs, cluster)?;
        }
        Ok(())
    }

    /// When a slot of a new entry changes. The sector with the first slot comes last:
    /// if it was the end of the directory, nobody sees the other ones before it.
    fn rank_of(&self, place: &Place, offset: u64) -> Rank {
        let size = u64::from(self.fat.sector_size());
        let first = place.slots.first();
        if first.is_some_and(|first| first / size == offset / size) {
            Rank::Head
        } else {
            Rank::Tail
        }
    }

    /// Writes an entry with a new name, and returns the offset of its short
    /// entry. [`reserve`](Self::reserve) prepared the place.
    pub(super) fn store<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        place: &Place,
        name: &NewName,
        mut data: DirFileEntryData,
    ) -> Result<u64> {
        data.name = place.short;
        data.nt_reserved = name.case();
        let bytes = name.slots(&place.short, &data)?;
        let (slots, _) = bytes.as_chunks::<DIR_ENTRY_SIZE>();
        for (&offset, slot) in place.slots.iter().zip(slots).rev() {
            fs.put(self.rank_of(place, offset), offset, slot)?;
        }
        place.slots.last().copied().ok_or(FatError::DirectoryFull)
    }

    /// Writes the entry of the volume label. A file can have the same short name.
    pub(super) fn store_label<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        place: &Place,
        data: &DirFileEntryData,
    ) -> Result<()> {
        let &offset = place.slots.first().ok_or(FatError::DirectoryFull)?;
        Ok(fs.put(Rank::Head, offset, data.as_bytes())?)
    }

    /// Returns the offset of the entry of the volume label.
    pub(super) fn find_label<T: Read + Seek>(&self, fs: &mut T) -> Result<Option<u64>> {
        let mut walk = SlotWalk::new(&self.fat, self.root());
        while let Some(slot) = walk.next(&self.fat, fs)? {
            match slot {
                Slot::Unused(..) => break,
                Slot::Entry(offset, data) if data.is_volume_id() => return Ok(Some(offset)),
                _ => {}
            }
        }
        Ok(None)
    }

    /// Removes an entry from its directory. The clusters stay allocated.
    ///
    /// The source can have the entry already, or only after a rank of an earlier
    /// operation. It goes at the same time, so that a moved file never has two
    /// entries.
    pub(super) fn erase<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        entry: &Located,
    ) -> Result<()> {
        let is_used = |first| first != DIR_ENTRY_END && first != DIR_ENTRY_DELETED;
        let long = entry.long.iter().map(|&(offset, _)| offset);
        for offset in [entry.offset].into_iter().chain(long) {
            let ranks = [Rank::Erase, Rank::Tail, Rank::Head];
            let rank = fs.first_rank(&ranks, offset, is_used)?;
            fs.put(rank.unwrap_or(Rank::Head), offset, &[DIR_ENTRY_DELETED])?;
        }
        Ok(())
    }

    /// Writes an erased entry again, after a later step failed.
    pub(super) fn restore<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        entry: &Located,
    ) -> Result<()> {
        for &(offset, first) in &entry.long {
            fs.put(Rank::Head, offset, &[first])?;
        }
        Ok(fs.put(Rank::Head, entry.offset, entry.data.as_bytes())?)
    }

    /// Changes the short entry at `offset`.
    pub(super) fn edit_entry<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        rank: Rank,
        offset: u64,
        edit: impl FnOnce(&mut DirFileEntryData),
    ) -> Result<()> {
        let mut bytes = [0; DIR_ENTRY_SIZE];
        read_at(fs, offset, &mut bytes)?;
        let mut entry =
            DirFileEntryData::read_from_bytes(&bytes).map_err(|_| FatError::MalformedDirEntry {
                byte_offset: offset,
            })?;
        edit(&mut entry);
        Ok(fs.put(rank, offset, entry.as_bytes())?)
    }
}
