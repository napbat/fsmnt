//! The entry sets of a directory: find, add and remove.

use alloc::vec::Vec;

use fsmnt_parser_core::io::{Rank, Staged};
use fsmnt_parser_core::memory::{OutOfMemory, try_push};

use super::set::{DataPlace, EntrySet, SlotBytes};
use super::slots::{Item, MAX_SLOTS, Offsets, SlotWalk};
use super::stream::Stream;
use super::{Metadata, read_at};
use crate::dir_entry::DIR_ENTRY_SIZE;
use crate::error::{ExFatError, Result};
use crate::io::{Read, Seek, Write};

/// The size of a slot as an offset.
const SLOT: u64 = 32;

/// Bit of an entry type: the entry is in use.
pub(super) const IN_USE: u8 = 0x80;

/// The type of a file entry that is not in use.
const REMOVED_FILE: u8 = 0x05;

/// A directory, and where its own entry set is.
#[derive(Clone, Copy, Debug)]
pub(super) struct Directory {
    /// The slots of the entry set, or `None` for the root directory.
    slots: Option<Offsets>,
    pub(super) stream: Stream,
}

/// An entry set, and where it is.
#[derive(Debug)]
pub(super) struct Located {
    /// The offsets in the volume of the slots. The first one identifies the
    /// object, because an empty file has no cluster.
    pub(super) slots: Offsets,
    pub(super) set: EntrySet,
    /// Whether the name has the requested upper and lower case too.
    pub(super) same_case: bool,
}

/// The place for a new entry set in a directory.
#[derive(Debug)]
pub(super) struct Place {
    /// The offsets of the free slots. They can be fewer than the set needs.
    slots: Offsets,
    /// How many slots the set needs.
    needed: usize,
    /// A slot before the set that stays free. It was the end of the directory.
    gap: Option<u64>,
    /// Slots with old bytes that must get the type 0, because the end of the
    /// directory moves over them.
    stale: Vec<u64>,
}

impl Metadata {
    pub(super) fn root_directory(&self) -> Directory {
        Directory {
            slots: None,
            stream: self.root,
        }
    }

    /// The clusters of a file or directory.
    pub(super) fn stream_of(&self, set: &EntrySet) -> Result<Stream> {
        let stream = self.data_stream(set.data())?;
        // A directory always has a cluster. The reader accepts one without a
        // length, but a change would lose its entries.
        if set.is_directory() && stream.count() == 0 {
            return Err(ExFatError::InvalidCluster { cluster: 0 });
        }
        Ok(stream)
    }

    /// The clusters that an entry states.
    pub(super) fn data_stream(&self, data: DataPlace) -> Result<Stream> {
        let invalid = |cluster| Err(ExFatError::InvalidCluster { cluster });
        if data.size == 0 {
            return Ok(Stream::empty());
        }
        let first = data.first.unwrap_or(0);
        // No file is larger than the volume, and the root directory belongs to
        // no entry.
        let Ok(count) = self.space.clusters_for(data.size) else {
            return invalid(first);
        };
        if self.root.first() == Some(first) {
            return invalid(first);
        }
        self.exfat.cluster_offset(first)?;
        Ok(Stream::new(first, count, data.contiguous))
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
        let mut directory = self.root_directory();
        for name in components {
            let entry = self
                .lookup(fs, &directory, name)?
                .ok_or(ExFatError::NotFound)?;
            if !entry.set.is_directory() {
                return Err(ExFatError::NotADirectory);
            }
            let stream = self.stream_of(&entry.set)?;
            if moving.is_some() && stream.first() == moving {
                return Err(ExFatError::MoveIntoItself);
            }
            directory = Directory {
                slots: Some(entry.slots),
                stream,
            };
        }
        Ok(directory)
    }

    /// Finds an entry set by its name.
    pub(super) fn lookup<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: &Directory,
        name: &str,
    ) -> Result<Option<Located>> {
        let upcase = self
            .exfat
            .upcase_table()
            .ok_or(ExFatError::MetadataNotLoaded)?;
        let hash = upcase.name_hash_for_str(name);
        let mut walk = SlotWalk::new(&self.exfat, &directory.stream);
        while let Some(item) = walk.next(&self.exfat, fs)? {
            let (slots, set) = match item {
                Item::Unused(..) => break,
                Item::Set(slots, set) if set.name_hash() == hash => (slots, set),
                _ => continue,
            };
            let upper = |unit| upcase.upcase(unit);
            if !set.name().map(upper).eq(name.encode_utf16().map(upper)) {
                continue;
            }
            if !set.is_valid() {
                return Err(ExFatError::InvalidEntrySet {
                    reason: "its checksum is wrong",
                    byte_offset: slots[0],
                });
            }
            return Ok(Some(Located {
                same_case: set.name().eq(name.encode_utf16()),
                slots,
                set,
            }));
        }
        Ok(None)
    }

    /// Whether a directory has no files and no directories.
    pub(super) fn is_empty<T: Read + Seek>(&self, fs: &mut T, directory: &Stream) -> Result<bool> {
        let mut walk = SlotWalk::new(&self.exfat, directory);
        while let Some(item) = walk.next(&self.exfat, fs)? {
            match item {
                Item::Unused(..) => break,
                Item::Set(..) => return Ok(false),
                _ => {}
            }
        }
        Ok(true)
    }

    /// Looks for `needed` free slots. It changes nothing.
    ///
    /// The entry sets in `leaving` are about to go, so their slots count as
    /// free.
    pub(super) fn find_place<T: Read + Seek>(
        &self,
        fs: &mut T,
        directory: &Directory,
        needed: usize,
        leaving: &[&Located],
    ) -> Result<Place> {
        let mut place = Place {
            slots: Offsets::default(),
            needed,
            gap: None,
            stale: Vec::new(),
        };
        // The first two entries must be in one sector.
        let sector = u64::from(self.exfat.bytes_per_sector());
        let starts_well = |offset: u64| offset % sector != sector - SLOT;
        let mut walk = SlotWalk::new(&self.exfat, &directory.stream);
        while let Some(item) = walk.next(&self.exfat, fs)? {
            match item {
                Item::Unused(offset, kind) => {
                    // The slot after the set is the new end.
                    if kind != 0 {
                        try_push(&mut place.stale, offset)?;
                    }
                    if place.slots.len() == needed {
                        break;
                    }
                    if place.slots.is_empty() && !starts_well(offset) {
                        place.gap = Some(offset);
                    } else {
                        place.slots.push(offset)?;
                    }
                    continue;
                }
                Item::Free(offset) => {
                    if !place.slots.is_empty() || starts_well(offset) {
                        place.slots.push(offset)?;
                    }
                }
                Item::Set(slots, _) if leaving.iter().any(|entry| entry.slots[0] == slots[0]) => {
                    for &offset in slots.iter() {
                        if place.slots.len() < needed
                            && (!place.slots.is_empty() || starts_well(offset))
                        {
                            place.slots.push(offset)?;
                        }
                    }
                }
                Item::Set(..) | Item::Label(_) | Item::Other => place.slots.clear(),
            }
            if place.slots.len() == needed {
                return Ok(place);
            }
        }
        let missing =
            u32::try_from(needed - place.slots.len()).map_err(|_| ExFatError::DirectoryFull)?;
        if walk.count().saturating_add(missing) > MAX_SLOTS {
            return Err(ExFatError::DirectoryFull);
        }
        Ok(place)
    }

    /// The number of clusters that [`reserve`](Self::reserve) needs.
    pub(super) fn clusters_for(&self, place: &Place) -> Result<u32> {
        let bytes = (place.needed - place.slots.len()) * DIR_ENTRY_SIZE;
        let bytes = u64::try_from(bytes).map_err(|_| ExFatError::DirectoryFull)?;
        self.space.clusters_for(bytes)
    }

    /// Makes sure that all slots of `place` exist.
    pub(super) fn reserve<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        directory: &mut Directory,
        place: &mut Place,
    ) -> Result<()> {
        let count = self.clusters_for(place)?;
        if count > 0 {
            let old_count = directory.stream.count();
            directory
                .stream
                .grow_with_zeros(&mut self.space, fs, count)?;
            let missing = u64::try_from(place.needed - place.slots.len())
                .map_err(|_| ExFatError::DirectoryFull)?;
            let start = self.space.bytes(old_count);
            let slots = &mut place.slots;
            let added = directory.stream.for_each_piece(
                &mut self.space,
                fs,
                start,
                missing * SLOT,
                |offset, length| {
                    (0..length / SLOT).try_for_each(|index| slots.push(offset + index * SLOT))
                },
            );
            let stored = added.and_then(|()| self.store_directory(fs, directory));
            if let Err(error) = stored {
                // Report the first error.
                let _ = directory.stream.cut(&mut self.space, fs, old_count);
                return Err(error);
            }
        }
        // The old bytes go first, from the last one on. So the end of the
        // directory is always before them.
        for offset in place.stale.drain(..).rev() {
            fs.put(Rank::Tail, offset, &[0; DIR_ENTRY_SIZE])?;
        }
        if let Some(gap) = place.gap.take() {
            fs.put(Rank::Head, gap, &[REMOVED_FILE])?;
        }
        Ok(())
    }

    /// Stores the new length of a directory.
    fn store_directory<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        directory: &Directory,
    ) -> Result<()> {
        let stream = &directory.stream;
        let Some(slots) = &directory.slots else {
            self.root = *stream;
            return Ok(());
        };
        let size = self.space.bytes(stream.count());
        let data = DataPlace {
            first: stream.first(),
            contiguous: stream.is_contiguous(),
            size,
            valid: size,
        };
        // A new set can start in the old clusters and end in the new ones.
        Self::edit_set(fs, Rank::Tail, slots, |set| set.set_data(data))?;
        self.update_directory_node(slots[0], *stream);
        Ok(())
    }

    /// Writes an entry set to its place, and returns its slots.
    /// [`reserve`](Self::reserve) prepared the place.
    pub(super) fn store<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        place: &Place,
        set: &mut EntrySet,
    ) -> Result<Offsets> {
        self.write_slots(fs, Rank::Tail, &place.slots, set.sealed())?;
        Ok(place.slots)
    }

    /// Writes slots, one sector at a time, and the first one last. Nothing uses
    /// the other slots without the file entry. `rank` is for the other sectors.
    fn write_slots<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        rank: Rank,
        offsets: &[u64],
        slots: &[SlotBytes],
    ) -> Result<()> {
        let sector = u64::from(self.exfat.bytes_per_sector());
        let mut end = offsets.len();
        while let Some(&last) = end.checked_sub(1).and_then(|last| offsets.get(last)) {
            let start = offsets[..end]
                .iter()
                .rposition(|offset| offset / sector != last / sector)
                .map_or(0, |before| before + 1);
            let rank = if start == 0 { Rank::Head } else { rank };
            // One change, because a commit can happen before each one.
            fs.put(rank, offsets[start], slots[start..end].as_flattened())?;
            end = start;
        }
        Ok(())
    }

    /// Writes the one slot of the volume label.
    pub(super) fn store_label<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        place: &Place,
        slot: &SlotBytes,
    ) -> Result<()> {
        let &offset = place.slots.first().ok_or(ExFatError::DirectoryFull)?;
        Ok(fs.put(Rank::Head, offset, slot)?)
    }

    /// Returns the offset of the volume label.
    pub(super) fn find_label<T: Read + Seek>(&self, fs: &mut T) -> Result<Option<u64>> {
        let mut walk = SlotWalk::new(&self.exfat, &self.root);
        while let Some(item) = walk.next(&self.exfat, fs)? {
            match item {
                Item::Unused(..) => break,
                Item::Label(offset) => return Ok(Some(offset)),
                _ => {}
            }
        }
        Ok(None)
    }

    /// Removes an entry set from its directory. The clusters stay allocated.
    pub(super) fn erase<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        entry: &Located,
    ) -> Result<()> {
        // The source can have the set already, or only after an earlier operation. It
        // goes at the same time, so that a moved file never has two sets. The file
        // entry goes first, because nothing uses the others without it.
        let sector = fs.stage().sector_size();
        let Some(&first) = entry.slots.first() else {
            return Ok(());
        };
        let ranks = [Rank::Erase, Rank::Head];
        let found = fs.first_rank(&ranks, first, |kind| kind & IN_USE != 0)?;
        let head = found.unwrap_or(Rank::Head);
        let tail = if head == Rank::Erase { Rank::End } else { head };
        for (&offset, slot) in entry.slots.iter().zip(entry.set.slots()) {
            let is_near = offset / sector == first / sector;
            let rank = if is_near { head } else { tail };
            fs.put(rank, offset, &[slot[0] & !IN_USE])?;
        }
        Ok(())
    }

    /// Writes an erased entry set again, after a later step failed.
    pub(super) fn restore<T: Read + Write + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        entry: &Located,
    ) -> Result<()> {
        self.write_slots(fs, Rank::Head, &entry.slots, entry.set.slots())
    }

    /// Changes the file entry and the stream entry of a set.
    pub(super) fn edit_set<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        rank: Rank,
        offsets: &[u64],
        edit: impl FnOnce(&mut EntrySet),
    ) -> Result<()> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(offsets.len())
            .map_err(OutOfMemory::from)?;
        for &offset in offsets {
            let mut slot = [0; DIR_ENTRY_SIZE];
            read_at(fs, offset, &mut slot)?;
            slots.push(slot);
        }
        let mut set = EntrySet::from_slots(slots, offsets[0])?;
        edit(&mut set);
        Self::write_head(fs, rank, offsets, &mut set)
    }

    /// Writes the file entry and the stream entry of a set, whose name is in
    /// its place already.
    pub(super) fn write_head<T: Read + Write + Seek>(
        fs: &mut Staged<'_, T>,
        rank: Rank,
        offsets: &[u64],
        set: &mut EntrySet,
    ) -> Result<()> {
        let slots = set.sealed();
        if let [file, stream, ..] = offsets
            && file + SLOT != *stream
        {
            // Another tool put them into two clusters.
            fs.put(rank, *stream, &slots[1])?;
            return Ok(fs.put(rank, *file, &slots[0])?);
        }
        Ok(fs.put(rank, offsets[0], slots[..2].as_flattened())?)
    }
}
