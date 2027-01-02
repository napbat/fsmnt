//! An entry set: the slots that describe one file or directory.

use alloc::vec::Vec;

use zerocopy::{FromZeros, IntoBytes, transmute};

use crate::dir_entry::{
    DIR_ENTRY_SIZE, ENTRY_TYPE_FILE, ENTRY_TYPE_NAME, ENTRY_TYPE_STREAM, ENTRY_TYPE_VENDOR_ALLOC,
    EntryTypeInfo, ExFatFileAttributes, FLAG_ALLOCATION_POSSIBLE, FLAG_NO_FAT_CHAIN,
    FileDirectoryEntry, FileNameEntry, StreamExtensionEntry,
};
use crate::entry_set::update_set_checksum;
use crate::error::{ExFatError, Result};
use crate::time::ExFatTimestamp;
use crate::upcase::ExFatUpcaseTable;

/// The bytes of one slot.
pub(super) type SlotBytes = [u8; DIR_ENTRY_SIZE];

/// The UTF-16 code units in one name entry.
const NAME_PART: usize = 15;

/// The largest number of entries after the file entry.
const MAX_SECONDARY: usize = 18;

/// A valid name, ready for the disk.
#[derive(Debug)]
pub(super) struct NewName {
    units: Vec<u16>,
    hash: u16,
}

impl NewName {
    pub(super) fn parse(name: &str, upcase: &ExFatUpcaseTable) -> Result<Self> {
        let forbidden =
            |c: char| c < ' ' || matches!(c, '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|');
        // Windows cuts spaces and periods from the end, so it cannot open such
        // a name. This also refuses `.` and `..`.
        if name.is_empty() || name.ends_with([' ', '.']) || name.contains(forbidden) {
            return Err(ExFatError::InvalidName);
        }
        let units: Vec<u16> = name.encode_utf16().collect();
        if units.len() > usize::from(u8::MAX) {
            return Err(ExFatError::InvalidName);
        }
        Ok(Self {
            hash: upcase.name_hash_for_name(&units),
            units,
        })
    }
}

/// What a file states about its data.
#[derive(Clone, Copy, Debug)]
pub(super) struct DataPlace {
    pub(super) first: Option<u32>,
    pub(super) contiguous: bool,
    /// The bytes of the file.
    pub(super) size: u64,
    /// The bytes that were written. The rest reads as zeros.
    pub(super) valid: u64,
}

#[derive(Clone, Debug)]
pub(super) struct EntrySet {
    file: FileDirectoryEntry,
    stream: StreamExtensionEntry,
    /// The name entries, and the entries of a vendor after them.
    rest: Vec<SlotBytes>,
}

impl EntrySet {
    /// Creates the entry set of an object without clusters.
    pub(super) fn new(
        name: &NewName,
        attributes: ExFatFileAttributes,
        time: ExFatTimestamp,
    ) -> Result<Self> {
        let mut file = FileDirectoryEntry::new_zeroed();
        file.entry_type = ENTRY_TYPE_FILE;
        file.file_attributes = attributes.bits().into();
        let mut stream = StreamExtensionEntry::new_zeroed();
        stream.entry_type = ENTRY_TYPE_STREAM;
        stream.general_flags = FLAG_ALLOCATION_POSSIBLE;
        let mut set = Self {
            file,
            stream,
            rest: Vec::new(),
        };
        set.set_created(time);
        set.set_modified(time);
        set.set_accessed(time);
        set.rename(name)?;
        Ok(set)
    }

    /// Takes an entry set from its slots, and checks their types.
    pub(super) fn from_slots(slots: &[SlotBytes], offset: u64) -> Result<Self> {
        let invalid = |reason| ExFatError::InvalidEntrySet {
            reason,
            byte_offset: offset,
        };
        let [file, stream, rest @ ..] = slots else {
            return Err(invalid("it has no stream entry"));
        };
        let file: FileDirectoryEntry = transmute!(*file);
        let stream: StreamExtensionEntry = transmute!(*stream);
        if stream.entry_type != ENTRY_TYPE_STREAM {
            return Err(invalid("the second entry is not a stream entry"));
        }
        let names = usize::from(stream.name_length).div_ceil(NAME_PART);
        let Some((name, vendor)) = rest.split_at_checked(names).filter(|_| names > 0) else {
            return Err(invalid("it has too few name entries"));
        };
        if name.iter().any(|slot| slot[0] != ENTRY_TYPE_NAME) {
            return Err(invalid("it has too few name entries"));
        }
        if !vendor
            .iter()
            .all(|slot| EntryTypeInfo::from_byte(slot[0]).is_benign_secondary())
        {
            return Err(invalid("it has an unknown entry"));
        }
        Ok(Self {
            file,
            stream,
            rest: rest.to_vec(),
        })
    }

    /// Gives the object another name, and keeps the entries of a vendor.
    pub(super) fn rename(&mut self, name: &NewName) -> Result<()> {
        let mut rest = Vec::new();
        for part in name.units.chunks(NAME_PART) {
            let mut entry = FileNameEntry::new_zeroed();
            entry.entry_type = ENTRY_TYPE_NAME;
            for (stored, unit) in entry.file_name.as_chunks_mut::<2>().0.iter_mut().zip(part) {
                *stored = unit.to_le_bytes();
            }
            rest.push(transmute!(entry));
        }
        rest.extend_from_slice(self.vendor_entries());
        let secondary = rest.len() + 1;
        if secondary > MAX_SECONDARY {
            return Err(ExFatError::InvalidName);
        }
        self.file.secondary_count = u8::try_from(secondary).map_err(|_| ExFatError::InvalidName)?;
        self.stream.name_length =
            u8::try_from(name.units.len()).map_err(|_| ExFatError::InvalidName)?;
        self.stream.name_hash = name.hash.into();
        self.rest = rest;
        Ok(())
    }

    /// Takes the name of `other`, which has no entries of a vendor.
    pub(super) fn take_name(&mut self, other: &Self) {
        self.file.secondary_count = other.file.secondary_count;
        self.stream.name_length = other.stream.name_length;
        self.stream.name_hash = other.stream.name_hash;
        self.rest.clone_from(&other.rest);
    }

    /// The number of slots.
    pub(super) fn slot_count(&self) -> usize {
        self.rest.len() + 2
    }

    /// The entries of a vendor, which are after the name.
    pub(super) fn vendor_entries(&self) -> &[SlotBytes] {
        let names = usize::from(self.stream.name_length).div_ceil(NAME_PART);
        self.rest.get(names..).unwrap_or_default()
    }

    /// The data of a vendor: the first cluster and the bytes, and whether they
    /// are contiguous.
    pub(super) fn vendor_data(&self) -> impl Iterator<Item = DataPlace> + '_ {
        self.vendor_entries()
            .iter()
            .filter(|slot| slot[0] == ENTRY_TYPE_VENDOR_ALLOC)
            .map(|slot| {
                // All secondary entries have these fields in the same places.
                let entry: StreamExtensionEntry = transmute!(*slot);
                DataPlace::of(&entry)
            })
    }

    fn checksum(&self) -> u16 {
        let file = self.file.as_bytes().iter().enumerate();
        file.filter(|(index, _)| !matches!(index, 2 | 3))
            .map(|(_, byte)| byte)
            .chain(self.stream.as_bytes())
            .chain(self.rest.iter().flatten())
            .fold(0, |checksum, &byte| update_set_checksum(checksum, byte))
    }

    pub(super) fn is_valid(&self) -> bool {
        self.checksum() == self.file.set_checksum.get()
    }

    /// Returns the slots for the disk, with their checksum.
    pub(super) fn slots(&mut self) -> Vec<SlotBytes> {
        self.file.set_checksum = self.checksum().into();
        let mut slots = Vec::with_capacity(self.slot_count());
        slots.push(transmute!(self.file.clone()));
        slots.push(transmute!(self.stream.clone()));
        slots.extend_from_slice(&self.rest);
        slots
    }

    pub(super) fn name_hash(&self) -> u16 {
        self.stream.name_hash.get()
    }

    pub(super) fn name(&self) -> impl Iterator<Item = u16> + '_ {
        self.rest
            .iter()
            .flat_map(|slot| slot[2..].as_chunks::<2>().0)
            .map(|unit| u16::from_le_bytes(*unit))
            .take(usize::from(self.stream.name_length))
    }

    pub(super) fn is_directory(&self) -> bool {
        let attributes = ExFatFileAttributes::from_bits_retain(self.file.file_attributes.get());
        attributes.contains(ExFatFileAttributes::DIRECTORY)
    }

    pub(super) fn data(&self) -> DataPlace {
        DataPlace::of(&self.stream)
    }

    pub(super) fn set_data(&mut self, data: DataPlace) {
        self.stream.first_cluster = data.first.unwrap_or(0).into();
        self.stream.data_length = data.size.into();
        self.stream.valid_data_length = data.valid.into();
        // An object without clusters must not have the second flag.
        self.stream.general_flags = if data.contiguous && data.first.is_some() {
            FLAG_ALLOCATION_POSSIBLE | FLAG_NO_FAT_CHAIN
        } else {
            FLAG_ALLOCATION_POSSIBLE
        };
    }

    pub(super) fn change_attributes(
        &mut self,
        set: ExFatFileAttributes,
        clear: ExFatFileAttributes,
    ) {
        let attributes = self.file.file_attributes.get();
        self.file.file_attributes = (attributes & !clear.bits() | set.bits()).into();
    }

    pub(super) fn set_created(&mut self, time: ExFatTimestamp) {
        self.file.create_date = time.raw_date().into();
        self.file.create_time = time.raw_time().into();
        self.file.create_time_cs = time.ten_ms_increment();
        self.file.create_tz = time.utc_offset_raw();
    }

    pub(super) fn set_modified(&mut self, time: ExFatTimestamp) {
        self.file.modify_date = time.raw_date().into();
        self.file.modify_time = time.raw_time().into();
        self.file.modify_time_cs = time.ten_ms_increment();
        self.file.modify_tz = time.utc_offset_raw();
    }

    pub(super) fn set_accessed(&mut self, time: ExFatTimestamp) {
        self.file.access_date = time.raw_date().into();
        self.file.access_time = time.raw_time().into();
        self.file.access_tz = time.utc_offset_raw();
    }
}

impl DataPlace {
    fn of(entry: &StreamExtensionEntry) -> Self {
        let first = entry.first_cluster.get();
        Self {
            first: (first != 0).then_some(first),
            contiguous: entry.general_flags & FLAG_NO_FAT_CHAIN != 0,
            size: entry.data_length.get(),
            valid: entry.valid_data_length.get(),
        }
    }
}
