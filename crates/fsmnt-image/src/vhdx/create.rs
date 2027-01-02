//! New VHDX files.

use alloc::vec::Vec;

use fsmnt_parser_core::io::WriteAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_format, try_push, try_to_string, try_zeroed};
use fsmnt_parser_core::sync::Locks;

use super::format::{
    ACTIVE_HEADER_SIZE, BAT_REGION_GUID, FILE_PARAMETERS_GUID, HEADER_OFFSETS, HEADER_SIZE,
    LOGICAL_SECTOR_SIZE_GUID, MAX_VIRTUAL_SIZE, METADATA_REGION_GUID, PARENT_LOCATOR_GUID,
    PHYSICAL_SECTOR_SIZE_GUID, REGION_TABLE_SIZE, REGION_TABLE1_OFFSET, REGION_TABLE2_OFFSET,
    VHDX_LOCATOR_TYPE_GUID, VIRTUAL_DISK_ID_GUID, VIRTUAL_DISK_SIZE_GUID, bat_entry_count,
    checksum,
};
use super::journal::{Identifiers, extend};
use super::{BAT_ENTRY_SIZE, Guid, MIB, SIGNATURE, VhdxError, VhdxLayer};
use crate::util::put;
use crate::{ImageError, ImageFormat, ParentPath, ParentPathKind};

const LOG_OFFSET: u64 = MIB;
const LOG_LENGTH: u32 = 1024 * 1024;
const METADATA_OFFSET: u64 = 2 * MIB;
const METADATA_LENGTH: u32 = 1024 * 1024;
const TABLE_OFFSET: u64 = 3 * MIB;
/// The items of the metadata start here, after their table.
const ITEMS_OFFSET: usize = 64 * 1024;
const DEFAULT_BLOCK_SIZE: u32 = 2 * 1024 * 1024;
const PHYSICAL_SECTOR_SIZE: u32 = 4096;

/// The properties of a new VHDX that grows with its content.
#[derive(Clone, Copy, Debug)]
pub struct NewVhdx {
    /// The length of the disk in bytes: a multiple of `sector_size`, up to 64 TiB.
    pub length: u64,
    /// The size of the blocks: a power of two from 1 MiB to 256 MiB. A small block
    /// needs less space for a few bytes, and a large one a shorter table.
    pub block_size: u32,
    /// The logical sector size of the disk: 512 or 4096.
    pub sector_size: u32,
    /// Random bytes that no other file has.
    pub random: [u8; 16],
}

impl NewVhdx {
    /// Returns the usual properties: blocks of 2 MiB, and sectors of 512 bytes.
    #[must_use]
    pub const fn new(length: u64, random: [u8; 16]) -> Self {
        Self {
            length,
            block_size: DEFAULT_BLOCK_SIZE,
            sector_size: 512,
            random,
        }
    }

    /// Checks that a VHDX can have the properties, and says why not.
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        let sizes = 1024 * 1024..=256 * 1024 * 1024;
        if !self.block_size.is_power_of_two() || !sizes.contains(&self.block_size) {
            return Err("no VHDX has blocks of this size");
        }
        if !matches!(self.sector_size, 512 | 4096) {
            return Err("no VHDX has sectors of this size");
        }
        if !(1..=MAX_VIRTUAL_SIZE).contains(&self.length)
            || !self.length.is_multiple_of(self.sector_size.into())
        {
            return Err("the length is not a multiple of the sector size up to 64 TiB");
        }
        Ok(())
    }
}

impl<W: WriteAt> VhdxLayer<W> {
    /// Makes a VHDX in `file`, which is empty. The disk has zeros.
    ///
    /// # Errors
    ///
    /// Returns an error if a VHDX cannot have the properties, or if the file does not
    /// take the structures.
    pub fn create(file: W, locks: Locks, new: &NewVhdx) -> Result<Self, ImageError> {
        let mut identifiers = Identifiers::new(new.random);
        let disk_id = identifiers.next();
        create(&file, new, &mut identifiers, disk_id, None)?;
        Self::open_for_changes(file, locks, identifiers.next().0)
    }

    /// Makes a differencing VHDX in `file`, which is empty. It has the content of
    /// `parent` until a write changes it. `paths` tell where the file of the parent is.
    ///
    /// The parent must not change any more: the new file does not accept it then.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent is open for changes, if there is no path, or if
    /// the file does not take the structures.
    pub fn create_child<P>(
        file: W,
        locks: Locks,
        random: [u8; 16],
        parent: &VhdxLayer<P>,
        paths: &[ParentPath],
    ) -> Result<Self, ImageError> {
        if parent.changes.is_some() {
            return Err(ImageError::OpenParentForReading);
        }
        let new = NewVhdx {
            sector_size: u32::try_from(parent.logical_sector_size)
                .map_err(|_| VhdxError::OutOfBounds)?,
            ..NewVhdx::new(parent.length, random)
        };
        let mut identifiers = Identifiers::new(random);
        let link = Some((parent.data_write_guid, paths));
        create(&file, &new, &mut identifiers, parent.disk_id, link)?;
        Self::open_for_changes(file, locks, identifiers.next().0)
    }
}

fn create(
    file: &impl WriteAt,
    new: &NewVhdx,
    identifiers: &mut Identifiers,
    disk_id: Guid,
    parent: Option<(Guid, &[ParentPath])>,
) -> Result<(), ImageError> {
    let invalid = |reason| {
        Err(ImageError::InvalidOptions {
            format: ImageFormat::Vhdx,
            reason,
        })
    };
    if file.size()? != 0 {
        return invalid("the file is not empty");
    }
    if let Err(reason) = new.check() {
        return invalid(reason);
    }
    let chunk_ratio = (u64::from(new.sector_size) << 23) / u64::from(new.block_size);
    let count = bat_entry_count(
        new.length,
        new.block_size.into(),
        chunk_ratio,
        parent.is_some(),
    );
    let table_length = (count * BAT_ENTRY_SIZE).next_multiple_of(MIB);
    let table_length = u32::try_from(table_length).expect("the length of a disk has a limit");

    let mut head = try_zeroed(HEADER_SIZE)?;
    put(&mut head, 0, &SIGNATURE);
    for (unit, place) in "fsmnt".encode_utf16().zip(head[8..].as_chunks_mut().0) {
        *place = unit.to_le_bytes();
    }
    let guids = [identifiers.next(), identifiers.next()];
    for (offset, sequence) in HEADER_OFFSETS.into_iter().zip(1_u64..) {
        let header = &mut head[offset..offset + ACTIVE_HEADER_SIZE];
        put(header, 0, b"head");
        put(header, 8, &sequence.to_le_bytes());
        put(header, 16, &guids[0].0);
        put(header, 32, &guids[1].0);
        // The version of the format.
        put(header, 66, &1_u16.to_le_bytes());
        put(header, 68, &LOG_LENGTH.to_le_bytes());
        put(header, 72, &LOG_OFFSET.to_le_bytes());
        put_checksum(header);
    }
    for offset in [REGION_TABLE1_OFFSET, REGION_TABLE2_OFFSET] {
        let table = &mut head[offset..offset + REGION_TABLE_SIZE];
        put(table, 0, b"regi");
        put(table, 8, &2_u32.to_le_bytes());
        for (entry, guid, offset, length) in [
            (16, BAT_REGION_GUID, TABLE_OFFSET, table_length),
            (48, METADATA_REGION_GUID, METADATA_OFFSET, METADATA_LENGTH),
        ] {
            put(table, entry, &guid.0);
            put(table, entry + 16, &offset.to_le_bytes());
            put(table, entry + 24, &length.to_le_bytes());
            put(table, entry + 28, &1_u32.to_le_bytes());
        }
        put_checksum(table);
    }
    let Some(metadata) = metadata(new, disk_id, parent)? else {
        return invalid("the parent needs short paths");
    };
    file.write_all_at(METADATA_OFFSET, &metadata)?;
    extend(file, TABLE_OFFSET + u64::from(table_length))?;
    file.write_all_at(0, &head)?;
    Ok(file.flush()?)
}

fn put_checksum(bytes: &mut [u8]) {
    let sum = checksum(bytes, 4);
    put(bytes, 4, &sum.to_le_bytes());
}

/// Makes the content of the metadata region. Returns `None` if the paths of the parent
/// do not fit.
fn metadata(
    new: &NewVhdx,
    disk_id: Guid,
    parent: Option<(Guid, &[ParentPath])>,
) -> Result<Option<Vec<u8>>, ImageError> {
    let mut parameters = [0; 8];
    put(&mut parameters, 0, &new.block_size.to_le_bytes());
    parameters[4] = if parent.is_some() { 2 } else { 0 };
    let locator = match parent {
        Some((guid, paths)) => match parent_locator(guid, paths)? {
            Some(locator) => locator,
            None => return Ok(None),
        },
        None => Vec::new(),
    };
    let length = new.length.to_le_bytes();
    let sector_size = new.sector_size.to_le_bytes();
    let physical_sector_size = PHYSICAL_SECTOR_SIZE.to_le_bytes();
    let items: [(Guid, u32, &[u8]); 6] = [
        (FILE_PARAMETERS_GUID, 4, &parameters),
        (VIRTUAL_DISK_SIZE_GUID, 6, &length),
        (VIRTUAL_DISK_ID_GUID, 6, &disk_id.0),
        (LOGICAL_SECTOR_SIZE_GUID, 6, &sector_size),
        (PHYSICAL_SECTOR_SIZE_GUID, 6, &physical_sector_size),
        (PARENT_LOCATOR_GUID, 4, &locator),
    ];
    let items = &items[..if parent.is_some() { 6 } else { 5 }];
    let mut bytes = try_zeroed(ITEMS_OFFSET + 64 + locator.len())?;
    put(&mut bytes, 0, b"metadata");
    bytes[10] = u8::try_from(items.len()).expect("six items");
    let mut start = ITEMS_OFFSET;
    for (index, (guid, flags, item)) in items.iter().enumerate() {
        let entry = 32 + 32 * index;
        put(&mut bytes, entry, &guid.0);
        for (field, value) in [(16, start), (20, item.len())] {
            let value = u32::try_from(value).expect("the locator has a limit");
            put(&mut bytes, entry + field, &value.to_le_bytes());
        }
        put(&mut bytes, entry + 24, &flags.to_le_bytes());
        put(&mut bytes, start, item);
        start += item.len();
    }
    Ok(Some(bytes))
}

/// Makes the item that leads to the parent: a table of keys and values in UTF-16.
fn parent_locator(guid: Guid, paths: &[ParentPath]) -> Result<Option<Vec<u8>>, OutOfMemory> {
    let mut pairs = Vec::new();
    let linkage = try_format(format_args!("{{{guid}}}"))?;
    try_push(&mut pairs, ("parent_linkage", linkage))?;
    for path in paths {
        let key = match path.kind {
            ParentPathKind::Relative => "relative_path",
            ParentPathKind::Volume => "volume_path",
            ParentPathKind::Absolute => "absolute_win32_path",
        };
        // The format has one path of each kind.
        if pairs.iter().any(|(other, _)| *other == key) || path.value.is_empty() {
            return Ok(None);
        }
        try_push(&mut pairs, (key, try_to_string(&path.value)?))?;
    }
    if pairs.len() == 1 {
        return Ok(None);
    }
    let size = |text: &str| text.encode_utf16().count() * 2;
    let table_end = 20 + 12 * pairs.len();
    let texts: usize = pairs
        .iter()
        .map(|(key, value)| size(key) + size(value))
        .sum();
    let mut bytes = try_zeroed(table_end + texts)?;
    put(&mut bytes, 0, &VHDX_LOCATOR_TYPE_GUID.0);
    bytes[18] = u8::try_from(pairs.len()).expect("four pairs");
    let mut start = table_end;
    for (index, (key, value)) in pairs.iter().enumerate() {
        let entry = 20 + 12 * index;
        for (field, text) in [(0, *key), (1, value.as_str())] {
            let length = size(text);
            let (Ok(short), Ok(offset)) = (u16::try_from(length), u32::try_from(start)) else {
                return Ok(None);
            };
            put(&mut bytes, entry + 4 * field, &offset.to_le_bytes());
            put(&mut bytes, entry + 8 + 2 * field, &short.to_le_bytes());
            for (unit, place) in text.encode_utf16().zip(bytes[start..].as_chunks_mut().0) {
                *place = unit.to_le_bytes();
            }
            start += length;
        }
    }
    Ok(Some(bytes))
}
