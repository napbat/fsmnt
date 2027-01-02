//! New VHD files.

use alloc::vec::Vec;

use fsmnt_parser_core::io::WriteAt;
use fsmnt_parser_core::memory::{try_push, try_zeroed};
use fsmnt_parser_core::sync::Locks;

use super::footer::new_footer;
use super::format::{
    DYNAMIC_HEADER_SIZE, DiskType, MAX_PARENT_LOCATOR_BYTES, SECTOR_SIZE, VERSION, checksum,
};
use super::{FOOTER_SIZE, VhdError, VhdIdentity, VhdLayer};
use crate::util::{put, to_u64};
use crate::{ImageError, ImageFormat, ParentPath, ParentPathKind};

const DEFAULT_BLOCK_SIZE: u32 = 2 * 1024 * 1024;
const HEADER_OFFSET: usize = FOOTER_SIZE;
const TABLE_OFFSET: usize = HEADER_OFFSET + DYNAMIC_HEADER_SIZE;
/// The header has a place for this many paths.
const MAX_PATHS: usize = 8;
/// The bytes of the name of the parent in the header.
const NAME_LENGTH: usize = 512;

/// The properties of a new VHD that grows with its content.
#[derive(Clone, Copy, Debug)]
pub struct NewVhd {
    /// The length of the disk in bytes, a multiple of 512 up to 2 TiB.
    pub length: u64,
    /// The size of the blocks: a power of two from 512 KiB to 256 MiB. Windows knows
    /// only 512 KiB and 2 MiB.
    pub block_size: u32,
    /// What tells the file from the others.
    pub identity: VhdIdentity,
}

impl NewVhd {
    /// Returns the usual properties, with blocks of 2 MiB.
    #[must_use]
    pub const fn new(length: u64, identity: VhdIdentity) -> Self {
        Self {
            length,
            block_size: DEFAULT_BLOCK_SIZE,
            identity,
        }
    }
}

/// How a new differencing VHD finds its parent.
#[derive(Clone, Copy, Debug)]
pub struct NewVhdParent<'a> {
    /// Where the file of the parent is, at most eight paths.
    pub paths: &'a [ParentPath],
    /// When the file of the parent changed the last time, in seconds since the start of
    /// the year 2000. Zero if nobody knows it. A later change of the parent makes the
    /// differencing disk useless, and only this time shows it.
    pub modified: u32,
}

impl<W: WriteAt> VhdLayer<W> {
    /// Makes a fixed VHD with `length` bytes of media.
    ///
    /// This writes only the footer. So the first `length` bytes of `file` stay, and a raw
    /// image becomes a VHD without a copy.
    ///
    /// # Errors
    ///
    /// Returns [`VhdError::InvalidLength`](crate::VhdError::InvalidLength) if the
    /// length is not a multiple of 512 bytes up to 2 TiB, or an I/O error if the
    /// footer cannot be written.
    pub fn create_fixed(
        file: W,
        locks: Locks,
        length: u64,
        identity: VhdIdentity,
    ) -> Result<Self, ImageError> {
        // A fixed disk has no other header.
        let footer = new_footer(length, identity, DiskType::Fixed, u64::MAX)?;
        file.write_all_at(length, &footer)?;
        Self::open_for_changes(file, locks)
    }

    /// Makes a VHD in `file`, which is empty. The disk has zeros.
    ///
    /// # Errors
    ///
    /// Returns an error if a VHD cannot have the properties, or if the file does not
    /// take the structures.
    pub fn create(file: W, locks: Locks, new: &NewVhd) -> Result<Self, ImageError> {
        create(&file, new, DiskType::Dynamic, None)?;
        Self::open_for_changes(file, locks)
    }

    /// Makes a differencing VHD in `file`, which is empty. It has the content of `parent`
    /// until a write changes it. The parent must not change any more.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent is open for changes, if there is no path or too
    /// many, or if the file does not take the structures.
    pub fn create_child<P>(
        file: W,
        locks: Locks,
        identity: VhdIdentity,
        parent: &VhdLayer<P>,
        place: &NewVhdParent<'_>,
    ) -> Result<Self, ImageError> {
        if parent.changes.is_some() {
            return Err(ImageError::OpenParentForReading);
        }
        let new = NewVhd::new(parent.length, identity);
        create(
            &file,
            &new,
            DiskType::Differencing,
            Some((parent.unique_id, place)),
        )?;
        Self::open_for_changes(file, locks)
    }
}

fn create(
    file: &impl WriteAt,
    new: &NewVhd,
    disk_type: DiskType,
    parent: Option<([u8; 16], &NewVhdParent<'_>)>,
) -> Result<(), ImageError> {
    let invalid = |reason| {
        Err(ImageError::InvalidOptions {
            format: ImageFormat::Vhd,
            reason,
        })
    };
    if file.size()? != 0 {
        return invalid("the file is not empty");
    }
    let sizes = DEFAULT_BLOCK_SIZE / 4..=256 * 1024 * 1024;
    if !new.block_size.is_power_of_two() || !sizes.contains(&new.block_size) {
        return invalid("no VHD has blocks of this size");
    }
    let footer = new_footer(new.length, new.identity, disk_type, to_u64(HEADER_OFFSET))?;
    let blocks = u32::try_from(new.length.div_ceil(u64::from(new.block_size)))
        .map_err(|_| VhdError::InvalidLength(new.length))?;
    let table_length = (u64::from(blocks) * 4).next_multiple_of(SECTOR_SIZE);
    let table_length = usize::try_from(table_length).map_err(|_| ImageError::OutOfMemory)?;

    let mut bytes = try_zeroed(TABLE_OFFSET + table_length)?;
    put(&mut bytes, 0, &footer);
    bytes[TABLE_OFFSET..].fill(0xff);
    let header = &mut bytes[HEADER_OFFSET..TABLE_OFFSET];
    put(header, 0, b"cxsparse");
    put(header, 8, &u64::MAX.to_be_bytes());
    put(header, 16, &to_u64(TABLE_OFFSET).to_be_bytes());
    put(header, 24, &VERSION.to_be_bytes());
    put(header, 28, &blocks.to_be_bytes());
    put(header, 32, &new.block_size.to_be_bytes());
    let mut texts = Vec::new();
    if let Some((unique_id, place)) = parent {
        if place.paths.is_empty() || place.paths.len() > MAX_PATHS {
            return invalid("the parent needs one to eight paths");
        }
        put(header, 40, &unique_id);
        put(header, 56, &place.modified.to_be_bytes());
        put_name(header, &place.paths[0].value);
        for (index, path) in place.paths.iter().enumerate() {
            let Some(text) = encode_path(&path.value)? else {
                return invalid("a path of the parent is too long");
            };
            let code = match path.kind {
                ParentPathKind::Relative => b"W2ru",
                ParentPathKind::Volume | ParentPathKind::Absolute => b"W2ku",
            };
            let entry = 576 + 24 * index;
            put(header, entry, code);
            // The specification counts sectors here, but Windows writes bytes.
            let (space, length) = (text.bytes.len(), text.length);
            for (field, value) in [(4, space), (8, length)] {
                let value = u32::try_from(value).expect("a path has a limit");
                put(header, entry + field, &value.to_be_bytes());
            }
            let start = TABLE_OFFSET + table_length + texts.iter().map(Text::space).sum::<usize>();
            put(header, entry + 16, &to_u64(start).to_be_bytes());
            try_push(&mut texts, text)?;
        }
    }
    let sum = checksum(header, 36);
    put(header, 36, &sum.to_be_bytes());

    file.write_all_at(0, &bytes)?;
    let mut end = to_u64(bytes.len());
    for text in &texts {
        file.write_all_at(end, &text.bytes)?;
        end += to_u64(text.space());
    }
    file.write_all_at(end, &footer)?;
    Ok(file.flush()?)
}

/// A path as UTF-16, with zeros to the end of its last sector.
struct Text {
    bytes: Vec<u8>,
    length: usize,
}

impl Text {
    fn space(&self) -> usize {
        self.bytes.len()
    }
}

/// Returns `None` if the path is too long.
fn encode_path(path: &str) -> Result<Option<Text>, ImageError> {
    let length = path.encode_utf16().count() * 2;
    let limit = usize::try_from(MAX_PARENT_LOCATOR_BYTES).unwrap_or(usize::MAX);
    if length == 0 || length > limit {
        return Ok(None);
    }
    let mut bytes = try_zeroed(length.next_multiple_of(FOOTER_SIZE))?;
    for (unit, place) in path.encode_utf16().zip(bytes.as_chunks_mut().0) {
        *place = unit.to_le_bytes();
    }
    Ok(Some(Text { bytes, length }))
}

/// Writes the file name of the parent to the header. A long name loses its end.
fn put_name(header: &mut [u8], path: &str) {
    let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
    let places = header[64..64 + NAME_LENGTH - 2].as_chunks_mut().0;
    for (unit, place) in name.encode_utf16().zip(places) {
        *place = unit.to_be_bytes();
    }
}
