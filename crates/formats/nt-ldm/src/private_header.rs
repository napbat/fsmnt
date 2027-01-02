//! The private header (`PRIVHEAD`).

use fsmnt_parser_core::io::ReadAt;

use crate::error::{LdmError, Result, Structure, malformed};
use crate::field::{Block, array, be_u16, be_u32, be_u64, check_sum, read_block, until_nul};
use crate::guid;
use crate::locate::{self, fits};

const MAGIC: [u8; 8] = *b"PRIVHEAD";

/// The versions of Windows 2000 to 2003, and of Windows Vista and later.
const VERSIONS: [(u16, u16); 2] = [(2, 11), (2, 12)];

#[derive(Clone, Debug)]
pub(crate) struct PrivateHeader {
    /// Each change of the tables of contents adds one.
    pub(crate) sequence: u64,
    pub(crate) disk: [u8; 16],
    pub(crate) group: [u8; 16],
    /// The bytes of one sector, which is the unit of the private region.
    pub(crate) sector_size: u64,
    /// The start and the length of the public region in bytes.
    pub(crate) public_start: u64,
    pub(crate) public_length: u64,
    /// The start of the private region in bytes, and its length in sectors.
    pub(crate) private_start: u64,
    pub(crate) private_sectors: u64,
    /// The sectors of the current tables of contents in the private region.
    pub(crate) contents: [u64; 2],
}

impl PrivateHeader {
    /// Reads the newest valid copy.
    pub(crate) fn read(
        source: &(impl ReadAt + ?Sized),
        length: u64,
        sector_size: u32,
        block: &mut Block,
    ) -> Result<Option<Self>> {
        let Some(places) = locate::private_headers(source, length, u64::from(sector_size), block)?
        else {
            return Ok(None);
        };
        let mut newest: Option<Self> = None;
        let mut failure = None;
        for offset in places.offsets {
            match Self::read_copy(source, offset, length, block) {
                Ok(Some(header)) => {
                    if newest
                        .as_ref()
                        .is_none_or(|newest| header.sequence > newest.sequence)
                    {
                        newest = Some(header);
                    }
                }
                Ok(None) => {}
                Err(error @ LdmError::OutOfMemory(_)) => return Err(error),
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        match (newest, failure) {
            (Some(header), _) => Ok(Some(header)),
            (None, Some(error)) => Err(error),
            (None, None) if places.certain => Err(LdmError::Missing(Structure::PrivateHeader)),
            (None, None) => Ok(None),
        }
    }

    /// Reads the copy at `offset`. Returns `None` if there is no private header.
    fn read_copy(
        source: &(impl ReadAt + ?Sized),
        offset: u64,
        length: u64,
        block: &mut Block,
    ) -> Result<Option<Self>> {
        const STRUCTURE: Structure = Structure::PrivateHeader;
        let block = read_block(source, offset, block)?;
        if !block.starts_with(&MAGIC) {
            return Ok(None);
        }
        check_sum(block, STRUCTURE)?;
        let (major, minor) = (be_u16(block, 0x0C), be_u16(block, 0x0E));
        if !VERSIONS.contains(&(major, minor)) {
            return Err(LdmError::Version {
                structure: STRUCTURE,
                major,
                minor,
            });
        }
        let guid_at = |offset| {
            guid::parse(until_nul(&array::<64>(block, offset)))
                .ok_or(malformed(STRUCTURE, "a GUID is not valid"))
        };
        let sector_size = be_u32(block, 0x10F);
        if !is_sector_size(sector_size) {
            return Err(malformed(STRUCTURE, "the sector size is not valid"));
        }
        let sector_size = u64::from(sector_size);
        // Returns the bytes of a region that starts and ends on the disk.
        let region = |offset| {
            let start = be_u64(block, offset).checked_mul(sector_size)?;
            let size = be_u64(block, offset + 8).checked_mul(sector_size)?;
            (size > 0 && fits(start, size, length)).then_some((start, size))
        };
        let outside = malformed(STRUCTURE, "a region is empty or not on the disk");
        let (Some((public_start, public_length)), Some((private_start, _))) =
            (region(0x11B), region(0x12B))
        else {
            return Err(outside);
        };
        Ok(Some(Self {
            sequence: be_u64(block, 0x18),
            disk: guid_at(0x30)?,
            group: guid_at(0xB0)?,
            sector_size,
            public_start,
            public_length,
            private_start,
            private_sectors: be_u64(block, 0x133),
            contents: [be_u64(block, 0x13B), be_u64(block, 0x143)],
        }))
    }
}

pub(crate) const fn is_sector_size(size: u32) -> bool {
    size.is_power_of_two() && size >= 512 && size <= 65536
}
