//! The table of contents (`TOCBLOCK`) of the private region.

use fsmnt_parser_core::io::ReadAt;

use crate::error::{LdmError, Result, Structure, malformed};
use crate::field::{BLOCK, Block, be_u16, be_u64, check_sum, read_block, until_nul};
use crate::locate::fits;
use crate::private_header::PrivateHeader;

const MAGIC: [u8; 8] = *b"TOCBLOCK";

/// The offset of the first entry, and the length of an entry.
const ENTRIES: usize = 0x24;
const ENTRY_LENGTH: usize = 34;

/// The name of the region with the database.
const DATABASE: &[u8] = b"config";

/// The flags of a region that is not usable: it does not exist, or it is deleted
/// or disabled.
const UNUSABLE: u16 = 0x01 | 0x04 | 0x08;

/// The region of the database, in bytes from the start of the disk.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DatabaseRegion {
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

impl DatabaseRegion {
    /// Reads the table of contents that belongs to the private header.
    ///
    /// Windows first writes a new table, and then the private header that points
    /// to it. So a table with the sequence number of the header is the current
    /// one. If there is none, the newest valid table is used.
    pub(crate) fn read(
        source: &(impl ReadAt + ?Sized),
        header: &PrivateHeader,
        block: &mut Block,
    ) -> Result<Self> {
        let sectors = header.private_sectors;
        let [first, second] = header.contents;
        let places = [
            Some(first),
            Some(second),
            Some(1),
            Some(2),
            sectors.checked_sub(3),
            sectors.checked_sub(2),
        ];
        let mut newest: Option<(u64, Self)> = None;
        let mut failure = None;
        for sector in places.into_iter().flatten() {
            if sector >= sectors {
                continue;
            }
            // `PrivateHeader` checked that the private region is on the disk.
            let offset = header.private_start + sector * header.sector_size;
            let copy =
                read_block(source, offset, block).and_then(|block| Self::parse(block, header));
            match copy {
                Ok(Some((sequence, region))) => {
                    if sequence == header.sequence {
                        return Ok(region);
                    }
                    if newest.is_none_or(|(newest, _)| sequence > newest) {
                        newest = Some((sequence, region));
                    }
                }
                Ok(None) => {}
                Err(error @ LdmError::OutOfMemory(_)) => return Err(error),
                Err(error) => {
                    failure.get_or_insert(error);
                }
            }
        }
        newest
            .map(|(_, region)| region)
            .ok_or_else(|| failure.unwrap_or(LdmError::Missing(Structure::Contents)))
    }

    /// Returns the sequence number of a table, and the region of the database.
    fn parse(block: &Block, header: &PrivateHeader) -> Result<Option<(u64, Self)>> {
        const STRUCTURE: Structure = Structure::Contents;
        if !block.starts_with(&MAGIC) {
            return Ok(None);
        }
        check_sum(block, STRUCTURE)?;
        let entry = (ENTRIES..=BLOCK - ENTRY_LENGTH)
            .step_by(ENTRY_LENGTH)
            .find(|&entry| {
                until_nul(&block[entry..entry + 8]) == DATABASE
                    && be_u16(block, entry + 8) & UNUSABLE == 0
            })
            .ok_or(malformed(STRUCTURE, "it has no region for the database"))?;
        let (start, sectors) = (be_u64(block, entry + 10), be_u64(block, entry + 18));
        if sectors == 0 || !fits(start, sectors, header.private_sectors) {
            return Err(malformed(
                STRUCTURE,
                "the database is not in the private region",
            ));
        }
        Ok(Some((
            be_u64(block, 0x0C),
            Self {
                offset: header.private_start + start * header.sector_size,
                length: sectors * header.sector_size,
            },
        )))
    }
}
