//! The header of a physical disk (`SPACEDB`).

use crate::checksum::crc32_without;
use crate::error::{Result, SpacesError, Structure, malformed};
use crate::field::{BLOCK, Block, array, be_u16, be_u32};
use crate::guid::Guid;
use fsmnt_parser_core::is_checksum;

const STRUCTURE: Structure = Structure::DiskHeader;
const SIGNATURE: &[u8] = b"SPACEDB ";

/// Where the header and the databases have their length and their checksum.
const LENGTH: usize = 0x0A;
const CHECKSUM: usize = 0x0C;

/// A bit of the flags: the disk has a copy of the pool database.
const HAS_DATABASE: u16 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct DiskHeader {
    pub(crate) pool: Guid,
    pub(crate) disk: Guid,
    pub(crate) has_database: bool,
}

impl DiskHeader {
    pub(crate) fn parse(block: &Block) -> Result<Self> {
        check(block, SIGNATURE, STRUCTURE)?;
        match be_u16(block, 0x08) {
            // Each disk of such an old pool has a copy of the database.
            1 => Ok(Self {
                pool: array(block, 0x10),
                disk: array(block, 0x20),
                has_database: true,
            }),
            2 | 3 => Ok(Self {
                pool: array(block, 0x20),
                disk: array(block, 0x30),
                has_database: be_u16(block, 0x40) & HAS_DATABASE != 0,
            }),
            version => Err(SpacesError::Version {
                structure: STRUCTURE,
                version: u32::from(version),
            }),
        }
    }
}

/// Checks the start of a header: the signature, the length and the checksum.
pub(crate) fn check(block: &Block, signature: &[u8], structure: Structure) -> Result<()> {
    if !block.starts_with(signature) {
        return Err(SpacesError::Missing(structure));
    }
    if !is_checksum(crc32_without(block, CHECKSUM), be_u32(block, CHECKSUM)) {
        return Err(SpacesError::Checksum(structure));
    }
    if usize::from(be_u16(block, LENGTH)) != BLOCK {
        return Err(malformed(structure, "the length of its header is unknown"));
    }
    Ok(())
}
