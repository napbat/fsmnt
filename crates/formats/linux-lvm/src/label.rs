//! The label in the first sectors, and the header of the physical volume.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes;
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::{try_collect, try_push};

use crate::checksum::checksum;
use crate::error::{LabelFault, LvmError, Result};
use crate::uuid::Uuid;

/// The size of a label. LVM counts sectors of 512 bytes on each disk.
pub(crate) const SECTOR: usize = 512;

/// The label is in one of the first four sectors.
pub(crate) const SCAN_SIZE: usize = 4 * SECTOR;

/// A part of a physical volume that holds the bytes of the volumes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataArea {
    /// The offset on the member, in bytes.
    pub offset: u64,
    /// The length in bytes. Zero means up to the end of the member.
    pub length: u64,
}

/// The header of a physical volume.
#[derive(Debug)]
pub(crate) struct Header {
    pub(crate) sector: u64,
    pub(crate) uuid: Uuid,
    pub(crate) device_size: u64,
    pub(crate) data_areas: Vec<DataArea>,
    /// The offsets of the metadata areas.
    pub(crate) metadata_areas: Vec<u64>,
    pub(crate) in_use: bool,
}

/// Finds the label in the first bytes of a member.
///
/// A valid label wins over a damaged one in an earlier sector.
pub(crate) fn find(start: &[u8]) -> Result<Option<Header>> {
    let mut fault = None;
    for (number, sector) in (0_u64..).zip(start.as_chunks::<SECTOR>().0) {
        if !sector.starts_with(b"LABELONE") || &sector[24..32] != b"LVM2 001" {
            continue;
        }
        match parse(number, sector) {
            Ok(header) => return Ok(Some(header)),
            Err(LvmError::Label(found)) => fault = fault.or(Some(found)),
            Err(error) => return Err(error),
        }
    }
    fault.map_or(Ok(None), |fault| Err(LvmError::Label(fault)))
}

const LAYOUT: LvmError = LvmError::Label(LabelFault::Layout);

fn parse(number: u64, sector: &[u8]) -> Result<Header> {
    if !is_checksum(checksum(&[&sector[20..]]), bytes::le_u32(sector, 16)) {
        return Err(LvmError::Label(LabelFault::Checksum));
    }
    if bytes::le_u64(sector, 8) != number {
        return Err(LvmError::Label(LabelFault::Sector));
    }
    let offset = usize::try_from(bytes::le_u32(sector, 20)).map_err(|_| LAYOUT)?;
    let header = sector.get(offset..).ok_or(LAYOUT)?;
    let (uuid, rest) = header
        .split_first_chunk::<{ Uuid::LENGTH }>()
        .ok_or(LAYOUT)?;
    let (device_size, rest) = rest.split_first_chunk().ok_or(LAYOUT)?;
    let (data_areas, rest) = locations(rest)?;
    let (metadata_areas, rest) = locations(rest)?;
    // The extension came later. Its second version added the flag.
    let in_use = rest.len() >= 8 && bytes::le_u32(rest, 0) >= 2 && bytes::le_u32(rest, 4) & 1 != 0;
    Ok(Header {
        sector: number,
        uuid: Uuid::from_bytes(*uuid).ok_or(LvmError::Label(LabelFault::Uuid))?,
        device_size: u64::from_le_bytes(*device_size),
        data_areas,
        metadata_areas: try_collect(metadata_areas.iter().map(|area| area.offset))?,
        in_use,
    })
}

/// Reads a list of offsets and lengths. An offset of zero ends it.
fn locations(mut rest: &[u8]) -> Result<(Vec<DataArea>, &[u8])> {
    let mut areas = Vec::new();
    loop {
        let (entry, after) = rest.split_first_chunk::<16>().ok_or(LAYOUT)?;
        rest = after;
        let offset = bytes::le_u64(entry, 0);
        if offset == 0 {
            return Ok((areas, rest));
        }
        let length = bytes::le_u64(entry, 8);
        try_push(&mut areas, DataArea { offset, length })?;
    }
}
