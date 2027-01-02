//! Reads the disks that `fsmnt_testkit::ldm` builds.

use fsmnt_parser_core::block_map::{ManagedVolume, Mapping, Place};
use fsmnt_testkit::ldm::MBR_DATA;
use nt_ldm::{LdmError, Member};

pub fn read(disk: &[u8]) -> Result<Option<Member>, LdmError> {
    let length = disk.len() as u64;
    Member::read(disk, length, 512)
}

pub fn member(disk: &[u8]) -> Member {
    read(disk).expect("valid metadata").expect("a dynamic disk")
}

/// Returns the place at a sector of the public region of an MBR disk.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a column of a mapping is an `Option`"
)]
pub fn at(member: usize, sector: u64) -> Option<Place> {
    Some(Place {
        member,
        offset: (MBR_DATA + sector) * 512,
    })
}

/// Returns the segments of a volume as their start, length and mapping. The unit is
/// a sector.
pub fn segments(volume: &ManagedVolume) -> Vec<(u64, u64, Mapping)> {
    volume
        .map
        .segments()
        .iter()
        .map(|segment| {
            (
                segment.start / 512,
                segment.length / 512,
                segment.mapping.clone(),
            )
        })
        .collect()
}
