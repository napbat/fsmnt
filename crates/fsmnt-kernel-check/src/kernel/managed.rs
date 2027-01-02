//! A volume over several disks.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_device::{
    AssembledVolume, DeviceMember, DiskReader, PartitionReader, ReadAt, SourceMemberId,
};
use fsmnt_drivers::{SourceKind, VolumeSource, find_volumes};
use fsmnt_parser_core::memory::{try_box, try_collect, try_push};
use fsmnt_vfs::FsResult;

use super::image::Image;
use super::volumes::unexpected;

const SECTOR: u32 = 512;

/// Returns the logical volume of LVM on the RAID whose members are the first
/// partitions of `disks`.
pub(super) fn volume(disks: &[Image]) -> FsResult<AssembledVolume> {
    let mut partitions = Vec::new();
    for &disk in disks {
        let table = DiskReader::new(disk)?;
        let partition = table.mbr_partition(0).expect("a partition");
        let (offset, length) = (partition.start_offset(SECTOR), partition.size_bytes(SECTOR));
        try_push(&mut partitions, PartitionReader::new(disk, offset, length))?;
    }
    let raid = assemble(partitions)?;
    assemble(try_collect([raid])?)
}

/// Puts the one volume together that is on `sources`.
fn assemble(sources: Vec<impl ReadAt + 'static>) -> FsResult<AssembledVolume> {
    let mut readers = Vec::new();
    for source in &sources {
        let source = VolumeSource {
            reader: source,
            length: source.size()?,
            sector_size: SECTOR,
            kind: SourceKind::Plain,
        };
        try_push(&mut readers, source)?;
    }
    let mut found = find_volumes(&readers)?;
    assert!(found.unreadable.is_empty(), "{:?}", found.unreadable);
    let volume = found.volumes.pop().expect("a volume").volume;

    let mut members = Vec::new();
    for source in sources {
        let length = source.size()?;
        let source: Box<dyn ReadAt> = try_box(source)?;
        let identity = SourceMemberId::Synthetic(String::new());
        let member = DeviceMember::new(identity, source, length, SECTOR).map_err(unexpected)?;
        try_push(&mut members, Some(member))?;
    }
    AssembledVolume::new(volume.map, members).map_err(unexpected)
}
