//! A volume over several disks.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_device::{
    AssembledVolume, DeviceMember, DiskReader, PartitionReader, ReadAt, SourceMemberId,
};
use fsmnt_drivers::{SourceKind, VolumeSource, find_volumes};
use fsmnt_parser_core::io;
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
    let raid = assemble(partitions, SourceKind::Plain)?;
    assemble(try_collect([raid])?, SourceKind::Plain)
}

/// Returns the partition of the virtual disk of a storage pool.
pub(super) fn partition(disks: &[Image]) -> FsResult<PartitionReader<AssembledVolume>> {
    let disks = try_collect(disks.iter().copied())?;
    let disk = assemble(disks, SourceKind::PartitionedDisk)?;
    let table = DiskReader::new(disk)?;
    // The first entry of the table is empty.
    let partition = table.gpt_partition(1).map_err(io::Error::from)?;
    let offset = partition.start_offset(SECTOR).expect("a valid partition");
    let length = partition.size_bytes(SECTOR).expect("a valid partition");
    Ok(PartitionReader::new(table.into_inner(), offset, length))
}

/// Puts the one volume together that is on `sources`.
fn assemble(sources: Vec<impl ReadAt + 'static>, kind: SourceKind) -> FsResult<AssembledVolume> {
    let mut readers = Vec::new();
    for source in &sources {
        let source = VolumeSource {
            reader: source,
            length: source.size()?,
            sector_size: SECTOR,
            kind,
        };
        try_push(&mut readers, source)?;
    }
    let mut found = find_volumes(&readers)?;
    assert!(found.unreadable.is_empty(), "{:?}", found.unreadable);
    let found = found.volumes.pop().expect("a volume");
    assert_eq!(found.sector_size, SECTOR);
    let volume = found.volume;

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
