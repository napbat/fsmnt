//! Volumes on several disks.

use fsmnt_device::{
    AssembledVolume, DeviceMember, DiskReader, PartitionReader, ReadAt, SourceMemberId,
};
use fsmnt_drivers::{VolumeSource, find_volumes};

use crate::Script;
use crate::disk::Disk;
use crate::fixtures::member_kind;
use crate::volume::read_places;

/// A volume can be on another one.
const LAYERS: usize = 3;
/// The volumes of one layer that the target reads.
const VOLUMES: usize = 16;

type Source = Box<dyn ReadAt>;

/// Returns the offset and the length of some partitions of a disk.
fn partitions(disk: &Disk) -> Vec<(u64, u64)> {
    let Ok(reader) = DiskReader::new(disk.clone()) else {
        return Vec::new();
    };
    let gpt = (0..reader.partition_count().min(8)).filter_map(|index| {
        let partition = reader.gpt_partition(index).ok()?;
        Some((partition.start_offset(512)?, partition.size_bytes(512)?))
    });
    let mbr = reader.resolved_mbr_partitions().take(8);
    let mbr = mbr.map(|partition| (partition.start_offset(512), partition.size_bytes(512)));
    gpt.chain(mbr).collect()
}

/// Puts the volumes of the disks together, and reads some of their bytes. The script can
/// leave out a disk.
///
/// # Panics
///
/// Panics if the library does.
pub fn read(disks: &[Disk], mut script: Script<'_>) {
    let missing = usize::from(script.byte());
    let disks = disks.iter().enumerate();
    let mut sources: Vec<(Source, bool)> = Vec::new();
    for (index, disk) in disks {
        // With zero, no disk is missing.
        if index + 1 == missing {
            continue;
        }
        let partitions = partitions(disk);
        sources.push((Box::new(disk.clone()), !partitions.is_empty()));
        for (offset, length) in partitions.into_iter().take(8) {
            sources.push((
                Box::new(PartitionReader::new(disk.clone(), offset, length)),
                false,
            ));
        }
    }
    for _ in 0..LAYERS {
        let members: Vec<_> = sources
            .drain(..)
            .filter_map(|(source, has_table)| {
                let length = source.size().ok()?;
                let id = SourceMemberId::Synthetic(String::new());
                Some((DeviceMember::new(id, source, length, 512).ok()?, has_table))
            })
            .collect();
        let found = find_volumes(
            &members
                .iter()
                .map(|(member, has_table)| VolumeSource {
                    reader: member,
                    length: member.length(),
                    sector_size: 512,
                    kind: member_kind(*has_table),
                })
                .collect::<Vec<_>>(),
        );
        let Ok(found) = found else {
            return;
        };
        let members: Vec<_> = members
            .into_iter()
            .map(|(member, _)| std::sync::Arc::new(member))
            .collect();
        for volume in found.volumes.into_iter().take(VOLUMES) {
            let parts = members.iter().map(|member| {
                let id = SourceMemberId::Synthetic(String::new());
                DeviceMember::new(
                    id,
                    Box::new(std::sync::Arc::clone(member)),
                    member.length(),
                    512,
                )
                .ok()
            });
            let starts: Vec<_> = volume
                .volume
                .map
                .segments()
                .iter()
                .map(|part| part.start)
                .take(8)
                .collect();
            let Ok(volume) = AssembledVolume::new(volume.volume.map, parts.collect()) else {
                continue;
            };
            for start in starts {
                read_places(volume.length(), |offset, buffer| {
                    volume.read_at(start.saturating_add(offset), buffer).ok()
                });
            }
            sources.push((Box::new(volume), false));
        }
    }
}
