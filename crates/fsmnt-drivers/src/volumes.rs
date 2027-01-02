//! Finds the volumes that a volume manager puts together from several disks.

use std::error::Error;
use std::fmt;

use fsmnt_device::{DeviceReader, ManagedVolume};
use tracing::{debug, warn};

/// The software that made a [`FoundVolume`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum VolumeManager {
    /// The volume manager LVM2 of Linux.
    LinuxLvm,
    /// The software RAID of Linux.
    LinuxMd,
    /// The dynamic disks of Windows.
    WindowsLdm,
}

impl fmt::Display for VolumeManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::LinuxLvm => "LVM",
            Self::LinuxMd => "md",
            Self::WindowsLdm => "LDM",
        })
    }
}

/// What a [`VolumeSource`] is. It decides which metadata can be on it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceKind {
    /// A whole disk with a partition table. The metadata at its end can belong
    /// to its last partition, so only managers of whole disks look at it.
    PartitionedDisk,
    /// A partition, a disk without a partition table, or another volume.
    Plain,
}

/// Bytes that can be a part of a volume.
pub struct VolumeSource<'r> {
    /// The bytes.
    pub reader: &'r mut dyn DeviceReader,
    /// Their length.
    pub length: u64,
    /// The logical sector size of the disk.
    pub sector_size: u32,
    /// What the bytes are.
    pub kind: SourceKind,
}

impl fmt::Debug for VolumeSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VolumeSource")
            .field("length", &self.length)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// A volume, and who made it.
#[derive(Clone, Debug)]
pub struct FoundVolume {
    /// The volume manager.
    pub manager: VolumeManager,
    /// The volume. The members of its map are indexes of the sources.
    pub volume: ManagedVolume,
}

/// A volume that exists, but that cannot be read.
#[derive(Clone, Debug)]
pub struct UnreadableVolume {
    /// The volume manager.
    pub manager: VolumeManager,
    /// The name, or the group if the whole group cannot be read.
    pub name: String,
    /// The reason, for a person.
    pub reason: String,
}

/// The result of [`find_volumes`].
#[derive(Clone, Debug, Default)]
pub struct FoundVolumes {
    /// The volumes that have a map. A member of one can be missing.
    pub volumes: Vec<FoundVolume>,
    /// The other ones.
    pub unreadable: Vec<UnreadableVolume>,
}

/// Looks for the metadata of each volume manager on `sources`.
///
/// A source without metadata is normal. Damaged metadata gives an entry in
/// [`FoundVolumes::unreadable`] and does not hide the other volumes.
#[must_use]
pub fn find_volumes(sources: &mut [VolumeSource<'_>]) -> FoundVolumes {
    let mut found = FoundVolumes::default();
    find::<Md>(sources, &mut found);
    find::<Lvm>(sources, &mut found);
    find::<Ldm>(sources, &mut found);
    debug!(
        volumes = found.volumes.len(),
        unreadable = found.unreadable.len(),
        "looked for volume managers"
    );
    found
}

/// The common shape of the parsers.
trait Manager {
    const KIND: VolumeManager;
    /// Whether the metadata describes a whole disk, also one with a partition
    /// table.
    const WHOLE_DISKS: bool = false;
    type Member;

    fn read(source: &mut VolumeSource<'_>) -> Result<Option<Self::Member>, Box<dyn Error>>;
    fn is_same_group(left: &Self::Member, right: &Self::Member) -> bool;
    fn volumes(members: &[Self::Member]) -> Result<Vec<ManagedVolume>, Box<dyn Error>>;
    /// The names of the volumes without a map, and the reasons.
    fn unsupported(_members: &[Self::Member]) -> Vec<(String, String)> {
        Vec::new()
    }
}

fn find<M: Manager>(sources: &mut [VolumeSource<'_>], found: &mut FoundVolumes) {
    let mut unreadable = |name: String, reason: String| {
        warn!(manager = %M::KIND, %name, %reason, "cannot read a volume");
        found.unreadable.push(UnreadableVolume {
            manager: M::KIND,
            name,
            reason,
        });
    };
    let mut groups: Vec<Vec<(usize, M::Member)>> = Vec::new();
    for (index, source) in sources.iter_mut().enumerate() {
        if source.kind == SourceKind::PartitionedDisk && !M::WHOLE_DISKS {
            continue;
        }
        match M::read(source) {
            Ok(None) => {}
            Ok(Some(member)) => {
                // A member can join groups that did not know each other.
                let (joined, others): (Vec<_>, Vec<_>) = groups.into_iter().partition(|group| {
                    group
                        .iter()
                        .any(|(_, known)| M::is_same_group(known, &member))
                });
                groups = others;
                let mut group: Vec<_> = joined.into_iter().flatten().collect();
                group.push((index, member));
                groups.push(group);
            }
            Err(error) => unreadable(format!("source {index}"), error.to_string()),
        }
    }
    for group in groups {
        let (indexes, members): (Vec<usize>, Vec<M::Member>) = group.into_iter().unzip();
        for (name, reason) in M::unsupported(&members) {
            unreadable(name, reason);
        }
        match M::volumes(&members) {
            Ok(volumes) => found
                .volumes
                .extend(volumes.into_iter().map(|volume| FoundVolume {
                    manager: M::KIND,
                    volume: ManagedVolume {
                        map: volume.map.with_members(|member| indexes[member]),
                        ..volume
                    },
                })),
            Err(error) => unreadable(format!("group on sources {indexes:?}"), error.to_string()),
        }
    }
}

struct Lvm;

impl Manager for Lvm {
    const KIND: VolumeManager = VolumeManager::LinuxLvm;
    type Member = linux_lvm::Member;

    fn read(source: &mut VolumeSource<'_>) -> Result<Option<Self::Member>, Box<dyn Error>> {
        let member =
            linux_lvm::Member::read(&mut source.reader, source.length, source.sector_size)?;
        Ok(member.filter(linux_lvm::Member::in_use))
    }

    /// A physical volume without metadata text does not know its group, but the
    /// other ones list it.
    fn is_same_group(left: &Self::Member, right: &Self::Member) -> bool {
        (left.group() == right.group() && left.group() != linux_lvm::NO_GROUP)
            || left.lists(right)
            || right.lists(left)
    }

    fn volumes(members: &[Self::Member]) -> Result<Vec<ManagedVolume>, Box<dyn Error>> {
        Ok(linux_lvm::volumes(members)?)
    }

    fn unsupported(members: &[Self::Member]) -> Vec<(String, String)> {
        // `volumes` reports an error of the whole group.
        linux_lvm::unsupported_volumes(members)
            .unwrap_or_default()
            .into_iter()
            .map(|volume| (volume.name, volume.reason.to_string()))
            .collect()
    }
}

struct Md;

impl Manager for Md {
    const KIND: VolumeManager = VolumeManager::LinuxMd;
    type Member = linux_md::Member;

    fn read(source: &mut VolumeSource<'_>) -> Result<Option<Self::Member>, Box<dyn Error>> {
        Ok(linux_md::Member::read(
            &mut source.reader,
            source.length,
            source.sector_size,
        )?)
    }

    fn is_same_group(left: &Self::Member, right: &Self::Member) -> bool {
        left.group() == right.group()
    }

    fn volumes(members: &[Self::Member]) -> Result<Vec<ManagedVolume>, Box<dyn Error>> {
        for member in members {
            let name = member.name();
            if member.has_bad_blocks() {
                warn!(%name, "a disk of the RAID lists bad blocks; they are read as they are");
            }
            if member.has_journal() {
                warn!(%name, "the RAID has a journal, which is not replayed; the last writes can be missing");
            }
            if member.synced().is_some() {
                warn!(%name, "the RAID was not in sync; data that comes from the parity can be old");
            }
        }
        Ok(linux_md::volumes(members)?)
    }
}

struct Ldm;

impl Manager for Ldm {
    const KIND: VolumeManager = VolumeManager::WindowsLdm;
    const WHOLE_DISKS: bool = true;
    type Member = nt_ldm::Member;

    fn read(source: &mut VolumeSource<'_>) -> Result<Option<Self::Member>, Box<dyn Error>> {
        Ok(nt_ldm::Member::read(
            &mut source.reader,
            source.length,
            source.sector_size,
        )?)
    }

    fn is_same_group(left: &Self::Member, right: &Self::Member) -> bool {
        left.group() == right.group()
    }

    fn volumes(members: &[Self::Member]) -> Result<Vec<ManagedVolume>, Box<dyn Error>> {
        Ok(nt_ldm::volumes(members)?)
    }

    fn unsupported(members: &[Self::Member]) -> Vec<(String, String)> {
        nt_ldm::unsupported_volumes(members)
            .unwrap_or_default()
            .into_iter()
            .map(|volume| (volume.name, volume.error.to_string()))
            .collect()
    }
}
