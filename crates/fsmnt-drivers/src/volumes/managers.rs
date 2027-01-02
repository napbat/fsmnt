//! The volume managers, and the search that they share.

use alloc::string::String;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

use fsmnt_device::ManagedVolume;
use fsmnt_parser_core::memory::{OutOfMemory, try_format, try_push};
use tracing::warn;

use super::{
    FoundVolume, FoundVolumes, SourceKind, UnreadableVolume, VolumeError, VolumeManager,
    VolumeSource,
};

/// The common shape of the parsers.
pub(super) trait Manager {
    const KIND: VolumeManager;
    /// Whether the metadata describes a whole disk, also one with a partition
    /// table.
    const WHOLE_DISKS: bool = false;
    type Member;
    type Error: Error + Send + Sync + 'static;

    fn read(source: &VolumeSource<'_>) -> Result<Option<Self::Member>, Self::Error>;
    fn is_same_group(left: &Self::Member, right: &Self::Member) -> bool;
    fn volumes(members: &[Self::Member]) -> Result<Vec<ManagedVolume>, Self::Error>;
    fn is_short_of_memory(error: &Self::Error) -> bool;
    /// The names of the volumes without a map, and the reasons.
    fn unsupported(_members: &[Self::Member]) -> Result<Vec<(String, VolumeError)>, OutOfMemory> {
        Ok(Vec::new())
    }
}

/// Gives each volume of `volumes` its name and its error. An error of the whole
/// group comes from [`Manager::volumes`] too, so this function leaves it out.
#[cfg(any(feature = "ldm", feature = "lvm"))]
fn named_errors<M: Manager, V, E: Error + Send + Sync + 'static>(
    volumes: Result<Vec<V>, M::Error>,
    name_and_error: impl Fn(V) -> (String, E),
) -> Result<Vec<(String, VolumeError)>, OutOfMemory> {
    let mut named = Vec::new();
    match volumes {
        Ok(volumes) => {
            for volume in volumes {
                let (name, error) = name_and_error(volume);
                try_push(&mut named, (name, VolumeError::try_new(error)?))?;
            }
        }
        Err(error) if M::is_short_of_memory(&error) => return Err(OutOfMemory),
        Err(_) => {}
    }
    Ok(named)
}

/// A group of members, each with the index of its source.
type Group<M> = Vec<(usize, <M as Manager>::Member)>;

/// Adds `member` to the group that it belongs to. It can join groups that did
/// not know each other.
fn add_member<M: Manager>(
    groups: &mut Vec<Group<M>>,
    index: usize,
    member: M::Member,
) -> Result<(), OutOfMemory> {
    let mut joined = Group::<M>::new();
    let mut place = 0;
    while let Some(group) = groups.get_mut(place) {
        if group
            .iter()
            .any(|(_, known)| M::is_same_group(known, &member))
        {
            joined.try_reserve(group.len())?;
            joined.append(group);
            groups.remove(place);
        } else {
            place += 1;
        }
    }
    try_push(&mut joined, (index, member))?;
    try_push(groups, joined)
}

pub(super) fn find<M: Manager>(
    sources: &[VolumeSource<'_>],
    found: &mut FoundVolumes,
) -> Result<(), OutOfMemory> {
    let mut groups = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        if source.kind == SourceKind::PartitionedDisk && !M::WHOLE_DISKS {
            continue;
        }
        match M::read(source) {
            Ok(None) => {}
            Ok(Some(member)) => add_member::<M>(&mut groups, index, member)?,
            Err(error) => {
                add_damaged::<M>(found, format_args!("source {index}"), error)?;
            }
        }
    }
    for group in groups {
        let mut indexes = Vec::new();
        let mut members = Vec::new();
        for (index, member) in group {
            try_push(&mut indexes, index)?;
            try_push(&mut members, member)?;
        }
        for (name, reason) in M::unsupported(&members)? {
            add_unreadable::<M>(found, name, reason)?;
        }
        match M::volumes(&members) {
            Ok(volumes) => {
                for volume in volumes {
                    let volume = FoundVolume {
                        manager: M::KIND,
                        volume: ManagedVolume {
                            map: volume.map.with_members(|member| indexes[member]),
                            ..volume
                        },
                    };
                    try_push(&mut found.volumes, volume)?;
                }
            }
            Err(error) => {
                add_damaged::<M>(found, format_args!("group on sources {indexes:?}"), error)?;
            }
        }
    }
    Ok(())
}

/// Adds metadata that cannot be read, unless only the memory is missing.
fn add_damaged<M: Manager>(
    found: &mut FoundVolumes,
    name: fmt::Arguments<'_>,
    error: M::Error,
) -> Result<(), OutOfMemory> {
    if M::is_short_of_memory(&error) {
        return Err(OutOfMemory);
    }
    add_unreadable::<M>(found, try_format(name)?, VolumeError::try_new(error)?)
}

fn add_unreadable<M: Manager>(
    found: &mut FoundVolumes,
    name: String,
    reason: VolumeError,
) -> Result<(), OutOfMemory> {
    warn!(manager = %M::KIND, %name, %reason, "cannot read a volume");
    let volume = UnreadableVolume {
        manager: M::KIND,
        name,
        reason,
    };
    try_push(&mut found.unreadable, volume)
}

#[cfg(feature = "lvm")]
pub(super) struct Lvm;

#[cfg(feature = "lvm")]
impl Manager for Lvm {
    const KIND: VolumeManager = VolumeManager::LinuxLvm;
    type Member = linux_lvm::Member;
    type Error = linux_lvm::LvmError;

    fn is_short_of_memory(error: &Self::Error) -> bool {
        matches!(error, linux_lvm::LvmError::OutOfMemory(_))
    }

    fn read(source: &VolumeSource<'_>) -> Result<Option<Self::Member>, Self::Error> {
        let member = linux_lvm::Member::read(source.reader, source.length, source.sector_size)?;
        Ok(member.filter(linux_lvm::Member::in_use))
    }

    /// A physical volume without metadata text does not know its group, but the
    /// other ones list it.
    fn is_same_group(left: &Self::Member, right: &Self::Member) -> bool {
        (left.group() == right.group() && left.group() != linux_lvm::NO_GROUP)
            || left.lists(right)
            || right.lists(left)
    }

    fn volumes(members: &[Self::Member]) -> Result<Vec<ManagedVolume>, Self::Error> {
        linux_lvm::volumes(members)
    }

    fn unsupported(members: &[Self::Member]) -> Result<Vec<(String, VolumeError)>, OutOfMemory> {
        let volumes = linux_lvm::unsupported_volumes(members);
        named_errors::<Self, _, _>(volumes, |volume| (volume.name, volume.reason))
    }
}

#[cfg(feature = "md")]
pub(super) struct Md;

#[cfg(feature = "md")]
impl Manager for Md {
    const KIND: VolumeManager = VolumeManager::LinuxMd;
    type Member = linux_md::Member;
    type Error = linux_md::MdError;

    fn is_short_of_memory(error: &Self::Error) -> bool {
        matches!(error, linux_md::MdError::OutOfMemory(_))
    }

    fn read(source: &VolumeSource<'_>) -> Result<Option<Self::Member>, Self::Error> {
        linux_md::Member::read(source.reader, source.length, source.sector_size)
    }

    fn is_same_group(left: &Self::Member, right: &Self::Member) -> bool {
        left.group() == right.group()
    }

    fn volumes(members: &[Self::Member]) -> Result<Vec<ManagedVolume>, Self::Error> {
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
        linux_md::volumes(members)
    }
}

#[cfg(feature = "ldm")]
pub(super) struct Ldm;

#[cfg(feature = "ldm")]
impl Manager for Ldm {
    const KIND: VolumeManager = VolumeManager::WindowsLdm;
    const WHOLE_DISKS: bool = true;
    type Member = nt_ldm::Member;
    type Error = nt_ldm::LdmError;

    fn is_short_of_memory(error: &Self::Error) -> bool {
        matches!(error, nt_ldm::LdmError::OutOfMemory(_))
    }

    fn read(source: &VolumeSource<'_>) -> Result<Option<Self::Member>, Self::Error> {
        nt_ldm::Member::read(source.reader, source.length, source.sector_size)
    }

    fn is_same_group(left: &Self::Member, right: &Self::Member) -> bool {
        left.group() == right.group()
    }

    fn volumes(members: &[Self::Member]) -> Result<Vec<ManagedVolume>, Self::Error> {
        nt_ldm::volumes(members)
    }

    fn unsupported(members: &[Self::Member]) -> Result<Vec<(String, VolumeError)>, OutOfMemory> {
        let volumes = nt_ldm::unsupported_volumes(members);
        named_errors::<Self, _, _>(volumes, |volume| (volume.name, volume.error))
    }
}
