//! Builds storage pools from the description of the format, and reads their virtual
//! disks.

pub mod disk;
pub mod fixture;
pub mod log;
pub mod pool;
pub mod record;

use std::sync::Arc;

use fsmnt_device::{AssembledVolume, DeviceMember, ManagedVolume, SourceMemberId};
use fsmnt_parser_core::io::ReadAt;
use nt_storage_spaces::{Disk, Member, SpacesError, UnsupportedVolume};

use disk::Sparse;

/// Changes a small number to a length in memory.
pub fn size(number: impl Into<u64>) -> usize {
    usize::try_from(number.into()).expect("a small number")
}

/// The disks of a pool, with their metadata.
pub struct Opened {
    pub disks: Vec<Arc<Sparse>>,
    pub members: Vec<Member>,
}

pub fn read_member(disk: &Sparse) -> Result<Option<Member>, SpacesError> {
    Member::read(disk, disk.length(), disk.sector_size)
}

pub fn open(disks: &[Arc<Sparse>]) -> Opened {
    let members = disks.iter().map(|disk| {
        read_member(disk)
            .expect("good metadata")
            .expect("a disk of a pool")
    });
    Opened {
        members: members.collect(),
        disks: disks.to_vec(),
    }
}

impl Opened {
    /// The disks, without the ones whose index is in `missing`.
    pub fn without(&self, missing: &[usize]) -> Vec<Disk<'_>> {
        let disks = self.members.iter().zip(&self.disks).enumerate();
        disks
            .filter(|(index, _)| !missing.contains(index))
            .map(|(_, (member, disk))| Disk {
                member,
                reader: &**disk,
            })
            .collect()
    }

    pub fn volumes(&self) -> Result<Vec<ManagedVolume>, SpacesError> {
        nt_storage_spaces::volumes(&self.without(&[]))
    }

    /// The one virtual disk that has a map.
    pub fn volume(&self) -> ManagedVolume {
        let mut volumes = self.volumes().expect("a virtual disk with a map");
        assert_eq!(volumes.len(), 1);
        volumes.remove(0)
    }

    /// The one virtual disk that has no map.
    pub fn refused(&self) -> SpacesError {
        let mut volumes =
            nt_storage_spaces::unsupported_volumes(&self.without(&[])).expect("the pool is good");
        assert_eq!(volumes.len(), 1);
        let UnsupportedVolume { error, .. } = volumes.remove(0);
        error
    }

    /// Reads a virtual disk without some of the disks.
    pub fn assemble(&self, index: usize, missing: &[usize]) -> AssembledVolume {
        let disks = self.without(missing);
        let volume = nt_storage_spaces::volumes(&disks)
            .expect("a virtual disk with a map")
            .remove(index);
        let there = (0..self.disks.len()).filter(|index| !missing.contains(index));
        let members = there.map(|index| Some(device(&self.disks[index])));
        AssembledVolume::new_incomplete(volume.map, members.collect())
            .expect("the map has only these members")
    }
}

fn device(disk: &Arc<Sparse>) -> DeviceMember {
    let id = SourceMemberId::Synthetic("disk".into());
    DeviceMember::new(
        id,
        Box::new(Arc::clone(disk)),
        disk.length(),
        disk.sector_size,
    )
    .expect("a valid sector size")
}

/// Checks that a virtual disk has exactly these bytes.
pub fn check_content(volume: &AssembledVolume, expected: &[u8]) {
    assert_eq!(volume.length(), expected.len() as u64);
    // The length is not a divisor of a chunk, so reads start everywhere.
    let mut buffer = vec![0; 100_003];
    for (index, expected) in expected.chunks(buffer.len()).enumerate() {
        let start = index * buffer.len();
        let bytes = &mut buffer[..expected.len()];
        volume
            .read_exact_at(start as u64, bytes)
            .unwrap_or_else(|error| panic!("a read at {start:#x}: {error}"));
        if let Some(wrong) = bytes.iter().zip(expected).position(|(a, b)| a != b) {
            panic!("another byte at {:#x}", start + wrong);
        }
    }
}
