//! The devices of a volume over several devices.
//!
//! Only the first device has a superblock. It lists the other ones with their sizes and
//! with the paths that they had in Linux. What is on another device shows its place, so
//! neither the order nor the names of the sources matter.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use fs_f2fs::{F2fs, F2fsSuperblock};
use fsmnt_device::{DetectedBootSector, DeviceMember, DeviceSet};
use fsmnt_driver_api::{FilesystemMemberDiscovery, FilesystemMemberId, FilesystemOpenOptions};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_format, try_push};
use fsmnt_vfs::{FsResult, TargetFilesystem};

use super::{F2fsFilesystem, F2fsOpenError, view_of};
use crate::adapter::AtPath;

/// The identity of a device: the UUID of the volume and the position.
fn identity(superblock: &F2fsSuperblock, index: usize) -> Result<FilesystemMemberId, OutOfMemory> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(24)?;
    bytes.extend_from_slice(superblock.uuid());
    bytes.extend_from_slice(&(index as u64).to_le_bytes());
    Ok(FilesystemMemberId::new(bytes))
}

/// The devices of the volume whose first device is `member`.
pub(super) fn discover(member: &DeviceMember) -> FsResult<FilesystemMemberDiscovery> {
    let (superblock, _) = F2fsSuperblock::read(member).at("/")?;
    let mut required = Vec::new();
    for index in 1..superblock.devices().len() {
        try_push(&mut required, identity(&superblock, index)?)?;
    }
    Ok(FilesystemMemberDiscovery::new(
        DetectedBootSector::F2fs,
        identity(&superblock, 0)?,
        required,
    ))
}

/// The identity of `candidate`, if it is a device of the volume on `primary`.
pub(super) fn recognize(
    primary: &DeviceMember,
    candidate: &DeviceMember,
) -> FsResult<Option<FilesystemMemberId>> {
    let Some(index) = F2fs::find_device(primary, candidate).at("/")? else {
        return Ok(None);
    };
    let (superblock, _) = F2fsSuperblock::read(primary).at("/")?;
    Ok(Some(identity(&superblock, index)?))
}

/// The sources of a volume, each at its place.
pub(super) struct Assembly {
    readers: Vec<Option<Box<dyn ReadAt>>>,
    notices: Vec<String>,
}

impl Assembly {
    /// Takes the sources in the order of the superblock.
    pub(super) fn new(readers: Vec<Option<Box<dyn ReadAt>>>) -> FsResult<Self> {
        let mut assembly = Self {
            readers,
            notices: Vec::new(),
        };
        if let Some(Some(first)) = assembly.readers.first() {
            let (superblock, _) = F2fsSuperblock::read(first).at("/")?;
            assembly.report_missing(&superblock)?;
        }
        Ok(assembly)
    }

    /// Finds the place of each member.
    #[inline(never)]
    pub(super) fn from_set(devices: DeviceSet) -> FsResult<Self> {
        let mut members = devices.into_members()?.into_iter();
        let mut readers = Vec::new();
        if let Some(first) = members.next() {
            try_push(&mut readers, Some(first.into_reader()))?;
        }
        let given = 1 + members.len();
        if given == 1 {
            return Self::new(readers);
        }
        let Some(Some(first)) = readers.first() else {
            return Self::new(readers);
        };
        let (superblock, _) = F2fsSuperblock::read(first).at("/")?;
        let expected = superblock.devices().len().max(1);
        if given > expected {
            return Err(F2fsOpenError::TooManyDevices { expected, given }.into());
        }
        readers
            .try_reserve_exact(expected)
            .map_err(OutOfMemory::from)?;
        readers.resize_with(expected, || None);

        let mut unknown = Vec::new();
        for member in members {
            let place = match &readers[0] {
                Some(first) => F2fs::find_device(first, &member).at("/")?,
                None => None,
            };
            match place.and_then(|index| readers.get_mut(index)) {
                Some(slot @ None) => *slot = Some(member.into_reader()),
                _ => try_push(&mut unknown, member.into_reader())?,
            }
        }
        let mut notices = Vec::new();
        // The caller knows the order of a device that shows nothing.
        for reader in unknown {
            let free = readers.iter().position(Option::is_none);
            if let Some(index) = free {
                readers[index] = Some(reader);
                let notice = try_format(format_args!(
                    "nothing proves that the given device {} of the F2FS volume is the right one; \
                     it has this place because of the order of the devices",
                    index + 1
                ))?;
                try_push(&mut notices, notice)?;
            }
        }
        let mut assembly = Self { readers, notices };
        assembly.report_missing(&superblock)?;
        Ok(assembly)
    }

    fn report_missing(&mut self, superblock: &F2fsSuperblock) -> FsResult<()> {
        for (index, device) in superblock.devices().iter().enumerate() {
            if matches!(self.readers.get(index), Some(Some(_))) {
                continue;
            }
            let segment = 512 * u64::from(superblock.block_size());
            let notice = try_format(format_args!(
                "device {} of the F2FS volume is missing ({} in Linux, {} MiB); files with data on \
                 it cannot be read",
                index + 1,
                device.path(),
                (u64::from(device.segments()) * segment) >> 20
            ))?;
            try_push(&mut self.notices, notice)?;
        }
        Ok(())
    }
}

/// Opens the volume with the view and the keys of `options`.
pub(super) fn open(
    assembly: Assembly,
    options: &FilesystemOpenOptions,
) -> FsResult<Box<dyn TargetFilesystem>> {
    let Assembly { readers, notices } = assembly;
    let keys = options.fscrypt_keys();
    let mut filesystem = F2fsFilesystem::from_devices(readers, view_of(options), keys)?;
    for notice in notices {
        try_push(&mut filesystem.notices, notice)?;
    }
    filesystem.boxed()
}
