//! The trait of a filesystem driver, and what a driver tells about a source.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use fsmnt_vfs::{FsError, FsResult, TargetFilesystem};

use fsmnt_device::{DetectedBootSector, DeviceMember, DeviceSet, ReadAt, WriteAt};

use crate::{FilesystemOpenOptions, FilesystemRoot, OpenError};

/// Filesystem opened after any geometry-dependent driver probe.
pub struct ResolvedFilesystem {
    /// Opened mountable filesystem.
    pub filesystem: Box<dyn TargetFilesystem>,
    /// Format selected by the winning driver.
    pub detected: DetectedBootSector,
}

impl fmt::Debug for ResolvedFilesystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedFilesystem")
            .field("detected", &self.detected)
            .finish_non_exhaustive()
    }
}

/// Opaque identity of one member in a filesystem-owned multi-device layout.
///
/// The bytes are interpreted only by the driver that produced them. The
/// device layer uses equality to match discovered partitions without learning
/// filesystem-specific on-disk structures.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct FilesystemMemberId(Vec<u8>);

impl FilesystemMemberId {
    /// Wrap a stable driver-defined member identity.
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Driver-defined identity bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Member information obtained from filesystem-owned metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilesystemMemberDiscovery {
    member: FilesystemMemberId,
    required: Vec<FilesystemMemberId>,
    detected: DetectedBootSector,
}

impl FilesystemMemberDiscovery {
    /// Create a discovery result and normalize its required-member set.
    #[must_use]
    pub fn new(
        detected: DetectedBootSector,
        member: FilesystemMemberId,
        mut required: Vec<FilesystemMemberId>,
    ) -> Self {
        if !required.contains(&member) {
            required.push(member.clone());
        }
        required.sort_unstable();
        required.dedup();
        Self {
            member,
            required,
            detected,
        }
    }

    /// Filesystem format resolved by the driver.
    #[must_use]
    pub const fn detected(&self) -> DetectedBootSector {
        self.detected
    }

    /// Identity of the member that was inspected.
    #[must_use]
    pub const fn member(&self) -> &FilesystemMemberId {
        &self.member
    }

    /// Every member referenced by authoritative filesystem metadata.
    #[must_use]
    pub fn required_members(&self) -> &[FilesystemMemberId] {
        &self.required
    }

    /// Whether `candidate` is referenced by this filesystem.
    #[must_use]
    pub fn requires(&self, candidate: &FilesystemMemberId) -> bool {
        self.required.contains(candidate)
    }
}

/// Driver-qualified member discovery result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedMemberDiscovery {
    pub(crate) driver_name: &'static str,
    pub(crate) discovery: FilesystemMemberDiscovery,
}

impl ResolvedMemberDiscovery {
    /// Driver that interpreted the member metadata.
    #[must_use]
    pub const fn driver_name(&self) -> &'static str {
        self.driver_name
    }

    /// Filesystem-owned discovery details.
    #[must_use]
    pub const fn discovery(&self) -> &FilesystemMemberDiscovery {
        &self.discovery
    }
}

/// Opens a [`TargetFilesystem`] over a raw partition reader.
///
/// The reader passed to [`open`](Self::open) is scoped to the partition
/// (offset 0 = start of the partition), typically a
/// [`PartitionReader`](fsmnt_device::PartitionReader) over a block device or
/// image file.
pub trait FilesystemDriver: Send + Sync {
    /// Short identifier for this driver (e.g. `"ntfs"`).
    fn name(&self) -> &'static str;

    /// Whether this driver can open a partition of the given detected type.
    fn supports(&self, detected: DetectedBootSector) -> bool;

    /// Probe a device set when boot-sector detection alone is insufficient.
    ///
    /// The default implementation delegates to [`supports`](Self::supports)
    /// without reading. Drivers for layouts whose identifying metadata moves
    /// with device geometry can override this method.
    ///
    /// # Errors
    ///
    /// Returns an error when authoritative source geometry or probe bytes
    /// cannot be read.
    fn probe_devices(
        &self,
        _devices: &DeviceSet,
        detected: DetectedBootSector,
    ) -> FsResult<Option<DetectedBootSector>> {
        Ok(self.supports(detected).then_some(detected))
    }

    /// Inspect one raw member for filesystem-owned multi-device identities.
    ///
    /// Drivers that own device mapping, such as Btrfs, return the inspected
    /// member identity and every member referenced by authoritative metadata.
    /// Other drivers return `None`.
    ///
    /// # Errors
    ///
    /// Returns an error when a positively identified filesystem has malformed
    /// member metadata.
    fn discover_members(
        &self,
        _member: &DeviceMember,
        _detected: DetectedBootSector,
    ) -> FsResult<Option<FilesystemMemberDiscovery>> {
        Ok(None)
    }

    /// Recognize a member that has no identity of its own.
    ///
    /// `primary` is a member that [`discover_members`](Self::discover_members)
    /// identified. Only the first device of an F2FS volume has a superblock, so its
    /// driver compares the content of `candidate` with what `primary` says about it.
    /// Returns the required member that `candidate` is, or `None`.
    ///
    /// # Errors
    ///
    /// Returns an error when the metadata of `primary` cannot be read.
    fn recognize_member(
        &self,
        _primary: &DeviceMember,
        _candidate: &DeviceMember,
    ) -> FsResult<Option<FilesystemMemberId>> {
        Ok(None)
    }

    /// Open a filesystem over `reader`.
    ///
    /// # Errors
    ///
    /// Returns an error if the partition cannot be parsed as this driver's
    /// filesystem type.
    fn open(
        &self,
        reader: Box<dyn ReadAt>,
        detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>>;

    /// Open a filesystem with explicit open options.
    ///
    /// The default implementation accepts only [`FilesystemRoot::Default`]
    /// and delegates to [`open`](Self::open). It ignores
    /// [`FilesystemOpenOptions::journal_replay`]: a driver that never
    /// replays a journal already presents the on-disk state, so declining
    /// replay changes nothing. Drivers that do replay (ext, F2FS) override this
    /// method to honour it. [`FilesystemOpenOptions::fscrypt_keys`] is
    /// ignored for the same reason: a format with no fscrypt has nothing to
    /// unlock, and one key set is meant to cover every partition of a
    /// device. The recovery options that select *different* metadata —
    /// [`FilesystemOpenOptions::ext_backup_superblock`] and
    /// [`FilesystemOpenOptions::salvage`] — are rejected rather than
    /// ignored, so a user never mistakes a plain mount for a recovered one.
    ///
    /// # Errors
    ///
    /// Returns an error when this driver does not support the requested root
    /// selector or recovery options, or when opening fails.
    fn open_with_options(
        &self,
        reader: Box<dyn ReadAt>,
        detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        reject_unsupported_root(self.name(), options)?;
        reject_unsupported_recovery(self.name(), options)?;
        self.open(reader, detected)
    }

    /// Open a filesystem whose source can change.
    ///
    /// The returned filesystem must have a
    /// [`writer`](TargetFilesystem::writer). The default returns
    /// [`FsError::Unsupported`]: the driver only reads.
    ///
    /// # Errors
    ///
    /// Returns an error when this driver cannot write, when it does not support
    /// the options, or when opening fails.
    fn open_writable(
        &self,
        _device: Box<dyn WriteAt>,
        _detected: DetectedBootSector,
        _options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        Err(FsError::Unsupported("write to this filesystem format"))
    }

    /// Open a filesystem from one or more raw device members.
    ///
    /// The default implementation accepts one member and delegates to
    /// [`open`](Self::open). Filesystem drivers with native multi-device
    /// layouts override this method and consume the complete set.
    ///
    /// # Errors
    ///
    /// Returns an error when several members are supplied to a driver that
    /// only implements single-device opening, or when opening fails.
    fn open_devices(
        &self,
        devices: DeviceSet,
        detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        let reader = devices.into_single_reader().map_err(FsError::format)?;
        self.open(reader, detected)
    }

    /// Open one or more raw members with filesystem-open options.
    ///
    /// The default implementation delegates all-default requests to
    /// [`open_devices`](Self::open_devices). For any explicit option (a
    /// root selector, journal replay disabled) it accepts one member and
    /// delegates to [`open_with_options`](Self::open_with_options).
    ///
    /// # Errors
    ///
    /// Returns an error when the device set or requested root is unsupported,
    /// or opening fails.
    fn open_devices_with_options(
        &self,
        devices: DeviceSet,
        detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        if options == &FilesystemOpenOptions::new() {
            return self.open_devices(devices, detected);
        }
        let reader = devices.into_single_reader().map_err(FsError::format)?;
        self.open_with_options(reader, detected, options)
    }
}

/// Reject a root selector, for a driver whose filesystems have one root.
///
/// # Errors
///
/// Returns [`OpenError::UnsupportedRoot`] for a root other than
/// [`FilesystemRoot::Default`].
pub fn reject_unsupported_root(
    driver: &'static str,
    options: &FilesystemOpenOptions,
) -> FsResult<()> {
    match options.root() {
        FilesystemRoot::Default => Ok(()),
        root => Err(OpenError::UnsupportedRoot {
            driver,
            root: root.clone(),
        }
        .into()),
    }
}

/// Reject the recovery options a driver cannot honour.
///
/// Unlike [`FilesystemOpenOptions::journal_replay`], which a driver that
/// never replays satisfies by doing nothing, these two change *what gets
/// opened*. Ignoring them would hand back an ordinary primary-metadata
/// mount while the user believes they are looking at a recovered one.
///
/// # Errors
///
/// Returns [`OpenError::UnsupportedBackup`] or
/// [`OpenError::UnsupportedSalvage`] when a backup-metadata copy or salvage
/// mode was requested of a driver that implements neither.
pub fn reject_unsupported_recovery(
    driver: &'static str,
    options: &FilesystemOpenOptions,
) -> FsResult<()> {
    if let Some(group) = options.ext_backup_superblock() {
        return Err(OpenError::UnsupportedBackup { driver, group }.into());
    }
    if options.salvage() {
        return Err(OpenError::UnsupportedSalvage { driver }.into());
    }
    Ok(())
}

/// Reject a repair, for a driver that writes but cannot repair a volume.
///
/// # Errors
///
/// Returns [`OpenError::UnsupportedRepair`] if the options ask for a repair.
pub fn reject_unsupported_repair(
    driver: &'static str,
    options: &FilesystemOpenOptions,
) -> FsResult<()> {
    if options.repair() {
        return Err(OpenError::UnsupportedRepair { driver }.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
