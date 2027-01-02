//! `BitLocker` driver over the vendored `nt-bitlocker` crate.
//!
//! [`BitLockerDriver`] unlocks an FVE-encrypted volume and hands the decrypted bytes to
//! the driver of the filesystem inside: NTFS, or FAT and `exFAT` on a removable drive.
//!
//! [`FilesystemDriver::open`] takes no credentials, so they live on the
//! driver: build one with [`BitLockerDriver::new`] and the
//! `with_*` methods, then register it (see
//! [`registry_with_bitlocker`](crate::registry_with_bitlocker)).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use nt_bitlocker::{
    BitLockerError, BitLockerVolume, Credential, KeyProtectorInfo, UnlockMethod, UnlockedVolume,
};

use fsmnt_device::{DetectedBootSector, SectorWriter, detect_boot_sector_at};
use fsmnt_driver_api::{FilesystemDriver, FilesystemOpenOptions};
use fsmnt_parser_core::io::{self, ReadAt, WriteAt};
use fsmnt_parser_core::memory::{
    OutOfMemory, try_box, try_collect, try_push, try_to_string, try_to_vec,
};
use fsmnt_parser_core::sync::Locks;
use fsmnt_vfs::{FsError, FsResult, TargetFilesystem};
use tracing::debug;

use crate::adapter::{AtPath, FormatError};
use crate::ntfs::NtfsDriver;

/// The volume stays locked, because no credential of the driver opens it.
///
/// It is the value of an [`FsError::KeyRequired`].
#[derive(Debug)]
pub struct BitLockerLocked {
    /// The protectors that the volume has: the kinds of its keys, and their
    /// identifiers.
    pub protectors: Vec<KeyProtectorInfo>,
    /// Why the last credential did not work.
    pub reason: BitLockerError,
}

impl fmt::Display for BitLockerLocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BitLocker volume is locked ({}). Available protectors: [",
            self.reason
        )?;
        for (index, protector) in self.protectors.iter().enumerate() {
            let separator = if index == 0 { "" } else { ", " };
            write!(f, "{separator}{:?}", protector.protector_type())?;
        }
        if self.protectors.is_empty() {
            f.write_str("none found")?;
        }
        f.write_str("]")
    }
}

impl core::error::Error for BitLockerLocked {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.reason)
    }
}

impl FormatError for BitLockerError {
    fn at(self, _path: &str) -> FsError {
        match self {
            Self::Io(error) => FsError::Io(error),
            Self::OutOfMemory => FsError::OutOfMemory,
            error => FsError::format(error),
        }
    }
}

/// The name of an unlock method's protector, for diagnostics.
///
/// Only the *kind* of credential is named: the password, BEK bytes and
/// every derived key stay out of the logs.
const fn protector_name(method: &UnlockMethod) -> &'static str {
    match method {
        UnlockMethod::Credential(Credential::ClearKey) => "clear key",
        UnlockMethod::Credential(Credential::RecoveryPassword(_)) => "recovery password",
        UnlockMethod::Credential(Credential::UserPassword(_)) => "user password",
        UnlockMethod::Credential(Credential::BekFile(_)) => "BEK startup key",
        UnlockMethod::Vmk(_) => "volume master key",
        UnlockMethod::Fvek(_) => "full-volume encryption key",
    }
}

/// [`FilesystemDriver`] for `BitLocker`-encrypted volumes.
///
/// Unlock attempts run in a fixed order:
/// 1. **Clear key** — always tried first. It costs nothing and succeeds on
///    a volume whose protection is suspended.
/// 2. **Recovery password**, if one was supplied.
/// 3. **BEK startup key**, if one was supplied.
///
/// When every attempt fails, the returned error names the key protectors
/// the volume actually carries, so the operator can tell which credential
/// is missing.
///
/// ```rust
/// use fsmnt_drivers::BitLockerDriver;
///
/// // Clear key only — enough for a suspended volume.
/// let suspended = BitLockerDriver::new();
///
/// // Clear key, then a recovery password.
/// let with_password = BitLockerDriver::new()
///     .with_recovery_password("000000-111111-222222-333333-444444-555555-666666-777777");
/// ```
#[derive(Debug, Default)]
pub struct BitLockerDriver {
    recovery_password: Option<String>,
    bek_file: Option<Vec<u8>>,
}

impl BitLockerDriver {
    /// A driver with no credentials: clear key only.
    ///
    /// Unlocks volumes whose protection is suspended, which is the state
    /// left behind by `manage-bde -protectors -disable`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a 48-digit recovery password (eight dash-separated groups of
    /// six digits).
    #[must_use]
    pub fn with_recovery_password(mut self, password: impl Into<String>) -> Self {
        self.recovery_password = Some(password.into());
        self
    }

    /// Add the raw contents of a `.BEK` startup-key file.
    #[must_use]
    pub fn with_bek_file(mut self, data: Vec<u8>) -> Self {
        self.bek_file = Some(data);
        self
    }

    /// Whether any credential beyond the clear key was configured.
    #[must_use]
    pub fn has_credentials(&self) -> bool {
        self.recovery_password.is_some() || self.bek_file.is_some()
    }

    /// The unlock methods to try, in priority order.
    fn unlock_methods(&self) -> Result<Vec<UnlockMethod>, OutOfMemory> {
        let mut methods = Vec::new();
        try_push(&mut methods, UnlockMethod::Credential(Credential::ClearKey))?;
        if let Some(password) = &self.recovery_password {
            let password = Credential::RecoveryPassword(try_to_string(password)?.into());
            try_push(&mut methods, UnlockMethod::Credential(password))?;
        }
        if let Some(data) = &self.bek_file {
            let file = Credential::BekFile(try_to_vec(data)?.into());
            try_push(&mut methods, UnlockMethod::Credential(file))?;
        }
        Ok(methods)
    }

    /// Returns the unlocked volume on the heap, and what is inside.
    // Not inline, like the next one: the volume must not be on the stack while another
    // driver opens the filesystem.
    #[inline(never)]
    fn unlocked(&self, reader: Box<dyn ReadAt>) -> FsResult<(Box<dyn ReadAt>, DetectedBootSector)> {
        let volume: Box<dyn ReadAt> = try_box(self.unlock(reader)?)?;
        let inside = detect_boot_sector_at(&volume, 0)?;
        Ok((volume, inside))
    }

    /// Does the same for a volume that can change.
    #[inline(never)]
    fn unlocked_writer(
        &self,
        device: Box<dyn WriteAt>,
        locks: Locks,
    ) -> FsResult<(Box<dyn WriteAt>, DetectedBootSector)> {
        let volume = self.unlock(device)?.into_writable().at("/")?;
        let (length, sector_size) = (volume.size()?, volume.sector_size().into());
        let volume =
            SectorWriter::new(volume, length, sector_size, locks).map_err(io::Error::from)?;
        let volume: Box<dyn WriteAt> = try_box(volume)?;
        let inside = detect_boot_sector_at(&volume, 0)?;
        Ok((volume, inside))
    }

    /// Unlocks the volume with the first method that works.
    fn unlock<R: ReadAt>(&self, reader: R) -> FsResult<UnlockedVolume<R>> {
        let mut volume = BitLockerVolume::open(reader).at("/")?;
        // The clear key is always tried, so an attempt replaces this value.
        let mut reason = BitLockerError::AuthenticationFailed;

        debug!(
            protectors = ?volume.metadata().key_protectors(),
            "parsed the BitLocker metadata; trying the configured credentials in order"
        );
        for method in &self.unlock_methods()? {
            match volume.unlock(method) {
                Ok(unlocked) => {
                    debug!(
                        protector = protector_name(method),
                        "unlocked the BitLocker volume"
                    );
                    return Ok(unlocked);
                }
                // Each failed attempt hands the volume back for the next one.
                Err(error) => {
                    debug!(
                        protector = protector_name(method),
                        "this protector did not unlock the volume"
                    );
                    // These say nothing about the key.
                    match error.source {
                        BitLockerError::Io(error) => return Err(FsError::Io(error)),
                        BitLockerError::OutOfMemory => return Err(FsError::OutOfMemory),
                        source => reason = source,
                    }
                    volume = error.volume;
                }
            }
        }
        Err(match reason {
            // No key can help here.
            BitLockerError::UnsupportedEncryptionMethod { .. }
            | BitLockerError::SectorLayoutError { .. } => FsError::format(reason),
            reason => FsError::key_required(BitLockerLocked {
                protectors: try_collect(volume.metadata().key_protectors().iter().cloned())?,
                reason,
            }),
        })
    }
}

impl FilesystemDriver for BitLockerDriver {
    fn name(&self) -> &'static str {
        "bitlocker"
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::BitLocker
    }

    fn open(
        &self,
        reader: Box<dyn ReadAt>,
        detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        self.open_with_options(reader, detected, &FilesystemOpenOptions::new())
    }

    fn open_with_options(
        &self,
        reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        let (volume, inside) = self.unlocked(reader)?;
        driver_of(inside).open_with_options(volume, inside, options)
    }

    /// Encrypts each write as Windows does, and never changes the metadata of
    /// `BitLocker`.
    ///
    /// A suspended volume also opens: its data is encrypted in the same way, and it stays
    /// suspended. The open fails while Windows encrypts or decrypts the volume.
    fn open_writable(
        &self,
        device: Box<dyn WriteAt>,
        _detected: DetectedBootSector,
        options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        let (volume, inside) = self.unlocked_writer(device, options.locks())?;
        driver_of(inside).open_writable(volume, inside, options)
    }
}

/// Returns the driver for the filesystem in an unlocked volume. It is the one of NTFS if
/// the boot sector is damaged, because that driver knows where its copy is.
fn driver_of(detected: DetectedBootSector) -> &'static dyn FilesystemDriver {
    match detected {
        #[cfg(feature = "fat")]
        DetectedBootSector::Fat12 | DetectedBootSector::Fat16 | DetectedBootSector::Fat32 => {
            &crate::fat::FatDriver
        }
        #[cfg(feature = "exfat")]
        DetectedBootSector::ExFat => &crate::exfat::ExFatDriver,
        _ => &NtfsDriver,
    }
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use super::*;
    use alloc::vec;
    use fsmnt_parser_core::io::Cursor;

    #[test]
    fn a_bare_driver_carries_no_credentials_and_only_tries_the_clear_key() {
        let driver = BitLockerDriver::new();
        assert!(!driver.has_credentials());
        assert_eq!(driver.unlock_methods().expect("memory").len(), 1);
    }

    #[test]
    fn builders_append_methods_after_the_clear_key() {
        let driver = BitLockerDriver::new().with_recovery_password("1-2-3");
        assert!(driver.has_credentials());
        assert_eq!(driver.unlock_methods().expect("memory").len(), 2);

        let driver = BitLockerDriver::new().with_bek_file(vec![0u8; 32]);
        assert!(driver.has_credentials());
        assert_eq!(driver.unlock_methods().expect("memory").len(), 2);

        let driver = BitLockerDriver::new()
            .with_recovery_password("1-2-3")
            .with_bek_file(vec![0u8; 32]);
        assert_eq!(driver.unlock_methods().expect("memory").len(), 3);
    }

    #[test]
    fn builders_are_last_write_wins() {
        let driver = BitLockerDriver::new()
            .with_recovery_password("first")
            .with_recovery_password("second");
        assert_eq!(driver.recovery_password.as_deref(), Some("second"));
        assert_eq!(driver.unlock_methods().expect("memory").len(), 2);
    }

    #[test]
    fn clear_key_is_always_the_first_method_tried() {
        let driver = BitLockerDriver::new()
            .with_recovery_password("1-2-3")
            .with_bek_file(vec![0u8; 32]);
        assert!(matches!(
            driver.unlock_methods().expect("memory").first(),
            Some(UnlockMethod::Credential(Credential::ClearKey))
        ));
    }

    #[test]
    fn opening_a_non_bitlocker_image_reports_a_metadata_failure() {
        let reader = Box::new(Cursor::new(vec![0u8; 8192]));
        let Err(FsError::Format(error)) =
            BitLockerDriver::new().open(reader, DetectedBootSector::BitLocker)
        else {
            panic!("an all-zero image must not parse as a BitLocker volume");
        };
        assert!(error.is::<BitLockerError>(), "{error:?}");
    }

    #[test]
    fn a_locked_volume_names_its_protectors() {
        let locked = BitLockerLocked {
            protectors: Vec::new(),
            reason: BitLockerError::AuthenticationFailed,
        };
        assert_eq!(
            alloc::format!("{locked}"),
            "BitLocker volume is locked (Authentication failed (wrong credential)). \
             Available protectors: [none found]"
        );
    }
}
