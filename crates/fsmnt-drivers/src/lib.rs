//! Filesystem-parser adapters for the `fsmnt` mount stack.
//!
//! This crate is the boundary between the vendored format parsers under
//! `crates/formats/` (and their shared `fsmnt-parser-core` foundation) and the
//! two traits the mount stack is built on:
//!
//! - [`TargetFilesystem`](fsmnt_vfs::TargetFilesystem) — the read-only
//!   file-tree interface the mount backends consume.
//! - [`FilesystemDriver`] — the plug-in
//!   point that turns a partition-scoped reader plus a
//!   [`DetectedBootSector`](fsmnt_device::DetectedBootSector) into a
//!   mountable filesystem.
//!
//! | Format          | Adapter                | Driver                |
//! |-----------------|------------------------|-----------------------|
//! | NTFS            | [`NtfsFilesystem`]     | [`NtfsDriver`]        |
//! | FAT12/16/32     | [`FatFilesystem`]      | [`FatDriver`]         |
//! | `exFAT`         | [`ExFatFilesystem`]    | [`ExFatDriver`]       |
//! | ext2/3/4        | [`ExtFilesystem`]      | [`ExtDriver`]         |
//! | APFS            | [`ApfsFilesystem`]     | [`ApfsDriver`]        |
//! | Btrfs           | [`BtrfsFilesystem`]    | [`BtrfsDriver`]       |
//! | F2FS            | [`F2fsFilesystem`]     | [`F2fsDriver`]        |
//! | QNX6 Power-Safe | [`Qnx6Filesystem`]     | [`Qnx6Driver`]        |
//! | `BitLocker`     | (unlocks to NTFS)      | [`BitLockerDriver`]   |
//!
//! # Cargo features
//!
//! Each format has a feature: `ntfs`, `fat`, `exfat`, `ext`, `apfs`, `btrfs`,
//! `f2fs`, `qnx6`, `bitlocker`, and `lvm`, `md`, `ldm` and `storage-spaces` for the
//! volume managers of [`find_volumes`]. `zstd` reads the files of Btrfs and F2FS with that
//! compression, with a decoder whose license is Apache-2.0 only. `all` turns on all of them. None
//! is on by default, so a driver for one filesystem does not compile the others.
//!
//! The crate needs only `core` and `alloc`. The feature `std` uses the traits of
//! `std::io`, reads ahead on a second thread, and takes the time of a change
//! from the clock of the system. Without it, a program gives its clock with
//! [`FilesystemOpenOptions::with_clock`](fsmnt_driver_api::FilesystemOpenOptions::with_clock).
//!
//! # Errors
//!
//! [`FsError::Format`](fsmnt_vfs::FsError::Format) holds the error type of the
//! parser, or one of the types of this crate, for a downcast.
//!
//! # Quick start
//!
//! ```rust,no_run
//! use fsmnt_device::DetectedBootSector;
//! use fsmnt_drivers::default_registry;
//!
//! let registry = default_registry();
//! let reader = Box::new(std::io::Cursor::new(Vec::new()));
//! let fs = registry.open(reader, DetectedBootSector::Ntfs)?;
//! # Ok::<(), fsmnt_vfs::FsError>(())
//! ```
//!
//! # `BitLocker` credentials
//!
//! [`FilesystemDriver::open`] takes no
//! credentials, so they live on the driver itself.  Build a
//! [`BitLockerDriver`] with the credentials you have and hand it to
//! [`registry_with_bitlocker`]:
//!
//! ```rust
//! use fsmnt_drivers::{BitLockerDriver, registry_with_bitlocker};
//!
//! let driver = BitLockerDriver::new()
//!     .with_recovery_password("000000-111111-222222-333333-444444-555555-666666-777777");
//! let registry = registry_with_bitlocker(driver);
//! ```
//!
//! # Registering your own driver
//!
//! [`DriverRegistry`] stays open: start from [`default_registry`] and push
//! additional [`FilesystemDriver`]
//! implementations, or build an empty registry and register only what you
//! need.  Drivers are consulted in registration order, so a driver added
//! before the defaults wins for the types it claims.

#![cfg_attr(not(any(feature = "std", test)), no_std)]

extern crate alloc;

#[cfg(any(
    feature = "apfs",
    feature = "btrfs",
    feature = "exfat",
    feature = "ext",
    feature = "f2fs",
    feature = "fat",
    feature = "ntfs",
    feature = "qnx6",
))]
mod adapter;
#[cfg(feature = "apfs")]
mod apfs;
#[cfg(feature = "bitlocker")]
mod bitlocker;
#[cfg(any(feature = "exfat", feature = "fat", feature = "ntfs"))]
mod boot_backup;
#[cfg(feature = "btrfs")]
mod btrfs;
#[cfg(feature = "exfat")]
mod exfat;
#[cfg(feature = "ext")]
mod ext;
#[cfg(feature = "f2fs")]
mod f2fs;
#[cfg(feature = "fat")]
mod fat;
#[cfg(any(feature = "ext", feature = "f2fs"))]
mod fscrypt;
#[cfg(any(
    feature = "apfs",
    feature = "btrfs",
    feature = "exfat",
    feature = "ext",
    feature = "f2fs",
    feature = "fat",
    feature = "ntfs",
    feature = "qnx6",
))]
mod identity;
#[cfg(feature = "ntfs")]
mod ntfs;
mod patched;
#[cfg(any(
    feature = "apfs",
    feature = "ext",
    feature = "f2fs",
    feature = "ntfs",
    feature = "qnx6",
))]
#[cfg_attr(
    not(feature = "f2fs"),
    expect(dead_code, reason = "only F2FS uses all of these functions")
)]
mod posix;
#[cfg(feature = "qnx6")]
mod qnx6;
#[cfg(all(test, feature = "all"))]
mod test_support;
mod volumes;

#[cfg(any(
    feature = "apfs",
    feature = "btrfs",
    feature = "exfat",
    feature = "ext",
    feature = "f2fs",
    feature = "fat",
    feature = "ntfs",
    feature = "qnx6",
))]
pub use adapter::FormatFilesystem;
#[cfg(any(feature = "exfat", feature = "fat"))]
pub use adapter::WritableVolume;
#[cfg(feature = "apfs")]
pub use apfs::{ApfsDriver, ApfsFilesystem, ApfsVolumeError, VolumeSelector};
#[cfg(feature = "bitlocker")]
pub use bitlocker::{BitLockerDriver, BitLockerLocked};
#[cfg(any(feature = "exfat", feature = "fat", feature = "ntfs"))]
pub use boot_backup::DamagedBootSector;
#[cfg(feature = "btrfs")]
pub use btrfs::{BtrfsDriver, BtrfsFilesystem};
#[cfg(feature = "exfat")]
pub use exfat::{ExFatDriver, ExFatFilesystem, WritableExFatFilesystem};
#[cfg(feature = "ext")]
pub use ext::{ExtDriver, ExtFilesystem, ExtOpenError, WritableExtFilesystem};
#[cfg(feature = "f2fs")]
pub use f2fs::{F2fsDriver, F2fsFilesystem, F2fsOpenError};
#[cfg(feature = "fat")]
pub use fat::{FatDriver, FatFilesystem, WritableFatFilesystem};
#[cfg(feature = "ntfs")]
pub use ntfs::{NtfsDriver, NtfsFilesystem, NtfsOpenError, WritableNtfsFilesystem};
pub use patched::PatchedReader;
#[cfg(feature = "qnx6")]
pub use qnx6::{Qnx6Driver, Qnx6Filesystem, WritableQnx6Filesystem};
pub use volumes::{
    FoundVolume, FoundVolumes, SourceKind, UnreadableVolume, VolumeError, VolumeManager,
    VolumeSource, find_volumes,
};

use alloc::boxed::Box;
use alloc::vec::Vec;

use fsmnt_driver_api::{DriverRegistry, FilesystemDriver};

/// A registry holding every driver that needs no configuration.
///
/// Registration order is NTFS, FAT, `exFAT`, ext, APFS, Btrfs, F2FS, QNX6.
/// `BitLocker` partitions are *not* covered — that driver carries
/// credentials, so use [`registry_with_bitlocker`] (a clear-key-only
/// [`BitLockerDriver::new`] still unlocks suspended volumes).
///
/// A format whose cargo feature is off is not there.
#[must_use]
pub fn default_registry() -> DriverRegistry {
    let drivers: Vec<Box<dyn FilesystemDriver>> = alloc::vec![
        #[cfg(feature = "ntfs")]
        Box::new(NtfsDriver),
        #[cfg(feature = "fat")]
        Box::new(FatDriver),
        #[cfg(feature = "exfat")]
        Box::new(ExFatDriver),
        #[cfg(feature = "ext")]
        Box::new(ExtDriver),
        #[cfg(feature = "apfs")]
        Box::new(ApfsDriver),
        #[cfg(feature = "btrfs")]
        Box::new(BtrfsDriver),
        #[cfg(feature = "f2fs")]
        Box::new(F2fsDriver),
        #[cfg(feature = "qnx6")]
        Box::new(Qnx6Driver),
    ];
    let mut registry = DriverRegistry::new();
    for driver in drivers {
        registry.register(driver);
    }
    registry
}

/// [`default_registry`] plus a configured [`BitLockerDriver`].
///
/// The `BitLocker` driver is registered last, so it only sees partitions
/// none of the plaintext drivers claim.
#[cfg(feature = "bitlocker")]
#[must_use]
pub fn registry_with_bitlocker(driver: BitLockerDriver) -> DriverRegistry {
    let mut registry = default_registry();
    registry.register(Box::new(driver));
    registry
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use super::*;
    use fsmnt_device::DetectedBootSector as D;
    use fsmnt_driver_api::OpenError;
    use fsmnt_parser_core::io::Cursor;
    use fsmnt_vfs::FsError;

    #[test]
    fn each_driver_has_a_stable_name_and_supports_only_its_own_types() {
        let bitlocker = BitLockerDriver::new();
        let drivers: [(&dyn FilesystemDriver, &str, &[D]); 9] = [
            (&NtfsDriver, "ntfs", &[D::Ntfs]),
            (&FatDriver, "fat", &[D::Fat12, D::Fat16, D::Fat32]),
            (&ExFatDriver, "exfat", &[D::ExFat]),
            (&ExtDriver, "ext", &[D::Ext]),
            (&ApfsDriver, "apfs", &[D::Apfs]),
            (&BtrfsDriver, "btrfs", &[D::Btrfs]),
            (&F2fsDriver, "f2fs", &[D::F2fs]),
            (&Qnx6Driver, "qnx6", &[D::Qnx6]),
            (&bitlocker, "bitlocker", &[D::BitLocker]),
        ];
        for (driver, name, supported) in drivers {
            assert_eq!(driver.name(), name);
            for detected in D::ALL {
                assert_eq!(
                    driver.supports(detected),
                    supported.contains(&detected),
                    "driver {name} has the wrong support result for {detected:?}"
                );
            }
        }
    }

    #[test]
    fn opening_an_all_zero_image_fails() {
        for (detected, length) in [
            (D::Fat32, 4096),
            (D::ExFat, 4096),
            (D::Ext, 8192),
            (D::Apfs, 8192),
        ] {
            let reader = Box::new(Cursor::new(vec![0u8; length]));
            assert!(
                default_registry().open(reader, detected).is_err(),
                "an all-zero image must not parse as {detected:?}"
            );
        }
    }

    #[test]
    fn default_registry_lists_every_plaintext_driver() {
        let registry = default_registry();
        assert!(!registry.is_empty());
        assert_eq!(
            registry.names(),
            [
                "ntfs", "fat", "exfat", "ext", "apfs", "btrfs", "f2fs", "qnx6"
            ],
            "registration order is part of the dispatch contract"
        );
    }

    #[test]
    fn default_registry_dispatches_each_detected_filesystem() {
        let registry = default_registry();
        for (detected, expected) in [
            (D::Ntfs, "ntfs"),
            (D::Fat12, "fat"),
            (D::Fat16, "fat"),
            (D::Fat32, "fat"),
            (D::ExFat, "exfat"),
            (D::Ext, "ext"),
            (D::Apfs, "apfs"),
            (D::Btrfs, "btrfs"),
            (D::F2fs, "f2fs"),
            (D::Qnx6, "qnx6"),
        ] {
            let driver = registry
                .find(detected)
                .unwrap_or_else(|| panic!("no driver for {detected:?}"));
            assert_eq!(driver.name(), expected, "wrong driver for {detected:?}");
        }
    }

    #[test]
    fn default_registry_has_no_bitlocker_driver() {
        assert!(default_registry().find(D::BitLocker).is_none());
    }

    #[test]
    fn default_registry_rejects_partition_tables_and_unknown() {
        let registry = default_registry();
        for detected in [D::MbrPartitioned, D::GptPartitioned, D::Unknown] {
            assert!(
                registry.find(detected).is_none(),
                "{detected:?} must not resolve to a driver"
            );
        }
    }

    #[test]
    fn open_without_a_matching_driver_reports_the_available_ones() {
        let registry = default_registry();
        let reader = Box::new(Cursor::new(vec![0u8; 512]));
        let Err(FsError::Format(error)) = registry.open(reader, D::Unknown) else {
            panic!("expected an error for an unsupported type");
        };
        let error = error.downcast::<OpenError>().expect("a typed error");
        let OpenError::NoDriver {
            detected,
            available,
        } = *error
        else {
            panic!("unexpected error: {error}");
        };
        assert_eq!(detected, D::Unknown);
        assert_eq!(available, registry.names());
    }

    #[test]
    fn registry_with_bitlocker_appends_the_bitlocker_driver() {
        let registry = registry_with_bitlocker(BitLockerDriver::new());
        assert_eq!(
            registry.names(),
            [
                "ntfs",
                "fat",
                "exfat",
                "ext",
                "apfs",
                "btrfs",
                "f2fs",
                "qnx6",
                "bitlocker"
            ]
        );
        let driver = registry.find(D::BitLocker).expect("bitlocker driver");
        assert_eq!(driver.name(), "bitlocker");
    }

    #[test]
    fn bitlocker_driver_does_not_shadow_plaintext_ntfs() {
        let registry = registry_with_bitlocker(BitLockerDriver::new());
        assert_eq!(
            registry.find(D::Ntfs).expect("ntfs driver").name(),
            "ntfs",
            "plaintext NTFS must keep winning over the BitLocker driver"
        );
    }
}
