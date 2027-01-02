//! `BitLocker` volumes: the metadata, and the bytes of the volume in clear text.
//!
//! The crate validates all three FVE metadata copies, identifies the selected
//! encryption method and key protectors, unwraps a volume master key from a
//! supplied credential, and gives the bytes of the volume: [`UnlockedVolume`] reads
//! them, and [`WritableVolume`] also changes them.
//!
//! `BitLocker` cryptographic keys are held in zeroizing containers where
//! practical, and no `Debug` output holds key material.
//!
//! The crate is `no_std` by default and needs `alloc`. With the `std` feature,
//! the I/O traits are those of `std::io`.

#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

/// Lets the tests make an allocation fail.
#[cfg(test)]
#[global_allocator]
static ALLOCATOR: fsmnt_testkit::FailingAllocator = fsmnt_testkit::FailingAllocator;

mod crypto;
mod error;
mod keys;
mod metadata;
mod redacted;
mod unlock;
mod volume;

/// The I/O traits through which a volume is read.
pub use fsmnt_parser_core::io;

pub use error::{BitLockerError, MetadataFailure, Result};
pub use keys::bek::BekFile;
pub use keys::password::hash_user_password;
pub use keys::protector::unwrap_aes_ccm;
pub use keys::recovery::parse_recovery_password;
pub use keys::stretch::stretch_key;
pub use keys::{Credential, SecretBytes, UnlockMethod};
pub use metadata::entry::{DatumHeader, DatumIter};
pub use metadata::fve_block::FveBlock;
pub use metadata::header::VolumeHeader;
pub use metadata::vmk::{AesCcmDatum, StretchKeyDatum, VmkDatum};
pub use metadata::{
    BitLockerMetadata, BitLockerVolume, BlockStatus, EncryptionMethod, EncryptionState,
    KeyProtectorInfo, MetadataDiagnostics, ProtectorType,
};
pub use unlock::UnlockError;
pub use volume::{UnlockedVolume, WritableVolume};
