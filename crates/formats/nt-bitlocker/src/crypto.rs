//! The ciphers that Windows uses for the sectors of a volume.

mod block;
mod cbc;
mod diffuser;
mod xts;

use block::Aes;
use cbc::{AesCbc, AesCbcElephant};
use xts::AesXts;

use crate::{BitLockerError, EncryptionMethod, Result};

/// The cipher of a volume with its expanded keys, which the drop zeroizes.
///
/// It works in the buffer of the caller and allocates nothing.
#[derive(Debug)]
pub(crate) enum SectorCipher {
    Cbc(AesCbc),
    Elephant(AesCbcElephant),
    Xts(AesXts),
}

impl SectorCipher {
    /// Expands the keys in `key`, the full volume encryption key.
    ///
    /// # Errors
    ///
    /// Returns an error if `key` is too short for `method`, or without memory.
    pub(crate) fn new(method: EncryptionMethod, key: &[u8]) -> Result<Self> {
        let part = |start: usize, length: usize| {
            key.get(start..start + length)
                .ok_or(BitLockerError::SectorLayoutError {
                    detail: "the volume key is too short for the encryption method",
                })
        };
        Ok(match method {
            EncryptionMethod::Aes128Cbc => Self::Cbc(AesCbc::new(part(0, 16)?)?),
            EncryptionMethod::Aes256Cbc => Self::Cbc(AesCbc::new(part(0, 32)?)?),
            // The second key always starts at 32, also after a short first one.
            EncryptionMethod::Aes128CbcDiffuser => {
                Self::Elephant(AesCbcElephant::new(part(0, 16)?, part(32, 16)?)?)
            }
            EncryptionMethod::Aes256CbcDiffuser => {
                Self::Elephant(AesCbcElephant::new(part(0, 32)?, part(32, 32)?)?)
            }
            EncryptionMethod::Aes128Xts => Self::Xts(AesXts::new(part(0, 16)?, part(16, 16)?)?),
            EncryptionMethod::Aes256Xts => Self::Xts(AesXts::new(part(0, 32)?, part(32, 32)?)?),
        })
    }

    /// Decrypts the sector with the number `number` on the disk.
    pub(crate) fn decrypt(&self, number: u64, sector: &mut [u8]) {
        match self {
            Self::Cbc(cipher) => cipher.decrypt(number, sector),
            Self::Elephant(cipher) => cipher.decrypt(number, sector),
            Self::Xts(cipher) => cipher.decrypt(number, sector),
        }
    }

    /// Encrypts the sector with the number `number` on the disk.
    pub(crate) fn encrypt(&self, number: u64, sector: &mut [u8]) {
        match self {
            Self::Cbc(cipher) => cipher.encrypt(number, sector),
            Self::Elephant(cipher) => cipher.encrypt(number, sector),
            Self::Xts(cipher) => cipher.encrypt(number, sector),
        }
    }
}

#[cfg(test)]
mod tests;
