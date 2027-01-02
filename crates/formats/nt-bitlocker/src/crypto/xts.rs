//! AES-XTS, the default since Windows 10.

use xts_mode::Xts128;

use super::Aes;
use crate::{BitLockerError, Result};

/// AES-XTS. The tweak of a sector is its number.
#[derive(Debug)]
pub(crate) struct AesXts {
    data: Aes,
    tweak: Aes,
}

/// Calls a method of the cipher for the two keys, which have the same length.
macro_rules! with_cipher {
    ($keys:expr, $method:ident, $number:expr, $sector:expr) => {{
        let tweak = u128::from($number).to_le_bytes();
        match (&$keys.data, &$keys.tweak) {
            (Aes::Aes128(data), Aes::Aes128(key)) => {
                Xts128::new(&**data, &**key).$method($sector, tweak);
            }
            (Aes::Aes256(data), Aes::Aes256(key)) => {
                Xts128::new(&**data, &**key).$method($sector, tweak);
            }
            _ => unreachable!("`new` refuses keys of two lengths"),
        }
    }};
}

impl AesXts {
    pub(super) fn new(data: &[u8], tweak: &[u8]) -> Result<Self> {
        if data.len() != tweak.len() {
            return Err(BitLockerError::SectorLayoutError {
                detail: "the two keys of AES-XTS have different lengths",
            });
        }
        Ok(Self {
            data: Aes::new(data)?,
            tweak: Aes::new(tweak)?,
        })
    }

    pub(super) fn decrypt(&self, number: u64, sector: &mut [u8]) {
        with_cipher!(self, decrypt_sector, number, sector);
    }

    pub(super) fn encrypt(&self, number: u64, sector: &mut [u8]) {
        with_cipher!(self, encrypt_sector, number, sector);
    }
}
