use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

use aes::cipher::consts::U16;
use aes::cipher::{BlockCipher, BlockDecrypt, BlockEncrypt, BlockSizeUser, KeyInit};
use fsmnt_parser_core::memory::try_box_with;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::SectorDecryptor;
use crate::redacted::Redacted;

/// AES-XTS sector decryptor with pre-expanded key schedule.
///
/// Key expansion happens once at construction.  Each `decrypt_sector_in_place`
/// call only computes the per-sector tweak — no allocations, no key setup.
#[derive(Debug)]
pub struct AesXtsDecryptor {
    inner: XtsInner,
    /// Raw key bytes kept for zeroization on drop.
    raw_key: Redacted<Vec<u8>>,
}

enum XtsInner {
    Aes128(Box<xts_mode::Xts128<aes::Aes128>>),
    Aes256(Box<xts_mode::Xts128<aes::Aes256>>),
}

impl fmt::Debug for XtsInner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Aes128(_) => f.write_str("XtsInner::Aes128(...)"),
            Self::Aes256(_) => f.write_str("XtsInner::Aes256(...)"),
        }
    }
}

impl Zeroize for AesXtsDecryptor {
    fn zeroize(&mut self) {
        self.raw_key.0.zeroize();
    }
}

impl Drop for AesXtsDecryptor {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for AesXtsDecryptor {}

/// Expands the two keys of XTS. One half of `key` is for the data, the other one for
/// the tweak.
// Each cipher has its own function, because the schedules take much of the stack.
#[inline(never)]
fn expand<C>(key: &[u8]) -> crate::Result<Box<xts_mode::Xts128<C>>>
where
    C: BlockCipher + BlockEncrypt + BlockDecrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    let (data, tweak) = key.split_at(key.len() / 2);
    let cipher = try_box_with(|| xts_mode::Xts128::new(C::new(data.into()), C::new(tweak.into())))?;
    Ok(cipher)
}

impl AesXtsDecryptor {
    /// Create a new AES-XTS decryptor.
    ///
    /// Key expansion is performed once here.
    ///
    /// # Errors
    ///
    /// Returns `SectorLayoutError` if key is not 32 or 64 bytes.
    pub fn new(key: Vec<u8>) -> crate::Result<Self> {
        let inner = match key.len() {
            32 => XtsInner::Aes128(expand(&key)?),
            64 => XtsInner::Aes256(expand(&key)?),
            _ => {
                return Err(crate::BitLockerError::SectorLayoutError {
                    detail: "AES-XTS key must be 32 or 64 bytes",
                });
            }
        };
        Ok(Self {
            inner,
            raw_key: Redacted(key),
        })
    }

    /// Build a 16-byte tweak from the sector number.
    pub(crate) fn sector_tweak(sector_num: u64) -> [u8; 16] {
        let mut tweak = [0u8; 16];
        tweak[..8].copy_from_slice(&sector_num.to_le_bytes());
        tweak
    }
}

impl SectorDecryptor for AesXtsDecryptor {
    fn decrypt_sector_in_place(&self, sector_num: u64, data: &mut [u8]) {
        let tweak = Self::sector_tweak(sector_num);
        match &self.inner {
            XtsInner::Aes128(xts) => xts.decrypt_sector(data, tweak),
            XtsInner::Aes256(xts) => xts.decrypt_sector(data, tweak),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn xts_128_round_trip() {
        let key = [0x42u8; 32];
        let plaintext_orig = [0xABu8; 512];
        let tweak = AesXtsDecryptor::sector_tweak(42);

        let cipher1 = aes::Aes128::new(key[..16].into());
        let cipher2 = aes::Aes128::new(key[16..32].into());
        let xts = xts_mode::Xts128::<aes::Aes128>::new(cipher1, cipher2);

        let mut data = plaintext_orig;
        xts.encrypt_sector(&mut data, tweak);
        assert_ne!(data, plaintext_orig);

        let dec = AesXtsDecryptor::new(key.to_vec()).unwrap();
        dec.decrypt_sector_in_place(42, &mut data);
        assert_eq!(data, plaintext_orig);
    }

    #[test]
    fn xts_256_round_trip() {
        let key = [0x42u8; 64];
        let plaintext_orig = [0xCDu8; 512];
        let tweak = AesXtsDecryptor::sector_tweak(99);

        let cipher1 = aes::Aes256::new(key[..32].into());
        let cipher2 = aes::Aes256::new(key[32..64].into());
        let xts = xts_mode::Xts128::<aes::Aes256>::new(cipher1, cipher2);

        let mut data = plaintext_orig;
        xts.encrypt_sector(&mut data, tweak);
        assert_ne!(data, plaintext_orig);

        let dec = AesXtsDecryptor::new(key.to_vec()).unwrap();
        dec.decrypt_sector_in_place(99, &mut data);
        assert_eq!(data, plaintext_orig);
    }

    #[test]
    fn different_sectors_different_ciphertext() {
        let key = vec![0x42u8; 32];
        let dec = AesXtsDecryptor::new(key).unwrap();
        let mut d1 = [0xFFu8; 512];
        let mut d2 = [0xFFu8; 512];
        dec.decrypt_sector_in_place(0, &mut d1);
        dec.decrypt_sector_in_place(1, &mut d2);
        assert_ne!(d1, d2);
    }

    #[test]
    fn invalid_key_size_rejected() {
        let key = vec![0x42u8; 24];
        let err = AesXtsDecryptor::new(key).unwrap_err();
        assert!(matches!(
            err,
            crate::BitLockerError::SectorLayoutError { .. }
        ));
    }
}
