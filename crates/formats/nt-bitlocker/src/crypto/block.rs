//! AES with a key of 16 or 32 bytes.

use alloc::boxed::Box;
use core::fmt;

use aes::Block;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use fsmnt_parser_core::memory::try_box_with;

use crate::{BitLockerError, Result};

/// An expanded key, which the drop zeroizes.
///
/// It is on the heap, because it has up to 960 bytes, and a move over the stack of a
/// kernel needs too much of it.
pub(super) enum Aes {
    Aes128(Box<aes::Aes128>),
    Aes256(Box<aes::Aes256>),
}

impl fmt::Debug for Aes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Aes128(_) => "Aes128(..)",
            Self::Aes256(_) => "Aes256(..)",
        })
    }
}

impl Aes {
    // Not inline, because each expansion takes much of the stack.
    #[inline(never)]
    pub(super) fn new(key: &[u8]) -> Result<Self> {
        Ok(match key.len() {
            16 => Self::Aes128(try_box_with(|| aes::Aes128::new(key.into()))?),
            32 => Self::Aes256(try_box_with(|| aes::Aes256::new(key.into()))?),
            _ => {
                return Err(BitLockerError::SectorLayoutError {
                    detail: "an AES key has 16 or 32 bytes",
                });
            }
        })
    }

    pub(super) fn encrypt_block(&self, block: &mut Block) {
        match self {
            Self::Aes128(cipher) => cipher.encrypt_block(block),
            Self::Aes256(cipher) => cipher.encrypt_block(block),
        }
    }

    pub(super) fn decrypt_blocks(&self, blocks: &mut [Block]) {
        match self {
            Self::Aes128(cipher) => cipher.decrypt_blocks(blocks),
            Self::Aes256(cipher) => cipher.decrypt_blocks(blocks),
        }
    }
}
