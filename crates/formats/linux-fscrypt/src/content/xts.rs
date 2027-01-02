//! The XTS mode for data units of whole cipher blocks.

use alloc::boxed::Box;

use aes::cipher::consts::U16;
use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, BlockSizeUser, KeyInit};
use fsmnt_parser_core::memory::OutOfMemory;

use crate::cipher::schedule;

/// The blocks that go through the cipher together. AES works on up to eight at a
/// time.
const BATCH: usize = 8;

/// A block cipher in XTS mode. The two key schedules are on the heap.
pub(super) struct Xts<C> {
    data: Box<C>,
    tweak: Box<C>,
}

impl<C: BlockSizeUser<BlockSize = U16> + BlockDecrypt + BlockEncrypt + KeyInit> Xts<C> {
    /// Makes the mode from the key of the data and the key of the tweak, one after
    /// the other.
    pub(super) fn new(key: &[u8]) -> Result<Self, OutOfMemory> {
        let (data, tweak) = key.split_at(key.len() / 2);
        Ok(Self {
            data: schedule(data)?,
            tweak: schedule(tweak)?,
        })
    }

    /// Decrypts one data unit in place. Its length is a multiple of 16.
    pub(super) fn decrypt_unit(&self, unit: &mut [u8], mut tweak: [u8; 16]) {
        self.tweak
            .encrypt_block(GenericArray::from_mut_slice(&mut tweak));
        let mut tweak = u128::from_le_bytes(tweak);
        for batch in unit.as_chunks_mut::<16>().0.chunks_mut(BATCH) {
            let mut tweaks = [0_u128; BATCH];
            let mut blocks = [GenericArray::default(); BATCH];
            for ((place, block), bytes) in tweaks.iter_mut().zip(&mut blocks).zip(&*batch) {
                *place = tweak;
                *block = (u128::from_le_bytes(*bytes) ^ tweak).to_le_bytes().into();
                // The next tweak is this one times x in the field of 2^128.
                tweak = (tweak << 1) ^ (0x87 * (tweak >> 127));
            }
            self.data.decrypt_blocks(&mut blocks[..batch.len()]);
            for ((bytes, block), tweak) in batch.iter_mut().zip(blocks).zip(tweaks) {
                *bytes = (u128::from_le_bytes(block.into()) ^ tweak).to_le_bytes();
            }
        }
    }
}
