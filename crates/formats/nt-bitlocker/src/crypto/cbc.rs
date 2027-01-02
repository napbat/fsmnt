//! AES-CBC, by itself (Windows 8 and To Go) and with the Elephant diffuser (Windows 7).

use aes::Block;
use zeroize::Zeroize;

use super::{Aes, diffuser};
use crate::Result;

/// AES-CBC. The initialization vector of a sector is its encrypted byte offset.
#[derive(Debug)]
pub(crate) struct AesCbc(Aes);

/// Returns the byte offset of a sector on the disk as a block.
fn offset_block(number: u64, sector: &[u8]) -> Block {
    let offset = u128::from(number) * sector.len() as u128;
    offset.to_le_bytes().into()
}

fn xor(block: &mut [u8; 16], other: &[u8]) {
    for (byte, other) in block.iter_mut().zip(other) {
        *byte ^= other;
    }
}

impl AesCbc {
    pub(super) fn new(key: &[u8]) -> Result<Self> {
        Aes::new(key).map(Self)
    }

    fn first_vector(&self, number: u64, sector: &[u8]) -> Block {
        let mut vector = offset_block(number, sector);
        self.0.encrypt_block(&mut vector);
        vector
    }

    /// Goes from the end to the start, because each block needs the ciphertext of the
    /// block before it.
    ///
    /// The batch matters for a processor without AES instructions: the software cipher
    /// works on several blocks at the same time.
    pub(super) fn decrypt(&self, number: u64, sector: &mut [u8]) {
        const BATCH: usize = 8;
        let vector = self.first_vector(number, sector);
        let (blocks, _) = sector.as_chunks_mut::<16>();
        let mut batch = [Block::default(); BATCH];
        let mut end = blocks.len();
        while end != 0 {
            let start = end.saturating_sub(BATCH);
            let batch = &mut batch[..end - start];
            for (copy, block) in batch.iter_mut().zip(&blocks[start..end]) {
                copy.copy_from_slice(block);
            }
            self.0.decrypt_blocks(batch);
            for (index, plain) in (start..end).zip(batch).rev() {
                let previous = match index.checked_sub(1) {
                    Some(previous) => blocks[previous],
                    None => vector.into(),
                };
                blocks[index].copy_from_slice(plain);
                xor(&mut blocks[index], &previous);
            }
            end = start;
        }
        for block in &mut batch {
            block.as_mut_slice().zeroize();
        }
    }

    pub(super) fn encrypt(&self, number: u64, sector: &mut [u8]) {
        let mut previous = self.first_vector(number, sector);
        for block in sector.as_chunks_mut::<16>().0 {
            xor(block, &previous);
            previous = (*block).into();
            self.0.encrypt_block(&mut previous);
            block.copy_from_slice(&previous);
        }
    }
}

/// AES-CBC after the Elephant diffuser, which mixes the plaintext of a whole sector.
#[derive(Debug)]
pub(crate) struct AesCbcElephant {
    cbc: AesCbc,
    /// Makes the key of a sector from its byte offset.
    sector_keys: Aes,
}

impl AesCbcElephant {
    pub(super) fn new(key: &[u8], sector_key: &[u8]) -> Result<Self> {
        Ok(Self {
            cbc: AesCbc::new(key)?,
            sector_keys: Aes::new(sector_key)?,
        })
    }

    /// Adds the key of the sector, which has 32 bytes, again and again.
    fn add_sector_key(&self, number: u64, sector: &mut [u8]) {
        let mut halves = [offset_block(number, sector); 2];
        halves[1][15] = 0x80;
        for half in &mut halves {
            self.sector_keys.encrypt_block(half);
        }
        for pair in sector.as_chunks_mut::<16>().0.chunks_mut(2) {
            for (block, half) in pair.iter_mut().zip(&halves) {
                xor(block, half);
            }
        }
        for half in &mut halves {
            half.as_mut_slice().zeroize();
        }
    }

    pub(super) fn decrypt(&self, number: u64, sector: &mut [u8]) {
        self.cbc.decrypt(number, sector);
        diffuser::b_decrypt(sector);
        diffuser::a_decrypt(sector);
        self.add_sector_key(number, sector);
    }

    pub(super) fn encrypt(&self, number: u64, sector: &mut [u8]) {
        self.add_sector_key(number, sector);
        diffuser::a_encrypt(sector);
        diffuser::b_encrypt(sector);
        self.cbc.encrypt(number, sector);
    }
}
