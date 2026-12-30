//! Unit tests of the classic journal replay.

mod blocks;
mod external_journal;
mod fast_commit;
mod overlay;
mod plan;
mod walk;

use super::*;
use crate::journal::features::JournalSuperblockVersion;

fn hdr(blocktype: u32, sequence: u32) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[0..4].copy_from_slice(&JBD_MAGIC.to_be_bytes());
    b[4..8].copy_from_slice(&blocktype.to_be_bytes());
    b[8..12].copy_from_slice(&sequence.to_be_bytes());
    b
}

struct InMemJournal {
    blocks: Vec<Vec<u8>>,
    block_size: u32,
}

impl JournalBlockReader for InMemJournal {
    fn read_block(&mut self, b: u32, buf: &mut [u8]) -> Result<()> {
        let idx = b as usize;
        if idx >= self.blocks.len() {
            return Err(crate::error::ExtError::UnexpectedEof {
                context: "in-mem journal",
                offset: u64::from(b) * u64::from(self.block_size),
            });
        }
        buf.copy_from_slice(&self.blocks[idx]);
        Ok(())
    }
}

fn dummy_source(block_size: u32, mode: JournalChecksumMode) -> JournalSource {
    JournalSource {
        block_size,
        maxlen: 32,
        first: 1,
        sequence: 1,
        start: 1,
        version: JournalSuperblockVersion::V2,
        features: JournalIncompatFeatures::empty(),
        checksum_mode: mode,
        uuid: [0u8; 16],
        num_fc_blocks: 0,
        fc_head: 0,
    }
}
