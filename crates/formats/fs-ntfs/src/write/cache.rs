//! The structures that the last operations used, without their update sequences.
//!
//! Most operations use the same few file records and index blocks again and
//! again. The cache has the bytes that are on the volume.

use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::memory::{Shared, try_to_vec};
use spin::Mutex;

use crate::error::Result;

const MAX_BLOCKS: usize = 64;

struct Block {
    /// The place of the first byte in the volume.
    place: u64,
    data: Shared<Vec<u8>>,
}

#[derive(Default)]
struct Blocks {
    list: Vec<Block>,
    /// The next block to replace.
    next: usize,
}

#[derive(Default)]
pub(super) struct Cache(Mutex<Blocks>);

impl core::fmt::Debug for Cache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Cache").finish_non_exhaustive()
    }
}

impl Cache {
    /// Returns a copy of a block, if its length is right.
    pub(super) fn get(&self, place: u64, length: usize) -> Result<Option<Vec<u8>>> {
        let found = {
            let blocks = self.0.lock();
            let block = blocks.list.iter().find(|block| block.place == place);
            block.map(|block| block.data.clone())
        };
        let found = found.filter(|data| data.len() == length);
        Ok(found.map(|data| try_to_vec(&data)).transpose()?)
    }

    /// Keeps the content of a block. Without memory, the cache only forgets it.
    pub(super) fn put(&self, place: u64, data: Vec<u8>) {
        let data = Shared::try_new(data);
        // The old blocks go after the lock is open.
        let _old = {
            let mut blocks = self.0.lock();
            let old = blocks.list.iter().position(|block| block.place == place);
            let Ok(data) = data else {
                let old = old.map(|index| blocks.list.swap_remove(index));
                drop(blocks);
                drop(old);
                return;
            };
            let block = Block { place, data };
            let index = old.or_else(|| {
                let is_full = blocks.list.len() == MAX_BLOCKS;
                is_full.then(|| {
                    blocks.next = (blocks.next + 1) % MAX_BLOCKS;
                    blocks.next
                })
            });
            match index {
                Some(index) => Some(core::mem::replace(&mut blocks.list[index], block)),
                None if blocks.list.try_reserve(1).is_ok() => {
                    blocks.list.push(block);
                    None
                }
                None => Some(block),
            }
        };
    }

    /// Forgets the blocks in a part of the volume.
    pub(super) fn forget(&mut self, places: &Range<u64>) {
        let blocks = self.0.get_mut();
        blocks.list.retain(|block| !places.contains(&block.place));
    }

    pub(super) fn clear(&mut self) {
        self.0.get_mut().list.clear();
    }
}
