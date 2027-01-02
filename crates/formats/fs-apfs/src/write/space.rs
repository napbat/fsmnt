//! The free blocks of the container.
//!
//! A chunk has a bitmap of one block. The bitmaps and their tables are in the internal
//! pool, which has a bitmap of its own. That one is in a ring, because the pool cannot
//! have it.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_to_vec, try_zeroed};

use super::bytes::{put, put_header, seal, u16_at, u32_at, u64_at};
use super::runs::{Run, RunSet};
use crate::checksum::require_valid_block;
use crate::error::{ApfsError, Result};
use crate::io::ReadAt;
use crate::object::{OBJ_PHYS_SIZE, OBJ_PHYSICAL};

const CHUNK_TABLE: u32 = 7;
const CHUNK_TABLE_HEADER: usize = OBJ_PHYS_SIZE + 8;
const CHUNK_INFO: usize = 32;
/// The bits of a number of blocks in a chunk. The other ones are reserved.
const COUNT: u32 = 0x000F_FFFF;
const NO_INDEX: u16 = 0xFFFF;

// The offsets in the space manager.
const DEVICE: usize = 48;
const INTERNAL: usize = 144;
const QUEUES: usize = 200;
const QUEUE: usize = 40;
const RING: usize = 320;

const fn malformed(reason: &'static str) -> ApfsError {
    ApfsError::Malformed {
        structure: "spaceman_phys_t",
        reason,
    }
}

/// Blocks that a transaction freed. The checkpoint before it still uses them.
#[derive(Clone, Copy, Debug)]
pub(super) struct Freed {
    pub(super) xid: u64,
    pub(super) run: Run,
}

/// A free queue of the space manager.
#[derive(Debug)]
pub(super) struct Queue {
    pub(super) tree: u64,
    pub(super) node_limit: usize,
    /// In the order of the transactions and then of the blocks.
    pub(super) entries: Vec<Freed>,
}

impl Queue {
    fn push(&mut self, xid: u64, run: Run) -> Result<()> {
        // The new transaction is the last one.
        let index = self
            .entries
            .partition_point(|entry| (entry.xid, entry.run.start) < (xid, run.start));
        self.entries.try_reserve(1)?;
        self.entries.insert(index, Freed { xid, run });
        Ok(())
    }
}

/// A part of the device with its own bitmap.
#[derive(Debug)]
struct Chunk {
    xid: u64,
    /// The number of blocks, with the reserved bits.
    blocks: u32,
    free: u32,
    /// The bitmap in the internal pool. Without one, all blocks are free, or all in use.
    place: u64,
    bits: Option<Vec<u8>>,
    is_changed: bool,
}

/// A block with the facts of some chunks.
#[derive(Clone, Copy, Debug)]
struct ChunkTable {
    place: u64,
    is_changed: bool,
}

#[derive(Debug)]
struct Pool {
    base: u64,
    blocks: u64,
    bits: Vec<u8>,
    ring: u64,
    ring_blocks: u16,
    /// The places of the bitmap in the ring, and the transactions that wrote them.
    current: Vec<u16>,
    xids: Vec<u64>,
    /// The place after each free one.
    next: Vec<u16>,
    first_free: u16,
    last_free: u16,
}

impl Pool {
    fn has(&self, index: u64) -> bool {
        bit(&self.bits, index)
    }

    fn take(&mut self) -> Result<u64> {
        let index = (0..self.blocks)
            .find(|&index| !self.has(index))
            .ok_or(malformed("the internal pool is full"))?;
        set_bit(&mut self.bits, index, true);
        Ok(self.base + index)
    }

    fn free(&mut self, run: Run) -> Result<()> {
        for block in run.start..run.end() {
            let index = block
                .checked_sub(self.base)
                .filter(|&index| index < self.blocks && self.has(index))
                .ok_or(malformed("the queue of the pool has a block that is free"))?;
            set_bit(&mut self.bits, index, false);
        }
        Ok(())
    }

    /// Takes a new place for a part of the bitmap.
    fn turn(&mut self, part: usize, xid: u64) -> Result<u64> {
        let corrupt = || malformed("the ring of the pool bitmap is damaged");
        let new = self.first_free;
        let after = self.next.get_mut(usize::from(new)).ok_or_else(corrupt)?;
        self.first_free = core::mem::replace(after, NO_INDEX);
        let old = core::mem::replace(&mut self.current[part], new);
        let last = self.next.get_mut(usize::from(self.last_free));
        *last.ok_or_else(corrupt)? = old;
        *self.next.get_mut(usize::from(old)).ok_or_else(corrupt)? = NO_INDEX;
        self.last_free = old;
        self.xids[part] = xid;
        Ok(self.ring + u64::from(new))
    }
}

fn bit(bits: &[u8], index: u64) -> bool {
    let byte = usize::try_from(index / 8).ok().and_then(|at| bits.get(at));
    byte.is_none_or(|byte| byte & (1 << (index % 8)) != 0)
}

fn set_bit(bits: &mut [u8], index: u64, value: bool) {
    let byte = usize::try_from(index / 8)
        .ok()
        .and_then(|at| bits.get_mut(at));
    if let Some(byte) = byte {
        let mask = 1 << (index % 8);
        *byte = if value { *byte | mask } else { *byte & !mask };
    }
}

/// The free blocks, as the next transaction sees them.
#[derive(Debug)]
pub(super) struct Space {
    block_size: usize,
    chunk_blocks: u64,
    chunks_in_table: usize,
    chunks: Vec<Chunk>,
    tables: Vec<ChunkTable>,
    free: u64,
    /// The next search starts here.
    cursor: u64,
    pool: Pool,
    pub(super) pool_queue: Queue,
    pub(super) queue: Queue,
    /// The space manager of the last transaction.
    block: Vec<u8>,
    table_offset: usize,
}

/// Reads the queue at `index` without its entries.
fn queue(block: &[u8], index: usize) -> Result<Queue> {
    let offset = QUEUES + index * QUEUE;
    Ok(Queue {
        tree: u64_at(block, offset + 8)?,
        node_limit: usize::from(u16_at(block, offset + 24)?),
        entries: Vec::new(),
    })
}

fn read<S: ReadAt>(source: &S, block_size: usize, place: u64) -> Result<Vec<u8>> {
    let mut bytes = try_zeroed(block_size)?;
    let offset = place.checked_mul(block_size as u64);
    let offset = offset.ok_or(malformed("an address is too large"))?;
    source.read_exact_at(offset, &mut bytes)?;
    Ok(bytes)
}

impl Space {
    /// Reads the tables of the space manager in `block`.
    pub(super) fn open<S: ReadAt>(source: &S, block: Vec<u8>, blocks: u64) -> Result<Self> {
        let block_size = block.len();
        let chunk_blocks = u64::from(u32_at(&block, 36)?);
        let chunks_in_table = u32_at(&block, 40)? as usize;
        let count = u64_at(&block, DEVICE + 8)?;
        let tables = u32_at(&block, DEVICE + 16)? as usize;
        if u64_at(&block, DEVICE)? != blocks
            || chunk_blocks != block_size as u64 * 8
            || chunks_in_table == 0
            || chunks_in_table * CHUNK_INFO + CHUNK_TABLE_HEADER > block_size
            || count != blocks.div_ceil(chunk_blocks)
            || tables as u64 != count.div_ceil(chunks_in_table as u64)
        {
            return Err(malformed("the sizes of its tables do not match"));
        }
        if u32_at(&block, DEVICE + 20)? != 0 {
            return Err(ApfsError::Unsupported(
                "a change of a container with two levels of space tables",
            ));
        }
        if u64_at(&block, DEVICE + 48)? != 0 {
            return Err(ApfsError::Unsupported("a change of a Fusion drive"));
        }
        let table_offset = u32_at(&block, DEVICE + 32)? as usize;
        let mut space = Self {
            block_size,
            chunk_blocks,
            chunks_in_table,
            chunks: Vec::new(),
            tables: Vec::new(),
            free: 0,
            cursor: 0,
            pool: open_pool(source, &block)?,
            pool_queue: queue(&block, 0)?,
            queue: queue(&block, 1)?,
            block,
            table_offset,
        };
        for index in 0..tables {
            space.open_table(source, index, count)?;
        }
        if space.free != u64_at(&space.block, DEVICE + 24)? {
            return Err(malformed("the number of free blocks does not match"));
        }
        Ok(space)
    }

    fn open_table<S: ReadAt>(&mut self, source: &S, index: usize, count: u64) -> Result<()> {
        let place = u64_at(&self.block, self.table_offset + index * 8)?;
        let table = read(source, self.block_size, place)?;
        require_valid_block(&table, place)?;
        let first = index * self.chunks_in_table;
        let left = count - first as u64;
        let expected = (self.chunks_in_table as u64).min(left);
        if u64::from(u32_at(&table, OBJ_PHYS_SIZE + 4)?) != expected {
            return Err(malformed("a table of chunks has the wrong length"));
        }
        for info in table[CHUNK_TABLE_HEADER..]
            .as_chunks::<CHUNK_INFO>()
            .0
            .iter()
            .take(
                self.chunks_in_table
                    .min(usize::try_from(left).unwrap_or(usize::MAX)),
            )
        {
            let chunk = Chunk {
                xid: u64_at(info, 0)?,
                blocks: u32_at(info, 16)?,
                free: u32_at(info, 20)?,
                place: u64_at(info, 24)?,
                bits: None,
                is_changed: false,
            };
            let start = self.chunks.len() as u64 * self.chunk_blocks;
            let blocks = u64::from(chunk.blocks & COUNT);
            let end = u64_at(&self.block, DEVICE)?;
            if u64_at(info, 8)? != start
                || blocks != self.chunk_blocks.min(end - start)
                || chunk.free & !COUNT != 0
                || u64::from(chunk.free) > blocks
            {
                return Err(malformed("a chunk is not where it must be"));
            }
            self.free += u64::from(chunk.free);
            try_push(&mut self.chunks, chunk)?;
        }
        try_push(
            &mut self.tables,
            ChunkTable {
                place,
                is_changed: false,
            },
        )
        .map_err(Into::into)
    }

    /// The blocks that nobody has.
    pub(super) const fn free(&self) -> u64 {
        self.free
    }

    /// The blocks that the next checkpoints free.
    pub(super) fn queued(&self) -> u64 {
        let entries = self.queue.entries.iter();
        entries.map(|entry| entry.run.length).sum()
    }

    /// Reads the bitmap of a chunk, if it is not in memory.
    fn load<S: ReadAt>(&mut self, source: &S, index: usize) -> Result<()> {
        let chunk = &mut self.chunks[index];
        if chunk.bits.is_some() {
            return Ok(());
        }
        let blocks = u64::from(chunk.blocks & COUNT);
        let bits = if chunk.place != 0 {
            read(source, self.block_size, chunk.place)?
        } else {
            let mut bits = try_zeroed(self.block_size)?;
            if chunk.free == 0 {
                for block in 0..blocks {
                    set_bit(&mut bits, block, true);
                }
            }
            bits
        };
        let used: u64 = (0..blocks).filter(|&block| bit(&bits, block)).count() as u64;
        if used + u64::from(chunk.free) != blocks {
            return Err(malformed(
                "the bitmap of a chunk has another number of free blocks",
            ));
        }
        chunk.bits = Some(bits);
        Ok(())
    }

    /// Reads the bitmaps for the blocks of `run`.
    pub(super) fn load_for<S: ReadAt>(&mut self, source: &S, run: Run) -> Result<()> {
        let last = (run.end() - 1) / self.chunk_blocks;
        for index in run.start / self.chunk_blocks..=last {
            let index = usize::try_from(index)
                .ok()
                .filter(|&index| index < self.chunks.len())
                .ok_or(malformed("a block is outside of the container"))?;
            self.load(source, index)?;
        }
        Ok(())
    }

    /// Changes the bits of blocks whose bitmaps are in memory. Each bit must change.
    fn mark(&mut self, run: Run, is_used: bool) {
        for block in run.start..run.end() {
            let Some(chunk) = usize::try_from(block / self.chunk_blocks)
                .ok()
                .and_then(|index| self.chunks.get_mut(index))
            else {
                continue;
            };
            let Some(bits) = &mut chunk.bits else {
                continue;
            };
            let index = block % self.chunk_blocks;
            if bit(bits, index) == is_used {
                continue;
            }
            set_bit(bits, index, is_used);
            chunk.is_changed = true;
            if is_used {
                chunk.free -= 1;
                self.free -= 1;
            } else {
                chunk.free += 1;
                self.free += 1;
            }
        }
    }

    /// Takes up to `count` blocks in a row. Returns `None` if no block is free.
    pub(super) fn take<S: ReadAt>(&mut self, source: &S, count: u64) -> Result<Option<Run>> {
        if self.free == 0 {
            return Ok(None);
        }
        // The chunk of the cursor comes two times: from the cursor on, and as a whole.
        let first = usize::try_from(self.cursor / self.chunk_blocks).unwrap_or(0);
        for step in 0..=self.chunks.len() {
            let index = (first + step) % self.chunks.len();
            if self.chunks[index].free == 0 {
                continue;
            }
            self.load(source, index)?;
            let chunk = &self.chunks[index];
            let blocks = u64::from(chunk.blocks & COUNT);
            let from = if step == 0 {
                self.cursor % self.chunk_blocks
            } else {
                0
            };
            let bits = chunk.bits.as_deref().unwrap_or_default();
            if let Some(start) = find_free(bits, from, blocks) {
                let end = (start..blocks.min(start + count))
                    .find(|&block| bit(bits, block))
                    .unwrap_or(blocks.min(start + count));
                let run = Run {
                    start: index as u64 * self.chunk_blocks + start,
                    length: end - start,
                };
                self.mark(run, true);
                self.cursor = run.end();
                return Ok(Some(run));
            }
        }
        Err(malformed(
            "a chunk has no free block, but its table says so",
        ))
    }

    /// Gives back blocks that no checkpoint has.
    pub(super) fn give(&mut self, run: Run) {
        self.mark(run, false);
        self.cursor = self.cursor.min(run.start);
    }

    /// Notes that the next checkpoint has other owners for these blocks.
    pub(super) fn touch(&mut self, run: Run) {
        for index in run.start / self.chunk_blocks..=(run.end() - 1) / self.chunk_blocks {
            let chunk = usize::try_from(index)
                .ok()
                .and_then(|index| self.chunks.get_mut(index));
            if let Some(chunk) = chunk {
                chunk.is_changed = true;
            }
        }
    }

    /// Moves the freed blocks of the transaction to the queue, and makes the blocks of
    /// the transactions before it free.
    pub(super) fn turn_queues<S: ReadAt>(
        &mut self,
        source: &S,
        xid: u64,
        freed: &[Run],
        held: &RunSet,
    ) -> Result<()> {
        for index in 0..self.queue.entries.len() {
            self.load_for(source, self.queue.entries[index].run)?;
        }
        let mut entries = core::mem::take(&mut self.queue.entries);
        entries.retain(|entry| {
            let stays = entry.xid >= xid || held.has_part(entry.run);
            if !stays {
                self.give(entry.run);
            }
            stays
        });
        self.queue.entries = entries;
        for &run in freed {
            self.queue.push(xid, run)?;
        }
        for entry in &self.pool_queue.entries {
            if entry.xid < xid {
                self.pool.free(entry.run)?;
            }
        }
        self.pool_queue.entries.retain(|entry| entry.xid >= xid);
        Ok(())
    }

    /// Makes the blocks of the space manager for a checkpoint, and adds them to `blocks`
    /// with their places. `reserved` blocks have no owner yet, so the checkpoint has
    /// them as free.
    ///
    /// This changes the state. So after an error, nobody may use it any more.
    pub(super) fn store(
        &mut self,
        xid: u64,
        reserved: &RunSet,
        blocks: &mut Vec<(u64, Vec<u8>)>,
    ) -> Result<()> {
        for index in 0..self.chunks.len() {
            if self.chunks[index].is_changed {
                self.store_chunk(index, xid, reserved, blocks)?;
            }
        }
        for index in 0..self.tables.len() {
            if self.tables[index].is_changed {
                self.store_table(index, xid, blocks)?;
            }
        }
        for part in 0..self.pool.current.len() {
            let place = self.pool.turn(part, xid)?;
            let start = part * self.block_size;
            let bits = try_to_vec(&self.pool.bits[start..start + self.block_size])?;
            try_push(blocks, (place, bits))?;
        }
        Ok(())
    }

    fn store_chunk(
        &mut self,
        index: usize,
        xid: u64,
        reserved: &RunSet,
        blocks: &mut Vec<(u64, Vec<u8>)>,
    ) -> Result<()> {
        let start = index as u64 * self.chunk_blocks;
        let chunk = &mut self.chunks[index];
        let mut bits = try_to_vec(chunk.bits.as_deref().unwrap_or_default())?;
        let whole = Run {
            start,
            length: self.chunk_blocks,
        };
        for run in reserved.parts(whole) {
            for block in run.start..run.end() {
                set_bit(&mut bits, block - start, false);
            }
        }
        let place = self.pool.take()?;
        let old = core::mem::replace(&mut chunk.place, place);
        chunk.xid = xid;
        chunk.is_changed = false;
        if old != 0 {
            self.pool_queue.push(
                xid,
                Run {
                    start: old,
                    length: 1,
                },
            )?;
        }
        self.tables[index / self.chunks_in_table].is_changed = true;
        Ok(try_push(blocks, (place, bits))?)
    }

    fn store_table(
        &mut self,
        index: usize,
        xid: u64,
        blocks: &mut Vec<(u64, Vec<u8>)>,
    ) -> Result<()> {
        let place = self.pool.take()?;
        let first = index * self.chunks_in_table;
        let end = self.chunks.len().min(first + self.chunks_in_table);
        let mut bytes = try_zeroed(self.block_size)?;
        put_header(&mut bytes, place, xid, OBJ_PHYSICAL | CHUNK_TABLE, 0);
        let index_word = u32::try_from(index).unwrap_or(u32::MAX);
        let count = u32::try_from(end - first).unwrap_or(u32::MAX);
        put(&mut bytes, OBJ_PHYS_SIZE, index_word.to_le_bytes());
        put(&mut bytes, OBJ_PHYS_SIZE + 4, count.to_le_bytes());
        for (chunk, place) in self.chunks[first..end]
            .iter()
            .zip((CHUNK_TABLE_HEADER..).step_by(CHUNK_INFO))
        {
            let number = first + (place - CHUNK_TABLE_HEADER) / CHUNK_INFO;
            put(&mut bytes, place, chunk.xid.to_le_bytes());
            let start = number as u64 * self.chunk_blocks;
            put(&mut bytes, place + 8, start.to_le_bytes());
            put(&mut bytes, place + 16, chunk.blocks.to_le_bytes());
            put(&mut bytes, place + 20, chunk.free.to_le_bytes());
            put(&mut bytes, place + 24, chunk.place.to_le_bytes());
        }
        seal(&mut bytes);
        let table = &mut self.tables[index];
        let old = core::mem::replace(&mut table.place, place);
        table.is_changed = false;
        self.pool_queue.push(
            xid,
            Run {
                start: old,
                length: 1,
            },
        )?;
        Ok(try_push(blocks, (place, bytes))?)
    }

    /// Makes the space manager itself, without its header. `stored` has the number of
    /// entries that the checkpoint has of each queue.
    pub(super) fn manager(&self, reserved: u64, stored: [usize; 2]) -> Result<Vec<u8>> {
        let block = &mut try_to_vec(&self.block)?;
        put(block, DEVICE + 24, (self.free + reserved).to_le_bytes());
        for (index, queue) in [&self.pool_queue, &self.queue].into_iter().enumerate() {
            let offset = QUEUES + index * QUEUE;
            let entries = queue.entries.iter().take(stored[index]);
            let blocks: u64 = entries.map(|entry| entry.run.length).sum();
            put(block, offset, blocks.to_le_bytes());
            let oldest = queue.entries.first().map_or(0, |entry| entry.xid);
            put(block, offset + 16, oldest.to_le_bytes());
        }
        for (index, table) in self.tables.iter().enumerate() {
            let offset = self.table_offset + index * 8;
            put(block, offset, table.place.to_le_bytes());
        }
        let pool = &self.pool;
        put(block, RING, pool.first_free.to_le_bytes());
        put(block, RING + 2, pool.last_free.to_le_bytes());
        let offsets = [RING + 4, RING + 8, RING + 12].map(|offset| u32_at(block, offset));
        let [xids, current, next] = offsets;
        for (xid, offset) in pool.xids.iter().zip((xids? as usize..).step_by(8)) {
            put(block, offset, xid.to_le_bytes());
        }
        for (list, start) in [(&pool.current, current?), (&pool.next, next?)] {
            for (index, offset) in list.iter().zip((start as usize..).step_by(2)) {
                put(block, offset, index.to_le_bytes());
            }
        }
        Ok(core::mem::take(block))
    }

    /// Adds the reserved blocks to the free ones of their chunks, or takes them off.
    fn count_reserved(&mut self, reserved: &RunSet, is_free: bool) {
        for run in reserved.runs() {
            for block in run.start..run.end() {
                let index = usize::try_from(block / self.chunk_blocks);
                let chunk = index.ok().and_then(|index| self.chunks.get_mut(index));
                if let Some(chunk) = chunk {
                    chunk.free = if is_free {
                        chunk.free + 1
                    } else {
                        chunk.free - 1
                    };
                }
            }
        }
    }

    /// Calls `store` while the chunks have the reserved blocks as free.
    pub(super) fn with_reserved<R>(
        &mut self,
        reserved: &RunSet,
        store: impl FnOnce(&mut Self) -> Result<R>,
    ) -> Result<R> {
        self.count_reserved(reserved, true);
        let result = store(self);
        self.count_reserved(reserved, false);
        result
    }

    /// Notes what a commit changes, for the case that it fails.
    pub(super) fn save(&self) -> Result<Backup> {
        let mut is_touched = Vec::new();
        for (index, chunk) in self.chunks.iter().enumerate() {
            let whole = Run {
                start: index as u64 * self.chunk_blocks,
                length: self.chunk_blocks,
            };
            let has_freed = || {
                let mut entries = self.queue.entries.iter();
                entries.any(|entry| entry.run.common(whole).is_some())
            };
            if chunk.is_changed || has_freed() {
                let facts = (index, chunk.xid, chunk.place, chunk.free, chunk.is_changed);
                try_push(&mut is_touched, facts)?;
            }
        }
        Ok(Backup {
            chunks: is_touched,
            tables: try_to_vec(&self.tables)?,
            free: self.free,
            pool: Pool {
                bits: try_to_vec(&self.pool.bits)?,
                current: try_to_vec(&self.pool.current)?,
                xids: try_to_vec(&self.pool.xids)?,
                next: try_to_vec(&self.pool.next)?,
                ..self.pool
            },
            pool_entries: try_to_vec(&self.pool_queue.entries)?,
            entries: try_to_vec(&self.queue.entries)?,
        })
    }

    /// Goes back to the state at [`save`](Self::save).
    pub(super) fn restore(&mut self, backup: Backup) {
        for entry in &backup.entries {
            self.mark(entry.run, true);
        }
        for (index, xid, place, free, is_changed) in backup.chunks {
            let chunk = &mut self.chunks[index];
            (chunk.xid, chunk.place, chunk.free, chunk.is_changed) = (xid, place, free, is_changed);
        }
        self.tables = backup.tables;
        self.free = backup.free;
        self.pool = backup.pool;
        self.pool_queue.entries = backup.pool_entries;
        self.queue.entries = backup.entries;
    }
}

/// The state before a commit.
pub(super) struct Backup {
    chunks: Vec<(usize, u64, u64, u32, bool)>,
    tables: Vec<ChunkTable>,
    free: u64,
    pool: Pool,
    pool_entries: Vec<Freed>,
    entries: Vec<Freed>,
}

/// Finds a free block in `from..end`.
fn find_free(bits: &[u8], from: u64, end: u64) -> Option<u64> {
    let mut block = from;
    while block < end {
        if block.is_multiple_of(8) && bits.get(usize::try_from(block / 8).ok()?) == Some(&0xFF) {
            block += 8;
        } else if bit(bits, block) {
            block += 1;
        } else {
            return Some(block);
        }
    }
    None
}

fn open_pool<S: ReadAt>(source: &S, block: &[u8]) -> Result<Pool> {
    let block_size = block.len();
    let parts = u32_at(block, INTERNAL + 16)? as usize;
    let ring_blocks = u32_at(block, INTERNAL + 20)?;
    let blocks = u64_at(block, INTERNAL + 8)?;
    let ring_blocks = u16::try_from(ring_blocks).map_err(|_| malformed("its ring is too long"))?;
    let bits_in_block = block_size as u64 * 8;
    if parts == 0 || parts as u64 != blocks.div_ceil(bits_in_block) || parts >= ring_blocks.into() {
        return Err(malformed("the sizes of the internal pool do not match"));
    }
    let mut pool = Pool {
        ring: u64_at(block, INTERNAL + 24)?,
        base: u64_at(block, INTERNAL + 32)?,
        blocks,
        bits: Vec::new(),
        ring_blocks,
        current: Vec::new(),
        xids: Vec::new(),
        next: Vec::new(),
        first_free: u16_at(block, RING)?,
        last_free: u16_at(block, RING + 2)?,
    };
    let [xids, current, next] = [
        u32_at(block, RING + 4)? as usize,
        u32_at(block, RING + 8)? as usize,
        u32_at(block, RING + 12)? as usize,
    ];
    for index in 0..usize::from(pool.ring_blocks) {
        try_push(&mut pool.next, u16_at(block, next + index * 2)?)?;
    }
    for part in 0..parts {
        let place = u16_at(block, current + part * 2)?;
        if place >= pool.ring_blocks {
            return Err(malformed(
                "a part of the pool bitmap is outside of its ring",
            ));
        }
        try_push(&mut pool.current, place)?;
        try_push(&mut pool.xids, u64_at(block, xids + part * 8)?)?;
        let bits = read(source, block_size, pool.ring + u64::from(place))?;
        pool.bits.try_reserve(bits.len())?;
        pool.bits.extend_from_slice(&bits);
    }
    Ok(pool)
}
