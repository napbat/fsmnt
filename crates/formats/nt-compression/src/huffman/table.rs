//! Heap-backed canonical decode table for the CAB LZX and LZXD decoders.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{OutOfMemory, try_push};

use crate::bitstream::BitReader;
use crate::{Error, Result};

use super::{
    MAX_CODE_LEN, canonical_codes, count_per_length, validate_code_space, validate_lengths,
};

/// Sentinel value meaning "no symbol" in an overflow node.
const NO_SYMBOL: u16 = u16::MAX;

/// Entry in the direct lookup table (codes <= `TABLE_BITS`).
#[derive(Clone, Copy, Debug)]
struct TableEntry {
    /// Decoded symbol index.
    symbol: u16,
    /// Actual code length in bits (so the caller knows how many bits
    /// to consume). Zero means this slot points to the overflow table
    /// via `symbol` as an index, or is empty when `symbol` is `NO_SYMBOL`.
    code_len: u8,
}

/// Node in the overflow tree for codes longer than `TABLE_BITS`.
#[derive(Clone, Copy, Debug)]
struct OverflowNode {
    /// Decoded symbol, or `NO_SYMBOL` if this is an internal node.
    symbol: u16,
    /// Index of child for bit 0 (left). `u32::MAX` = no child.
    child0: u32,
    /// Index of child for bit 1 (right). `u32::MAX` = no child.
    child1: u32,
}

/// Decoding table built from canonical Huffman code lengths.
///
/// Uses direct table lookup for short codes and a tree walk for
/// codes exceeding the table width.
#[derive(Debug, Default)]
pub(crate) struct HuffmanTable {
    /// Direct lookup table of size `2^table_bits`.
    table: Vec<TableEntry>,
    /// Overflow nodes for codes longer than `table_bits`.
    overflow: Vec<OverflowNode>,
    /// Number of bits used for the direct lookup table.
    table_bits: u32,
}

impl HuffmanTable {
    /// Build a decoding table from per-symbol code lengths.
    ///
    /// `lengths[i]` is the Huffman code length for symbol `i`. A
    /// length of zero means the symbol does not appear. `max_bits`
    /// controls the direct-table width (e.g. 11 for XPRESS Huffman).
    #[cfg(test)]
    pub fn from_code_lengths(lengths: &[u8], max_bits: u32) -> Result<Self> {
        let mut table = Self::default();
        table.rebuild(lengths, max_bits)?;
        Ok(table)
    }

    /// Rebuild this table while retaining direct and overflow allocations.
    ///
    /// # Errors
    ///
    /// Returns an error if every length is zero, or if the lengths ask for
    /// more codes than the code space holds.
    pub fn rebuild(&mut self, lengths: &[u8], max_bits: u32) -> Result<()> {
        validate_lengths(lengths)?;
        self.rebuild_or_empty(lengths, max_bits)
    }

    /// Rebuild this table like [`rebuild`](Self::rebuild), but accept a tree
    /// without codes. [`decode_symbol`](Self::decode_symbol) then returns an
    /// error for each input.
    pub fn rebuild_or_empty(&mut self, lengths: &[u8], max_bits: u32) -> Result<()> {
        let table_bits = max_bits
            .min(u32::try_from(MAX_CODE_LEN).expect("the maximum Huffman code length is 16"));

        let counts = count_per_length(lengths);
        validate_code_space(&counts)?;

        build_tables(
            lengths,
            &counts,
            table_bits,
            &mut self.table,
            &mut self.overflow,
        )?;
        self.table_bits = table_bits;
        Ok(())
    }

    /// Decode one symbol from the bitstream.
    ///
    /// Reads bits from `reader`, performs a table lookup, and
    /// consumes the appropriate number of bits.
    #[expect(
        clippy::inline_always,
        reason = "a call for each symbol makes the CAB LZX and LZXD decoders about 10% slower"
    )]
    #[inline(always)]
    pub fn decode_symbol(&self, reader: &mut BitReader<'_>) -> Result<u16> {
        reader.ensure_bits(self.table_bits)?;
        let index = reader.peek_bits(self.table_bits) as usize;
        let entry = self.table[index];

        if entry.code_len > 0 {
            reader.consume_bits(u32::from(entry.code_len));
            return Ok(entry.symbol);
        }

        // `build_tables` leaves a slot empty when no code reaches it and no
        // code fits in the direct table.
        if entry.symbol == NO_SYMBOL {
            return Err(Error::InvalidHuffmanTable {
                reason: "no code starts with these bits",
            });
        }

        self.decode_overflow(reader, u32::from(entry.symbol))
    }

    /// Walk the overflow tree for codes longer than `table_bits`.
    fn decode_overflow(&self, reader: &mut BitReader<'_>, root_index: u32) -> Result<u16> {
        reader.consume_bits(self.table_bits);
        let mut node_idx = root_index as usize;

        for _ in self.table_bits
            ..u32::try_from(MAX_CODE_LEN).expect("the maximum Huffman code length is 16")
        {
            reader.ensure_bits(1)?;
            let bit = reader.peek_bits(1);
            reader.consume_bits(1);

            let node = self.overflow[node_idx];
            let child = if bit == 0 { node.child0 } else { node.child1 };
            if child == u32::MAX {
                return Err(Error::InvalidHuffmanTable {
                    reason: "incomplete tree traversal",
                });
            }
            let next = &self.overflow[child as usize];
            if next.symbol != NO_SYMBOL {
                return Ok(next.symbol);
            }
            node_idx = child as usize;
        }

        Err(Error::InvalidHuffmanTable {
            reason: "code exceeds maximum length",
        })
    }
}

/// Build the direct lookup table and overflow tree.
fn build_tables(
    lengths: &[u8],
    counts: &[u32; MAX_CODE_LEN + 1],
    table_bits: u32,
    table: &mut Vec<TableEntry>,
    overflow: &mut Vec<OverflowNode>,
) -> Result<()> {
    let table_size = 1usize << table_bits;
    table.clear();
    table
        .try_reserve_exact(table_size)
        .map_err(OutOfMemory::from)?;
    table.resize(
        table_size,
        TableEntry {
            symbol: NO_SYMBOL,
            code_len: 0,
        },
    );
    overflow.clear();

    for (sym, code, len) in canonical_codes(lengths, counts) {
        let sym = u16::try_from(sym).expect("Huffman tables contain at most u16::MAX symbols");
        if u32::from(len) <= table_bits {
            fill_short_code(table, sym, code, len, table_bits);
        } else {
            insert_long_code(table, overflow, sym, code, len, table_bits)?;
        }
    }

    fill_undersubscribed_entries(table, overflow);

    Ok(())
}

/// Fill empty direct-table entries left by undersubscribed trees.
///
/// When a tree uses less than the full code space (e.g. a single
/// symbol), some table entries remain uninitialized. Those entries
/// have `code_len == 0` but do not point to overflow nodes. We
/// fill them with the first valid entry so that any peek value
/// produces a valid decode.
fn fill_undersubscribed_entries(table: &mut [TableEntry], _overflow: &[OverflowNode]) {
    let Some(fill) = table.iter().find(|e| e.code_len > 0).copied() else {
        return;
    };
    for entry in table.iter_mut() {
        if entry.code_len == 0 && entry.symbol == NO_SYMBOL {
            *entry = fill;
        }
    }
}

/// Fill table entries for a code that fits within the direct table.
///
/// A code of length `len < table_bits` maps to multiple table
/// entries (all suffixes).
fn fill_short_code(table: &mut [TableEntry], symbol: u16, code: u32, len: u8, table_bits: u32) {
    let pad_bits = table_bits - u32::from(len);
    let base = code << pad_bits;
    let count = 1u32 << pad_bits;
    for i in 0..count {
        let idx = (base | i) as usize;
        table[idx] = TableEntry {
            symbol,
            code_len: len,
        };
    }
}

/// Insert a long code (> `table_bits`) into the overflow tree.
///
/// The top `table_bits` of the code index into the direct table;
/// that entry points to the overflow tree root. Remaining bits walk
/// the tree to a leaf.
fn insert_long_code(
    table: &mut [TableEntry],
    overflow: &mut Vec<OverflowNode>,
    symbol: u16,
    code: u32,
    len: u8,
    table_bits: u32,
) -> Result<()> {
    let prefix = code >> (u32::from(len) - table_bits);
    let entry = &mut table[prefix as usize];

    let root_idx = if entry.code_len == 0 && entry.symbol == NO_SYMBOL {
        if overflow.len() >= usize::from(NO_SYMBOL) {
            return Err(Error::InvalidHuffmanTable {
                reason: "overflow table exceeds u16 index space",
            });
        }
        let idx = u16::try_from(overflow.len())
            .expect("the Huffman overflow table is capped below u16::MAX entries");
        try_push(
            overflow,
            OverflowNode {
                symbol: NO_SYMBOL,
                child0: u32::MAX,
                child1: u32::MAX,
            },
        )?;
        entry.symbol = idx;
        entry.code_len = 0; // marks overflow pointer
        u32::from(idx)
    } else {
        u32::from(entry.symbol)
    };

    let extra_bits = u32::from(len) - table_bits;
    let mut node_idx = root_idx as usize;

    for bit_pos in (0..extra_bits).rev() {
        let bit = (code >> bit_pos) & 1;
        let node = overflow[node_idx];
        let child = if bit == 0 { node.child0 } else { node.child1 };

        if child == u32::MAX {
            let new_idx = u32::try_from(overflow.len())
                .expect("the Huffman overflow table is bounded by the input symbol table");
            try_push(
                overflow,
                OverflowNode {
                    symbol: NO_SYMBOL,
                    child0: u32::MAX,
                    child1: u32::MAX,
                },
            )?;
            if bit == 0 {
                overflow[node_idx].child0 = new_idx;
            } else {
                overflow[node_idx].child1 = new_idx;
            }
            node_idx = new_idx as usize;
        } else {
            node_idx = child as usize;
        }
    }

    overflow[node_idx].symbol = symbol;
    Ok(())
}
