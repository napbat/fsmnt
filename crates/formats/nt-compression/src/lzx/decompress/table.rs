use zerocopy::FromZeros;

use super::{
    Error, LEN_BITS, LEN_MASK, MAX_OVERFLOW, MAX_ROOT_SIZE, PackedEntry, Result, canonical_codes,
    count_per_length, validate_code_space, validate_lengths,
};

/// Decode table with flat subtables for overflow codes.
///
/// Root table: `2^table_bits` entries (direct lookup).
/// Overflow: flat subtables indexed by remaining bits after root lookup.
/// Worst-case decode = exactly 2 array lookups (no loops, no tree walk).
///
/// A successful `rebuild` establishes these invariants for the unchecked lookups.
/// Nothing calls `decode` before that, or after a `rebuild` with an error:
///
/// - `table_bits` is in `1..=11`, so a root index is below
///   `MAX_ROOT_SIZE`.
/// - Each root slot is a leaf with a nonzero code length, or it points to
///   `2^subtable_bits_map[slot]` entries that are inside `overflow`, with
///   `subtable_bits_map[slot]` in `1..=15`.
#[derive(FromZeros)]
pub(super) struct LzxDecodeTable {
    /// Root direct-lookup table.
    direct: [PackedEntry; MAX_ROOT_SIZE],
    /// Flat subtables for codes longer than `table_bits`.
    overflow: [PackedEntry; MAX_OVERFLOW],
    /// Number of overflow entries allocated.
    overflow_len: u16,
    /// Root table bits for this instance.
    table_bits: u32,
    /// Per-root-slot subtable bit width. Only entries where
    /// `direct[i] & LEN_MASK == 0` are meaningful. Stored separately
    /// to keep `PackedEntry` at 16 bits.
    subtable_bits_map: [u8; MAX_ROOT_SIZE],
}

impl LzxDecodeTable {
    /// Build the table in place from code lengths, with the given root table width.
    ///
    /// # Errors
    ///
    /// Returns an error if every length is zero, or if the lengths ask for
    /// more codes than the code space holds.
    pub(super) fn rebuild(&mut self, lengths: &[u8], table_bits: u32) -> Result<()> {
        validate_lengths(lengths)?;
        self.rebuild_or_empty(lengths, table_bits)
    }

    /// Build the table like [`rebuild`](Self::rebuild), but accept a tree without
    /// codes. [`decode`](Self::decode) then returns a code length of zero.
    pub(super) fn rebuild_or_empty(&mut self, lengths: &[u8], table_bits: u32) -> Result<()> {
        debug_assert!((1..=11).contains(&table_bits));
        let counts = count_per_length(lengths);
        validate_code_space(&counts)?;
        let root_size = 1usize << table_bits;

        self.table_bits = table_bits;
        self.direct[..root_size].fill(0);
        self.subtable_bits_map[..root_size].fill(0);
        self.overflow[..usize::from(self.overflow_len)].fill(0);
        self.overflow_len = 0;

        // First pass: determine which root prefixes need subtables
        // and how many extra bits each needs.
        for (_, code, len) in canonical_codes(lengths, &counts) {
            let len_u32 = u32::from(len);
            if len_u32 > table_bits {
                let prefix = (code >> (len_u32 - table_bits)) as usize;
                let extra = u8::try_from(len_u32 - table_bits)
                    .expect("LZX code lengths are at most 16 bits");
                let bits = &mut self.subtable_bits_map[prefix];
                *bits = extra.max(*bits);
            }
        }

        // Allocate subtables for each prefix that needs one.
        // `direct` holds the starting index in overflow[].
        for prefix in 0..root_size {
            let extra = self.subtable_bits_map[prefix];
            if extra > 0 {
                let sub_size = 1usize << extra;
                let offset = self.overflow_len as usize;
                if offset + sub_size > MAX_OVERFLOW {
                    return Err(Error::InvalidHuffmanTable {
                        reason: "LZX overflow table exceeds capacity",
                    });
                }
                let offset = u16::try_from(offset)
                    .expect("the LZX overflow table is bounded below u16::MAX");
                self.direct[prefix] = offset << LEN_BITS; // code_len=0 → subtable
                self.overflow_len +=
                    u16::try_from(sub_size).expect("an LZX subtable has at most 2^16 entries");
            }
        }

        // Second pass: populate direct table and subtables.
        // Track first valid direct entry for filling unused slots.
        let mut first_direct_entry: Option<PackedEntry> = None;

        for (sym, code, len) in canonical_codes(lengths, &counts) {
            let sym =
                u16::try_from(sym).expect("an LZX decode table has fewer than u16::MAX symbols");
            let len_u32 = u32::from(len);

            if len_u32 <= table_bits {
                // Short code: fill all suffix positions in root table.
                let pad = table_bits - len_u32;
                let base = (code << pad) as usize;
                let count = 1usize << pad;
                let entry = (sym << LEN_BITS) | u16::from(len);
                if first_direct_entry.is_none() {
                    first_direct_entry = Some(entry);
                }
                // Fill entries. For short codes (large pad), this is
                // the hot path during table build.
                let dest = &mut self.direct[base..base + count];
                dest.fill(entry);
            } else {
                // Long code: insert into the flat subtable.
                let prefix = (code >> (len_u32 - table_bits)) as usize;
                let sub_bits = u32::from(self.subtable_bits_map[prefix]);
                let offset = usize::from(self.direct[prefix] >> LEN_BITS);

                // Suffix within the subtable, padded to subtable width.
                let suffix_bits = len_u32 - table_bits;
                let suffix = code & ((1 << suffix_bits) - 1);
                let pad = sub_bits - suffix_bits;
                let sub_base = (suffix << pad) as usize;
                let sub_count = 1usize << pad;
                let entry = (sym << LEN_BITS) | u16::from(len);

                let dest = &mut self.overflow[offset + sub_base..offset + sub_base + sub_count];
                dest.fill(entry);
            }
        }

        // Fill unused root entries with a valid entry (avoids
        // undefined behavior on malformed but parseable streams).
        for (slot, sub_bits) in self.direct[..root_size]
            .iter_mut()
            .zip(&mut self.subtable_bits_map[..root_size])
        {
            if *slot == 0 && *sub_bits == 0 {
                match first_direct_entry {
                    Some(fill) => *slot = fill,
                    // No code fits in the root table. The slot
                    // stays a pointer to overflow entry 0, so give it a
                    // width of one bit. A width of zero makes the shift in
                    // `decode_subtable` overflow, and the index is then
                    // out of bounds.
                    None => *sub_bits = 1,
                }
            }
        }

        Ok(())
    }

    /// Decode one symbol from the top bits of `next_bits`.
    /// Returns `(symbol, code_len)`. The length is zero when no code starts
    /// with these bits.
    ///
    /// Worst case: exactly 2 array lookups (root + subtable).
    #[inline]
    #[expect(
        unsafe_code,
        reason = "the shift bounds the index, so the per-symbol table lookup skips its check"
    )]
    pub(super) fn decode(&self, next_bits: u32) -> (u16, u32) {
        let index = (next_bits >> (32 - self.table_bits)) as usize;
        // SAFETY: a `u32` shifted right by `32 - table_bits` is less than
        // `1 << table_bits`. `rebuild` gets a `table_bits` of at most 11, so
        // the index is below 2048, which is `MAX_ROOT_SIZE`, the length of
        // `direct`.
        let entry = unsafe { *self.direct.get_unchecked(index) };
        let code_len = u32::from(entry & LEN_MASK);
        if code_len != 0 {
            return (entry >> LEN_BITS, code_len);
        }
        // Subtable lookup: one more indexed load, no loop.
        self.decode_subtable(next_bits, index, entry)
    }

    /// Finish a decode whose root slot points to a subtable.
    ///
    /// `root_index` and `root_entry` come from the root lookup in `decode`.
    #[inline]
    #[expect(
        unsafe_code,
        reason = "`rebuild` bounds each subtable, so the second lookup skips its checks"
    )]
    fn decode_subtable(
        &self,
        next_bits: u32,
        root_index: usize,
        root_entry: PackedEntry,
    ) -> (u16, u32) {
        let sub_offset = (root_entry >> LEN_BITS) as usize;
        // SAFETY: `decode` is the only caller. Its root index is below
        // `MAX_ROOT_SIZE`, which is the length of `subtable_bits_map`.
        let sub_bits = u32::from(unsafe { *self.subtable_bits_map.get_unchecked(root_index) });
        // Extract the next `sub_bits` after the root bits.
        let sub_index = ((next_bits << self.table_bits) >> (32 - sub_bits)) as usize;
        // SAFETY: this path runs only for a root slot with a code length of
        // zero. `rebuild` gives each such slot a `sub_bits` of at least one,
        // so `sub_index < 1 << sub_bits`. `rebuild` also checks that
        // `sub_offset + (1 << sub_bits)` is at most `MAX_OVERFLOW`, the
        // length of `overflow`. An unused slot reads entry 0 or 1.
        let sub_entry = unsafe { *self.overflow.get_unchecked(sub_offset + sub_index) };
        (sub_entry >> LEN_BITS, u32::from(sub_entry & LEN_MASK))
    }
}
