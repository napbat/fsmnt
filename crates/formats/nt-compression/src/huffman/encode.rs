//! Canonical Huffman code construction for the compressors.

use alloc::collections::BinaryHeap;
use alloc::vec::Vec;
use core::cmp::Reverse;

use super::{MAX_CODE_LEN, canonical_codes};

/// Assign canonical codes to each symbol based on code lengths.
///
/// Returns a vector of `(code, length)` per symbol index. Symbols
/// with length 0 get code 0 (unused).
#[cfg(test)]
pub(crate) fn assign_canonical_codes(
    lengths: &[u8],
    counts: &[u32; MAX_CODE_LEN + 1],
) -> Vec<(u32, u8)> {
    let mut codes = Vec::with_capacity(lengths.len());
    assign_canonical_codes_into(lengths, counts, &mut codes);
    codes
}

/// Assign canonical codes into a reusable per-symbol buffer.
pub(crate) fn assign_canonical_codes_into(
    lengths: &[u8],
    counts: &[u32; MAX_CODE_LEN + 1],
    codes: &mut Vec<(u32, u8)>,
) {
    codes.clear();
    codes.resize(lengths.len(), (0, 0));
    for (symbol, code, length) in canonical_codes(lengths, counts) {
        codes[symbol] = (code, length);
    }
}

/// Reusable scratch storage for Huffman tree construction.
pub(crate) struct HuffmanWorkspace {
    parent: Vec<u32>,
    heap: BinaryHeap<Reverse<(u64, u32)>>,
}

impl HuffmanWorkspace {
    /// Create an empty workspace whose allocations grow with the first tree.
    pub(crate) const fn new() -> Self {
        Self {
            parent: Vec::new(),
            heap: BinaryHeap::new(),
        }
    }
}

/// Build canonical Huffman code lengths from symbol frequency counts.
///
/// Given `freqs[i]` = frequency of symbol `i`, computes the optimal
/// code length for each symbol, limited to at most `max_bits` bits.
/// Symbols with zero frequency get code length 0.
///
/// Uses a standard Huffman tree construction via `BinaryHeap`, then
/// limits code lengths using Kraft-based redistribution.
#[cfg(test)]
pub(crate) fn build_code_lengths(freqs: &[u32], max_bits: u8) -> Vec<u8> {
    let mut lengths = Vec::with_capacity(freqs.len());
    let mut workspace = HuffmanWorkspace::new();
    build_code_lengths_into(freqs, max_bits, &mut lengths, &mut workspace);
    lengths
}

/// Build code lengths into a reusable output and tree workspace.
pub(crate) fn build_code_lengths_into(
    freqs: &[u32],
    max_bits: u8,
    lengths: &mut Vec<u8>,
    workspace: &mut HuffmanWorkspace,
) {
    let num_symbols = freqs.len();
    lengths.clear();
    lengths.resize(num_symbols, 0);
    workspace.heap.clear();

    let mut non_zero_count = 0_usize;
    let mut only_symbol = 0_usize;
    for (symbol, &frequency) in freqs.iter().enumerate() {
        if frequency == 0 {
            continue;
        }
        non_zero_count += 1;
        only_symbol = symbol;
        workspace.heap.push(Reverse((
            u64::from(frequency),
            u32::try_from(symbol).expect("the symbol table is bounded by the input slice"),
        )));
    }

    if non_zero_count == 0 {
        return;
    }

    if non_zero_count == 1 {
        lengths[only_symbol] = 1;
        // Add a dummy second symbol at codelen 1 to form a complete
        // Huffman tree (Kraft sum = 1.0). Without this, decoders
        // like wimlib reject the incomplete code.
        let dummy = usize::from(only_symbol == 0);
        lengths[dummy] = 1;
        return;
    }

    // Build Huffman tree using a min-heap of (frequency, node_id).
    // Internal nodes are assigned IDs starting from num_symbols.
    workspace.parent.clear();
    workspace
        .parent
        .resize(num_symbols.saturating_mul(2), u32::MAX);

    let mut next_internal =
        u32::try_from(num_symbols).expect("the symbol table has fewer than u32::MAX entries");
    while workspace.heap.len() > 1 {
        let Reverse((f1, n1)) = workspace.heap.pop().expect("heap underflow");
        let Reverse((f2, n2)) = workspace.heap.pop().expect("heap underflow");
        let internal = next_internal;
        next_internal += 1;
        workspace.parent[n1 as usize] = internal;
        workspace.parent[n2 as usize] = internal;
        workspace.heap.push(Reverse((f1 + f2, internal)));
    }

    // Compute depths from the tree.
    for (symbol, &frequency) in freqs.iter().enumerate() {
        if frequency == 0 {
            continue;
        }
        let mut depth = 0u8;
        let mut node =
            u32::try_from(symbol).expect("the symbol index came from the bounded frequency table");
        while workspace.parent[node as usize] != u32::MAX {
            depth += 1;
            node = workspace.parent[node as usize];
        }
        lengths[symbol] = depth;
    }

    // Limit code lengths to max_bits using Kraft-based redistribution.
    limit_code_lengths(lengths, max_bits);
}

/// Limit code lengths to `max_bits` using package-merge-style
/// redistribution: push overlong codes down to `max_bits`, then
/// fix the Kraft inequality by shortening the shortest codes.
fn limit_code_lengths(lengths: &mut [u8], max_bits: u8) {
    let max = u32::from(max_bits);

    // Check if any code exceeds max_bits.
    let overlong = lengths.iter().any(|l| *l > max_bits);
    if !overlong {
        return;
    }

    // Clamp all codes to max_bits.
    for len in lengths.iter_mut() {
        if *len > max_bits {
            *len = max_bits;
        }
    }

    // Fix Kraft inequality: sum(2^(max - len_i)) must equal 2^max.
    // After clamping, we may have oversubscribed (kraft_sum > capacity).
    // We need to increase some code lengths to reduce the sum.
    loop {
        let capacity = 1u64 << max;
        let kraft_sum: u64 = lengths
            .iter()
            .filter(|l| **l > 0)
            .map(|l| 1u64 << (max - u32::from(*l)))
            .sum();

        if kraft_sum <= capacity {
            break;
        }

        // Find the shortest code (lowest length > 0) and increase it.
        let excess = kraft_sum - capacity;
        let min_len = lengths
            .iter()
            .filter(|l| **l > 0)
            .copied()
            .min()
            .expect("at least one non-zero length");

        // Cost of lengthening a symbol from min_len to min_len+1:
        // reduces kraft sum by 2^(max - min_len) - 2^(max - min_len - 1)
        // = 2^(max - min_len - 1)
        let reduction_per = 1u64 << (max - u32::from(min_len) - 1);
        let needed = usize::try_from(excess.div_ceil(reduction_per))
            .expect("the redistribution count cannot exceed the symbol table");

        let mut count = 0;
        for len in lengths.iter_mut() {
            if count >= needed {
                break;
            }
            if *len == min_len {
                *len = min_len + 1;
                count += 1;
            }
        }
    }
}
