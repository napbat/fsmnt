//! Behavior of the decoders without memory and with a small stack.

use fsmnt_testkit::{FailingAllocator, count_allocations, fail_each_allocation, stack_depth};
use nt_compression::{Algorithm, Error, compress, compress_bound, decompress, decompress_lenient};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// A kernel has 12 to 24 KiB of stack for a complete request. A build without
/// optimization needs more.
const STACK_LIMIT: usize = if cfg!(debug_assertions) {
    16 * 1024
} else {
    4 * 1024
};

const LENGTH: usize = 32 * 1024;

/// The algorithms with the number of allocations of a decompression.
const ALGORITHMS: [(Algorithm, usize); 4] = [
    (Algorithm::Lznt1, 0),
    (Algorithm::Xpress, 0),
    (Algorithm::XpressHuffman, 1),
    (Algorithm::Lzx, 1),
];

fn compressed(algorithm: Algorithm) -> (Vec<u8>, Vec<u8>) {
    let plain: Vec<u8> = (0..LENGTH)
        .map(|index| (index * index / 7 % 251).to_le_bytes()[0])
        .collect();
    let mut encoded = vec![0; compress_bound(algorithm, plain.len())];
    let length = compress(algorithm, &plain, &mut encoded).expect("compress");
    encoded.truncate(length);
    (plain, encoded)
}

#[test]
fn a_decoder_without_memory_is_an_error() {
    for (algorithm, allocations) in ALGORITHMS {
        let (plain, encoded) = compressed(algorithm);
        let mut output = vec![0; LENGTH];
        let (result, count) = count_allocations(|| decompress(algorithm, &encoded, &mut output));
        result.expect("decompress");
        assert_eq!(count, allocations, "{algorithm}");
        assert_eq!(output, plain, "{algorithm}");
        fail_each_allocation(
            || vec![0; LENGTH],
            |mut output| {
                decompress(algorithm, &encoded, &mut output)?;
                decompress_lenient(algorithm, &encoded, &mut output)
            },
            |error| matches!(error, Error::OutOfMemory),
        );
    }
}

#[test]
fn a_decoder_needs_a_small_stack() {
    for (algorithm, _) in ALGORITHMS {
        let (_, encoded) = compressed(algorithm);
        let mut output = vec![0; LENGTH];
        let (result, depth) = stack_depth(|| decompress(algorithm, &encoded, &mut output));
        result.expect("decompress");
        assert!(depth < STACK_LIMIT, "{algorithm}: {depth}");
    }
}
