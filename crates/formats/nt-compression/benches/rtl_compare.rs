//! Side-by-side benchmarks: our implementation vs Windows RTL (`ntdll.dll`).
//!
//! Covers LZNT1, XPRESS, and XPRESS Huffman (LZX is not available
//! through the RTL API). On non-Windows platforms the binary compiles
//! but registers no benchmarks.

fn main() {
    divan::main();
}

#[cfg(target_os = "windows")]
mod rtl_ffi;

#[cfg(target_os = "windows")]
mod benches {
    extern crate alloc;

    use alloc::vec::Vec;
    use divan::counter::BytesCount;

    use crate::rtl_ffi::{
        COMPRESSION_FORMAT_LZNT1, COMPRESSION_FORMAT_XPRESS, COMPRESSION_FORMAT_XPRESS_HUFF,
        RtlCodec,
    };

    fn mixed(n: usize) -> Vec<u8> {
        let mut buf = alloc::vec![0u8; n];
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = if i < n / 2 {
                u8::try_from(i % 64).expect("the modulus limits values below 64")
            } else {
                u8::try_from((i * 7 + 13) % 251).expect("the modulus limits values below 251")
            };
        }
        buf
    }

    const SIZES: &[usize] = &[4_096, 32_768, 65_536, 262_144];

    // -----------------------------------------------------------
    // LZNT1 compress
    // -----------------------------------------------------------

    #[divan::bench_group]
    mod lznt1_compress {
        use super::{BytesCount, COMPRESSION_FORMAT_LZNT1, RtlCodec, SIZES, alloc, mixed};

        #[divan::bench(args = SIZES)]
        fn ours(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| {
                    alloc::vec![
                        0u8;
                        nt_compression::lznt1::compress_bound(len)
                    ]
                })
                .bench_local_refs(|out| nt_compression::lznt1::compress(&input, out).unwrap());
        }

        #[divan::bench(args = SIZES)]
        fn rtl(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            let mut codec = RtlCodec::new(COMPRESSION_FORMAT_LZNT1);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| ())
                .bench_local_values(|()| codec.compress(&input));
        }
    }

    // -----------------------------------------------------------
    // LZNT1 decompress
    // -----------------------------------------------------------

    #[divan::bench_group]
    mod lznt1_decompress {
        use super::{BytesCount, COMPRESSION_FORMAT_LZNT1, RtlCodec, SIZES, alloc, mixed};

        #[divan::bench(args = SIZES)]
        fn ours(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            let mut buf = alloc::vec![
                0u8;
                nt_compression::lznt1::compress_bound(len)
            ];
            let n = nt_compression::lznt1::compress(&input, &mut buf).expect("pre-compress");
            buf.truncate(n);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| alloc::vec![0u8; len])
                .bench_local_refs(|out| nt_compression::lznt1::decompress(&buf, out).unwrap());
        }

        #[divan::bench(args = SIZES)]
        fn rtl(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            let mut codec = RtlCodec::new(COMPRESSION_FORMAT_LZNT1);
            let compressed = codec.compress(&input);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| alloc::vec![0u8; len])
                .bench_local_refs(|out| codec.decompress(&compressed, out));
        }
    }

    // -----------------------------------------------------------
    // XPRESS compress
    // -----------------------------------------------------------

    #[divan::bench_group]
    mod xpress_compress {
        use super::{BytesCount, COMPRESSION_FORMAT_XPRESS, RtlCodec, SIZES, alloc, mixed};

        #[divan::bench(args = SIZES)]
        fn ours(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| {
                    alloc::vec![
                        0u8;
                        nt_compression::xpress::compress_bound(len)
                    ]
                })
                .bench_local_refs(|out| nt_compression::xpress::compress(&input, out).unwrap());
        }

        #[divan::bench(args = SIZES)]
        fn rtl(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            let mut codec = RtlCodec::new(COMPRESSION_FORMAT_XPRESS);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| ())
                .bench_local_values(|()| codec.compress(&input));
        }
    }

    // -----------------------------------------------------------
    // XPRESS decompress
    // -----------------------------------------------------------

    #[divan::bench_group]
    mod xpress_decompress {
        use super::{BytesCount, COMPRESSION_FORMAT_XPRESS, RtlCodec, SIZES, alloc, mixed};

        #[divan::bench(args = SIZES)]
        fn ours(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            let mut buf = alloc::vec![
                0u8;
                nt_compression::xpress::compress_bound(len)
            ];
            let n = nt_compression::xpress::compress(&input, &mut buf).expect("pre-compress");
            buf.truncate(n);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| alloc::vec![0u8; len])
                .bench_local_refs(|out| nt_compression::xpress::decompress(&buf, out).unwrap());
        }

        #[divan::bench(args = SIZES)]
        fn rtl(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            let mut codec = RtlCodec::new(COMPRESSION_FORMAT_XPRESS);
            let compressed = codec.compress(&input);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| alloc::vec![0u8; len])
                .bench_local_refs(|out| codec.decompress(&compressed, out));
        }
    }

    // -----------------------------------------------------------
    // XPRESS Huffman compress
    // -----------------------------------------------------------

    #[divan::bench_group]
    mod xpress_huffman_compress {
        use super::{BytesCount, COMPRESSION_FORMAT_XPRESS_HUFF, RtlCodec, SIZES, alloc, mixed};

        #[divan::bench(args = SIZES)]
        fn ours(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| {
                    alloc::vec![
                        0u8;
                        nt_compression::xpress_huffman::compress_bound(len)
                    ]
                })
                .bench_local_refs(|out| {
                    nt_compression::xpress_huffman::compress(&input, out).unwrap()
                });
        }

        #[divan::bench(args = SIZES)]
        fn rtl(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            let mut codec = RtlCodec::new(COMPRESSION_FORMAT_XPRESS_HUFF);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| ())
                .bench_local_values(|()| codec.compress(&input));
        }
    }

    // -----------------------------------------------------------
    // XPRESS Huffman decompress
    // -----------------------------------------------------------

    #[divan::bench_group]
    mod xpress_huffman_decompress {
        use super::{BytesCount, COMPRESSION_FORMAT_XPRESS_HUFF, RtlCodec, SIZES, alloc, mixed};

        #[divan::bench(args = SIZES)]
        fn ours(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            let mut buf = alloc::vec![
                0u8;
                nt_compression::xpress_huffman::compress_bound(len)
            ];
            let n =
                nt_compression::xpress_huffman::compress(&input, &mut buf).expect("pre-compress");
            buf.truncate(n);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| alloc::vec![0u8; len])
                .bench_local_refs(|out| {
                    nt_compression::xpress_huffman::decompress(&buf, out).unwrap()
                });
        }

        #[divan::bench(args = SIZES)]
        fn rtl(bencher: divan::Bencher<'_, '_>, len: usize) {
            let input = mixed(len);
            let mut codec = RtlCodec::new(COMPRESSION_FORMAT_XPRESS_HUFF);
            let compressed = codec.compress(&input);
            bencher
                .counter(BytesCount::new(len))
                .with_inputs(|| alloc::vec![0u8; len])
                .bench_local_refs(|out| codec.decompress(&compressed, out));
        }
    }
}
