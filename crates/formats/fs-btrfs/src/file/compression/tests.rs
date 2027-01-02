use std::io::Write as _;

use super::*;

const SECTOR_SIZE: usize = 4096;
const EXTENT_LENGTH: usize = 128 * 1024;
const ALGORITHMS: &[Compression] = &[
    Compression::Zlib,
    Compression::Lzo,
    #[cfg(feature = "zstd")]
    Compression::Zstd,
];

/// Text with numbers: it compresses, but not to one repeated match.
fn sample(length: usize) -> Vec<u8> {
    (0_u32..)
        .flat_map(|number| {
            alloc::format!("line {number} {:08x}\n", number.wrapping_mul(0x9e37_79b1)).into_bytes()
        })
        .take(length)
        .collect()
}

fn encode_zstd(source: &[u8], checksum: bool) -> Vec<u8> {
    let mut encoder = ::zstd::stream::write::Encoder::new(Vec::new(), 3).expect("encoder");
    // The limit of Btrfs, ZSTD_BTRFS_MAX_WINDOWLOG.
    encoder.window_log(17).expect("window");
    encoder.include_checksum(checksum).expect("checksum flag");
    encoder.write_all(source).expect("compress");
    encoder.finish().expect("end the frame")
}

/// Writes the LZO container of Btrfs: one segment for each sector, and no
/// segment header across the end of a sector.
fn encode_lzo(source: &[u8]) -> Vec<u8> {
    let mut encoded = alloc::vec![0; 4];
    for sector in source.chunks(SECTOR_SIZE) {
        let remaining = SECTOR_SIZE - encoded.len() % SECTOR_SIZE;
        if remaining < 4 {
            encoded.resize(encoded.len() + remaining, 0);
        }
        let segment = lzokay::compress::compress(sector).expect("compress");
        let length = u32::try_from(segment.len()).expect("segment length");
        encoded.extend_from_slice(&length.to_le_bytes());
        encoded.extend_from_slice(&segment);
    }
    let length = u32::try_from(encoded.len()).expect("total length");
    encoded[..4].copy_from_slice(&length.to_le_bytes());
    encoded
}

fn encode(source: &[u8], compression: Compression) -> Vec<u8> {
    match compression {
        Compression::None => source.to_vec(),
        Compression::Zlib => miniz_oxide::deflate::compress_to_vec_zlib(source, 3),
        Compression::Lzo => encode_lzo(source),
        Compression::Zstd => encode_zstd(source, false),
    }
}

fn decode(data: &[u8], compression: Compression, output_length: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    decompress_into(
        0,
        data,
        compression,
        output_length as u64,
        4096,
        &mut DecodeScratch::default(),
        &mut output,
    )?;
    assert_eq!(output.len(), output_length);
    Ok(output)
}

#[test]
fn each_algorithm_decodes_a_padded_extent() {
    for &compression in ALGORITHMS {
        for length in [
            1,
            100,
            SECTOR_SIZE,
            EXTENT_LENGTH - SECTOR_SIZE,
            EXTENT_LENGTH,
        ] {
            let source = sample(length);
            let mut encoded = encode(&source, compression);
            encoded.resize(encoded.len().next_multiple_of(SECTOR_SIZE), 0);
            let decoded = decode(&encoded, compression, length).expect("decode");
            assert!(decoded == source, "{compression:?}, {length} byte(s)");
        }
    }
}

#[test]
fn one_scratch_decodes_extents_in_any_order() {
    let source = sample(3 * SECTOR_SIZE);
    let broken = [0xff; 64];
    let mut scratch = DecodeScratch::default();
    let mut output = Vec::new();
    for compression in ALGORITHMS.iter().chain(ALGORITHMS).copied() {
        let length = source.len() as u64;
        let result = decompress_into(
            0,
            &broken,
            compression,
            length,
            4096,
            &mut scratch,
            &mut output,
        );
        assert!(result.is_err(), "{compression:?}");

        let encoded = encode(&source, compression);
        decompress_into(
            0,
            &encoded,
            compression,
            length,
            4096,
            &mut scratch,
            &mut output,
        )
        .expect("decode after a failure");
        assert!(output == source, "{compression:?}");
    }
}

#[test]
fn content_after_the_extent_length_is_ignored() {
    let source = sample(SECTOR_SIZE);
    for &compression in ALGORITHMS {
        let encoded = encode(&source, compression);
        let decoded = decode(&encoded, compression, 1000).expect("decode the start");
        assert!(decoded == source[..1000], "{compression:?}");
    }
}

/// Linux compresses a file up to its end, but the extent has whole sectors.
#[test]
fn the_last_sector_has_zeros_after_the_stream() {
    for &compression in ALGORITHMS {
        for missing in [1, 100, SECTOR_SIZE - 1] {
            let length = 3 * SECTOR_SIZE;
            let source = sample(length - missing);
            let encoded = encode(&source, compression);
            let decoded = decode(&encoded, compression, length).expect("decode");
            assert!(decoded[..source.len()] == source, "{compression:?}");
            assert!(decoded[source.len()..].iter().all(|&byte| byte == 0));
        }
    }
}

#[test]
fn a_truncated_or_short_extent_is_an_error() {
    let source = sample(3 * SECTOR_SIZE);
    for &compression in ALGORITHMS {
        let encoded = encode(&source, compression);
        for length in (0..encoded.len()).step_by(7) {
            let result = decode(&encoded[..length], compression, source.len());
            assert!(
                matches!(result, Err(BtrfsError::DecompressionFailed { .. })),
                "{compression:?}, {length} byte(s)"
            );
        }
        // The stream must reach into the last sector.
        let result = decode(&encoded, compression, source.len() + SECTOR_SIZE);
        assert!(
            matches!(result, Err(BtrfsError::DecompressionFailed { .. })),
            "{compression:?}"
        );
    }
}

#[test]
fn a_corrupt_extent_does_not_panic() {
    let source = sample(SECTOR_SIZE);
    for &compression in ALGORITHMS {
        let encoded = encode(&source, compression);
        let mut failures = 0;
        // The headers and tables are at the start, so each byte there changes.
        for position in (0..64).chain((64..encoded.len()).step_by(11)) {
            for mask in [0x01, 0x80, 0xff] {
                let mut corrupt = encoded.clone();
                corrupt[position] ^= mask;
                match decode(&corrupt, compression, source.len()) {
                    Ok(_) => {}
                    Err(BtrfsError::DecompressionFailed { .. }) => failures += 1,
                    Err(error) => panic!("{compression:?}: {error}"),
                }
            }
        }
        assert!(failures > 0, "{compression:?}");
    }
}

#[cfg(not(feature = "zstd"))]
#[test]
fn a_zstd_extent_without_the_feature_names_it() {
    let encoded = encode(b"data", Compression::Zstd);
    let error = decode(&encoded, Compression::Zstd, 4).expect_err("no decoder");
    assert!(matches!(error, BtrfsError::ZstdDisabled));
    assert!(alloc::format!("{error}").contains("`zstd`"));
}

#[cfg(feature = "zstd")]
mod zstd_frames;
