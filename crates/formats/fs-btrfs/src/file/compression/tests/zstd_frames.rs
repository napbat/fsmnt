//! Zstd frames, compared with the C library.

use std::io::Read as _;

use super::*;

#[test]
fn zstd_decoder_stops_before_sector_padding_and_reuses_output() {
    let source = alloc::vec![0x5a_u8; 128 * 1024];
    let mut encoded = ::zstd::stream::encode_all(source.as_slice(), 3).expect("compress");
    encoded.resize(encoded.len().next_multiple_of(4096), 0);
    let mut decoded = Vec::with_capacity(source.len());
    let allocation = decoded.as_ptr();

    decompress_into(
        0,
        &encoded,
        Compression::Zstd,
        u64::try_from(source.len()).expect("source length"),
        4096,
        &mut DecodeScratch::default(),
        &mut decoded,
    )
    .expect("decode padded extent");

    assert_eq!(decoded, source);
    assert_eq!(decoded.as_ptr(), allocation);
}

#[test]
fn zstd_rejects_a_wrong_frame_checksum() {
    let source = sample(SECTOR_SIZE);
    let mut encoded = encode_zstd(&source, true);
    decode(&encoded, Compression::Zstd, source.len()).expect("the checksum matches");

    *encoded.last_mut().expect("a checksum") ^= 1;
    let result = decode(&encoded, Compression::Zstd, source.len());
    assert!(matches!(
        result,
        Err(BtrfsError::DecompressionFailed { .. })
    ));
}

#[test]
fn zstd_rejects_a_window_above_the_limit() {
    // Magic number, no frame flags, and the window descriptor: the exponent
    // over 1 KiB is in the high five bits. Then one RLE block of one byte.
    let frame = |exponent: u8| {
        [
            0x28,
            0xb5,
            0x2f,
            0xfd,
            0x00,
            exponent << 3,
            0x0b,
            0x00,
            0x00,
            0x5a,
        ]
    };
    assert_eq!(
        decode(&frame(13), Compression::Zstd, 1).expect("8 MiB"),
        [0x5a]
    );
    for exponent in [14, 31] {
        let result = decode(&frame(exponent), Compression::Zstd, 1);
        assert!(
            matches!(result, Err(BtrfsError::DecompressionFailed { .. })),
            "window exponent {exponent}"
        );
    }
}

/// Decodes the start of the first frame with the C library.
fn decode_in_c(data: &[u8], output_length: usize) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    ::zstd::stream::read::Decoder::new(data)
        .ok()?
        .single_frame()
        .take(output_length as u64)
        .read_to_end(&mut output)
        .ok()?;
    (output.len() == output_length).then_some(output)
}

#[test]
fn every_level_of_the_c_library_decodes() {
    let source = sample(EXTENT_LENGTH);
    for level in (-5..=19).step_by(2) {
        let mut encoder = ::zstd::stream::write::Encoder::new(Vec::new(), level).expect("encoder");
        encoder.window_log(17).expect("window");
        encoder.write_all(&source).expect("compress");
        let frame = encoder.finish().expect("end the frame");
        let decoded = decode(&frame, Compression::Zstd, source.len()).expect("decode");
        assert!(decoded == source, "level {level}");
    }
}

#[test]
fn a_mutated_frame_gives_the_output_of_the_c_library_or_an_error() {
    let source = sample(3 * SECTOR_SIZE);
    let frame = encode_zstd(&source, false);
    // A fixed xorshift sequence, so each run has the same frames.
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |limit: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % limit as u64).expect("the limit is a usize")
    };
    let mut accepted = 0;
    for round in 0..3000 {
        let mut mutated = frame.clone();
        // Half of the changes go to the headers and the tables.
        let span = if round % 2 == 0 { 64 } else { mutated.len() };
        for _ in 0..=random(3) {
            let value = u8::try_from(random(255) + 1).expect("at most 255");
            mutated[random(span)] ^= value;
        }
        if let Ok(decoded) = decode(&mutated, Compression::Zstd, source.len()) {
            accepted += 1;
            let expected = decode_in_c(&mutated, source.len());
            assert!(expected.as_ref() == Some(&decoded), "round {round}");
        }
    }
    assert!(accepted > 0, "no mutated frame reaches the comparison");
}
