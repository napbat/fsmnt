//! Shared test `BitWriter` for building synthetic compressed bitstreams.

use alloc::vec::Vec;

/// Bitstream encoder: accumulates bits MSB-first and flushes as 16-bit LE words.
pub struct BitWriter {
    data: Vec<u8>,
    accum: u32,
    accum_bits: u32,
}

impl BitWriter {
    pub fn new() -> Self {
        Self {
            data: Vec::new(),
            accum: 0,
            accum_bits: 0,
        }
    }

    pub fn write_bits(&mut self, value: u32, count: u32) {
        self.accum = (self.accum << count) | (value & ((1 << count) - 1));
        self.accum_bits += count;
        while self.accum_bits >= 16 {
            self.accum_bits -= 16;
            let word = u16::try_from(self.accum >> self.accum_bits)
                .expect("the test writer flushes one 16-bit word at a time");
            let le = word.to_le_bytes();
            self.data.push(le[0]);
            self.data.push(le[1]);
            self.accum &= (1u32 << self.accum_bits) - 1;
        }
    }

    /// Flush remaining bits, padding with zeros to fill a 16-bit word.
    pub fn flush(&mut self) {
        if self.accum_bits > 0 {
            let word = u16::try_from(self.accum << (16 - self.accum_bits))
                .expect("the final test-writer accumulator contains at most 16 bits");
            let le = word.to_le_bytes();
            self.data.push(le[0]);
            self.data.push(le[1]);
            self.accum = 0;
            self.accum_bits = 0;
        }
    }

    /// Write raw bytes directly (bypasses bitstream encoding).
    #[cfg(feature = "lzxd")]
    pub fn write_raw_bytes(&mut self, bytes: &[u8]) {
        self.data.extend_from_slice(bytes);
    }

    /// Return a reference to the accumulated data.
    #[cfg(feature = "lzxd")]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Consume the writer and return the accumulated data.
    #[cfg(any(feature = "lzx", feature = "lzxd", feature = "lzx-cab"))]
    pub fn into_data(mut self) -> Vec<u8> {
        self.flush();
        self.data
    }

    /// Flush remaining bits and append `padding_words` trailing zero words.
    #[cfg(any(feature = "xpress-huffman", feature = "lzx"))]
    pub fn finish(mut self, padding_words: usize) -> Vec<u8> {
        self.flush();
        for _ in 0..padding_words {
            self.data.extend_from_slice(&[0, 0]);
        }
        self.data
    }
}

/// Write 4-symbol pretree: sym 0→00, 16→01, 17→10, 18→11.
#[cfg(any(feature = "lzxd", feature = "lzx-cab"))]
pub fn write_pretree_4sym(w: &mut BitWriter) {
    let mut lens = [0u8; 20];
    lens[0] = 2;
    lens[16] = 2;
    lens[17] = 2;
    lens[18] = 2;
    for &pl in &lens {
        w.write_bits(u32::from(pl), 4);
    }
}

/// Write 3-symbol pretree: sym 0→0, 17→10, 18→11.
#[cfg(any(feature = "lzxd", feature = "lzx-cab"))]
pub fn write_pretree_3sym(w: &mut BitWriter) {
    let mut lens = [0u8; 20];
    lens[0] = 1;
    lens[17] = 2;
    lens[18] = 2;
    for &pl in &lens {
        w.write_bits(u32::from(pl), 4);
    }
}

/// Encode a run of `count` zeros. Pretree: 0→00, 17→10, 18→11.
#[cfg(any(feature = "lzxd", feature = "lzx-cab"))]
pub fn encode_zero_run_4sym(w: &mut BitWriter, mut count: usize) {
    while count >= 20 {
        let run = count.min(51);
        w.write_bits(0b11, 2);
        w.write_bits(
            u32::try_from(run - 20).expect("the synthetic long run uses five bits"),
            5,
        );
        count -= run;
    }
    if count >= 4 {
        w.write_bits(0b10, 2);
        w.write_bits(
            u32::try_from(count - 4).expect("the synthetic short run uses four bits"),
            4,
        );
        count = 0;
    }
    for _ in 0..count {
        w.write_bits(0b00, 2);
    }
}

/// Encode zeros with 3-symbol pretree (0→0, 17→10, 18→11).
#[cfg(any(feature = "lzxd", feature = "lzx-cab"))]
pub fn encode_zero_run_3sym(w: &mut BitWriter, mut count: usize) {
    while count >= 20 {
        let run = count.min(51);
        w.write_bits(0b11, 2);
        w.write_bits(
            u32::try_from(run - 20).expect("the synthetic long run uses five bits"),
            5,
        );
        count -= run;
    }
    if count >= 4 {
        w.write_bits(0b10, 2);
        w.write_bits(
            u32::try_from(count - 4).expect("the synthetic short run uses four bits"),
            4,
        );
        count = 0;
    }
    for _ in 0..count {
        w.write_bits(0, 1);
    }
}
