//! The Elephant diffuser of Windows 7.

use fsmnt_parser_core::bytes::le_u32;

/// Elephant diffuser rotation constants (verified against dislocker `diffuser.c`).
const RA: [u32; 4] = [9, 0, 13, 0];
const RB: [u32; 4] = [0, 10, 0, 25];

fn write_u32_le(data: &mut [u8], offset: usize, value: u32) {
    let b = value.to_le_bytes();
    data[offset] = b[0];
    data[offset + 1] = b[1];
    data[offset + 2] = b[2];
    data[offset + 3] = b[3];
}

/// Diffuser A decrypt: forward iteration, addition, 5 cycles.
///
/// References `(i-2)` and `(i-5)` neighbors with position-dependent rotation.
pub(super) fn a_decrypt(data: &mut [u8]) {
    let n = data.len() / 4;
    for _ in 0..5 {
        for i in 0..n {
            let a = le_u32(data, ((i + n - 2) % n) * 4);
            let b = le_u32(data, ((i + n - 5) % n) * 4);
            let cur = le_u32(data, i * 4);
            write_u32_le(data, i * 4, cur.wrapping_add(a ^ b.rotate_left(RA[i % 4])));
        }
    }
}

/// Diffuser A encrypt: reverse iteration, subtraction, 5 cycles.
pub(super) fn a_encrypt(data: &mut [u8]) {
    let n = data.len() / 4;
    for _ in 0..5 {
        for i in (0..n).rev() {
            let a = le_u32(data, ((i + n - 2) % n) * 4);
            let b = le_u32(data, ((i + n - 5) % n) * 4);
            let cur = le_u32(data, i * 4);
            write_u32_le(data, i * 4, cur.wrapping_sub(a ^ b.rotate_left(RA[i % 4])));
        }
    }
}

/// Diffuser B decrypt: forward iteration, addition, 3 cycles.
///
/// References `(i+2)` and `(i+5)` neighbors with position-dependent rotation.
pub(super) fn b_decrypt(data: &mut [u8]) {
    let n = data.len() / 4;
    for _ in 0..3 {
        for i in 0..n {
            let a = le_u32(data, ((i + 2) % n) * 4);
            let b = le_u32(data, ((i + 5) % n) * 4);
            let cur = le_u32(data, i * 4);
            write_u32_le(data, i * 4, cur.wrapping_add(a ^ b.rotate_left(RB[i % 4])));
        }
    }
}

/// Diffuser B encrypt: reverse iteration, subtraction, 3 cycles.
pub(super) fn b_encrypt(data: &mut [u8]) {
    let n = data.len() / 4;
    for _ in 0..3 {
        for i in (0..n).rev() {
            let a = le_u32(data, ((i + 2) % n) * 4);
            let b = le_u32(data, ((i + 5) % n) * 4);
            let cur = le_u32(data, i * 4);
            write_u32_le(data, i * 4, cur.wrapping_sub(a ^ b.rotate_left(RB[i % 4])));
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn diffuser_a_round_trip() {
        let mut data = vec![0xABu8; 512];
        let original = data.clone();
        a_decrypt(&mut data);
        assert_ne!(data, original);
        a_encrypt(&mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn diffuser_b_round_trip() {
        let mut data = vec![0xCDu8; 512];
        let original = data.clone();
        b_decrypt(&mut data);
        assert_ne!(data, original);
        b_encrypt(&mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn full_diffuser_round_trip() {
        // Full decrypt pipeline (without AES-CBC): B decrypt → A decrypt
        // Full encrypt pipeline (without AES-CBC): A encrypt → B encrypt
        let mut data = vec![0xEFu8; 512];
        let original = data.clone();

        // "Decrypt"
        b_decrypt(&mut data);
        a_decrypt(&mut data);
        assert_ne!(data, original);

        // "Encrypt" (reverse order)
        a_encrypt(&mut data);
        b_encrypt(&mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn diffuser_deterministic() {
        let mut d1 = vec![0x42u8; 512];
        let mut d2 = vec![0x42u8; 512];
        a_decrypt(&mut d1);
        a_decrypt(&mut d2);
        assert_eq!(d1, d2);
    }

    #[test]
    fn different_input_different_output() {
        let mut d1 = vec![0x42u8; 512];
        let mut d2 = vec![0x43u8; 512];
        a_decrypt(&mut d1);
        a_decrypt(&mut d2);
        assert_ne!(d1, d2);
    }
}
