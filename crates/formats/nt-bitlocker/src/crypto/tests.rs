use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use super::*;

const METHODS: [EncryptionMethod; 6] = [
    EncryptionMethod::Aes128CbcDiffuser,
    EncryptionMethod::Aes256CbcDiffuser,
    EncryptionMethod::Aes128Cbc,
    EncryptionMethod::Aes256Cbc,
    EncryptionMethod::Aes128Xts,
    EncryptionMethod::Aes256Xts,
];

fn bytes(hex: &str) -> Vec<u8> {
    let digit = |index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(digit).collect()
}

#[test]
fn sectors_of_windows_decrypt_and_encrypt_to_the_same_bytes() {
    let mut seen = Vec::new();
    for line in include_str!("../../testdata/sectors.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(' ').collect();
        let [name, key, number, sum, encrypted] = fields[..] else {
            panic!("{line}");
        };
        let method = METHODS
            .into_iter()
            .find(|method| format!("{method:?}") == name)
            .unwrap();
        let cipher = SectorCipher::new(method, &bytes(key)).unwrap();
        let number = number.parse().unwrap();
        let encrypted = bytes(encrypted);
        let mut sector = encrypted.clone();

        cipher.decrypt(number, &mut sector);
        assert_eq!(sector[3..11], *b"NTFS    ", "{name}");
        assert_eq!(Sha256::digest(&sector)[..], bytes(sum), "{name}");
        cipher.encrypt(number, &mut sector);
        assert!(sector == encrypted, "{name}");
        seen.push(method);
    }
    assert!(METHODS.iter().all(|method| seen.contains(method)));
}

#[test]
fn a_short_key_is_an_error() {
    for method in METHODS {
        let result = SectorCipher::new(method, &[0x42; 15]);
        assert!(matches!(
            result,
            Err(BitLockerError::SectorLayoutError { .. })
        ));
    }
}

#[test]
fn debug_output_holds_no_key() {
    for method in METHODS {
        let output: String = format!("{:?}", SectorCipher::new(method, &[0xA5; 64]));
        assert!(!output.contains("165"), "{output}");
    }
}
