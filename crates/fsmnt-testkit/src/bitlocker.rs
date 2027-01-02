//! Encrypts a volume as `BitLocker` does.

use aes::Aes128;
use aes::cipher::KeyInit;
use ccm::aead::AeadInPlace;
use ccm::consts::{U12, U16};
use fsmnt_parser_core::boot_sector::BITLOCKER_IDENTIFIER;
use xts_mode::Xts128;

const SECTOR: usize = 512;
/// The distance between the metadata blocks.
const METADATA_STEP: usize = 64 * 1024;
/// The sectors at the start of the volume that are in the backup area, because the
/// header of `BitLocker` is in their place.
const MOVED_SECTORS: usize = 16;
/// AES-128-XTS.
const METHOD: u16 = 0x8004;

const CLEAR_KEY: [u8; 32] = [0x11; 32];
const MASTER_KEY: [u8; 32] = [0x22; 32];
/// The two keys of XTS. They must not be equal.
const VOLUME_KEYS: [[u8; 16]; 2] = [[0x33; 16], [0x44; 16]];

// The types of a datum, and of its value.
const PROPERTY: u16 = 0;
const VOLUME_MASTER_KEY: u16 = 2;
const FULL_VOLUME_KEY: u16 = 3;
const VALUE_KEY: u16 = 1;
const VALUE_AES_CCM: u16 = 5;
const VALUE_MASTER_KEY: u16 = 8;

/// Encrypts `volume` with AES-128-XTS. The key is on the volume, as Windows leaves it
/// when a user suspends the protection.
///
/// The metadata is after the end of the volume, so each byte of `volume` stays visible.
///
/// # Panics
///
/// Panics if the length of `volume` is not a multiple of 512.
#[must_use]
pub fn encrypt(volume: &[u8]) -> Vec<u8> {
    let places = [0, 1, 2, 3].map(|index| volume.len() + index * METADATA_STEP);
    encrypt_around(volume, places)
}

/// Does the same with other places for the three metadata blocks and for the backup
/// area. Windows has them in files of the volume.
///
/// # Panics
///
/// Panics if the length of `volume` or a place is not a multiple of 512.
#[must_use]
pub fn encrypt_around(volume: &[u8], places: [usize; 4]) -> Vec<u8> {
    let whole = |length: &usize| length.is_multiple_of(SECTOR);
    assert!(
        whole(&volume.len()) && places.iter().all(whole),
        "a part of a sector"
    );
    let [.., backup] = places;
    let blocks = &places[..3];
    let moved = MOVED_SECTORS * SECTOR;
    let end = blocks.iter().map(|place| place + METADATA_STEP).max();
    let end = end.unwrap_or(0).max(backup + moved).max(volume.len());

    let mut image = volume.to_vec();
    image.resize(end, 0);
    image[backup..backup + moved].copy_from_slice(&volume[..moved]);
    let [data, tweak] = VOLUME_KEYS.map(|key| Aes128::new(&key.into()));
    let cipher = Xts128::new(data, tweak);
    // What is after the end of the volume is not encrypted.
    let (sectors, _) = image[..volume.len()].as_chunks_mut::<SECTOR>();
    for (number, sector) in sectors.iter_mut().enumerate() {
        cipher.encrypt_sector(sector, (number as u128).to_le_bytes());
    }

    let offsets: Vec<u8> = blocks
        .iter()
        .flat_map(|place| (*place as u64).to_le_bytes())
        .collect();
    image[..SECTOR].copy_from_slice(&header(volume.len(), &offsets));
    let metadata = metadata(volume.len(), backup, &offsets);
    for &place in blocks {
        image[place..place + metadata.len()].copy_from_slice(&metadata);
    }
    image
}

/// Returns the first sector of the volume.
fn header(length: usize, offsets: &[u8]) -> [u8; SECTOR] {
    let mut sector = [0; SECTOR];
    sector[..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    sector[3..11].copy_from_slice(b"-FVE-FS-");
    sector[11..13].copy_from_slice(&512_u16.to_le_bytes());
    sector[13] = 8; // sectors of a cluster
    sector[0x28..0x30].copy_from_slice(&((length / SECTOR) as u64).to_le_bytes());
    sector[0xA0..0xB0].copy_from_slice(&BITLOCKER_IDENTIFIER);
    sector[0xB0..0xC8].copy_from_slice(offsets);
    sector[510..].copy_from_slice(&[0x55, 0xAA]);
    sector
}

/// Returns a metadata block with its checksum.
fn metadata(encrypted: usize, backup: usize, offsets: &[u8]) -> Vec<u8> {
    let mut protector = vec![0; 28];
    protector[..16].fill(0x55); // the identifier; the kind is 0, a clear key
    protector.extend(datum(PROPERTY, VALUE_KEY, &key_value(&CLEAR_KEY)));
    protector.extend(wrapped(PROPERTY, &CLEAR_KEY, &MASTER_KEY));
    let entries = [
        datum(VOLUME_MASTER_KEY, VALUE_MASTER_KEY, &protector),
        wrapped(FULL_VOLUME_KEY, &MASTER_KEY, &VOLUME_KEYS.concat()),
    ]
    .concat();

    let set_size = double_word(48 + entries.len());
    let mut block = Vec::new();
    block.extend(b"-FVE-FS-");
    block.extend([0; 2]); // the size, below
    block.extend(2_u16.to_le_bytes()); // the version
    block.extend([4, 0, 4, 0]); // the current and the next state: encrypted
    block.extend((encrypted as u64).to_le_bytes());
    block.extend([0; 4]);
    block.extend(double_word(MOVED_SECTORS));
    block.extend(offsets);
    block.extend((backup as u64).to_le_bytes());

    block.extend(set_size);
    block.extend(1_u32.to_le_bytes()); // the version
    block.extend(48_u32.to_le_bytes());
    block.extend(set_size);
    block.extend([0x66; 16]); // the identifier of the volume
    block.extend(1_u32.to_le_bytes()); // the next counter of the nonces
    block.extend(METHOD.to_le_bytes());
    block.extend([0; 2]);
    block.extend([0; 8]); // the time
    block.extend(entries);

    block.resize(block.len().next_multiple_of(16), 0);
    let size = word(block.len() / 16);
    block[8..10].copy_from_slice(&size);
    let checksum = crc32fast::hash(&block);
    block.extend([8, 0, 2, 0]); // the size and the version of the validation
    block.extend(checksum.to_le_bytes());
    block
}

/// Returns a datum with `key`, encrypted with `wrapping_key`.
fn wrapped(entry: u16, wrapping_key: &[u8; 32], key: &[u8]) -> Vec<u8> {
    let nonce = [0x77; 12];
    let key = key_value(key);
    let mut bytes = datum(0, VALUE_KEY, &key);
    let tag = ccm::Ccm::<aes::Aes256, U16, U12>::new(wrapping_key.into())
        .encrypt_in_place_detached(&nonce.into(), &[], &mut bytes)
        .expect("a short message");
    let value = [nonce.as_slice(), tag.as_slice(), &bytes].concat();
    datum(entry, VALUE_AES_CCM, &value)
}

/// Returns the value of a key datum: the method, a gap of two bytes, and the key.
fn key_value(key: &[u8]) -> Vec<u8> {
    [&METHOD.to_le_bytes(), [0; 2].as_slice(), key].concat()
}

fn datum(entry: u16, kind: u16, value: &[u8]) -> Vec<u8> {
    let mut datum = word(8 + value.len()).to_vec();
    datum.extend(entry.to_le_bytes());
    datum.extend(kind.to_le_bytes());
    datum.extend([1, 0]); // the version
    datum.extend(value);
    datum
}

fn word(value: usize) -> [u8; 2] {
    u16::try_from(value).expect("a small value").to_le_bytes()
}

fn double_word(value: usize) -> [u8; 4] {
    u32::try_from(value).expect("a small value").to_le_bytes()
}
