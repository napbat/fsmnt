use alloc::format;

use super::*;
use crate::io::Cursor;

fn make_volume_header_bytes(offsets: [u64; 3]) -> [u8; 512] {
    let mut buf = [0u8; 512];
    buf[0] = 0xEB;
    buf[1] = 0x58;
    buf[2] = 0x90;
    buf[3..11].copy_from_slice(b"-FVE-FS-");
    buf[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    buf[0x0D] = 8;
    buf[0x28..0x30].copy_from_slice(&2_097_152u64.to_le_bytes());
    buf[0xB0..0xB8].copy_from_slice(&offsets[0].to_le_bytes());
    buf[0xB8..0xC0].copy_from_slice(&offsets[1].to_le_bytes());
    buf[0xC0..0xC8].copy_from_slice(&offsets[2].to_le_bytes());
    buf[510] = 0x55;
    buf[511] = 0xAA;
    buf
}

fn make_fve_block_bytes(version: u32, encryption_method: u32) -> Vec<u8> {
    let metadata_size: u32 = 128;
    let total_block_size = 64
        + usize::try_from(metadata_size)
            .expect("the test metadata size fits in the host address space");
    // Buffer = block + 8-byte validations structure
    let mut buf = vec![0u8; total_block_size + 8];
    buf[0..8].copy_from_slice(b"-FVE-FS-");
    // Block header size field at offset 8 (V2: total_block_size >> 4)
    let size_field = u16::try_from(total_block_size >> 4)
        .expect("the test block's 16-byte unit count fits in u16");
    buf[0x08..0x0A].copy_from_slice(&size_field.to_le_bytes());
    buf[0x0A..0x0C].copy_from_slice(&2u16.to_le_bytes());
    buf[0x10..0x18].copy_from_slice(&1_048_576u64.to_le_bytes());
    buf[64..68].copy_from_slice(&metadata_size.to_le_bytes());
    buf[68..72].copy_from_slice(&version.to_le_bytes());
    buf[72..76].copy_from_slice(&48u32.to_le_bytes());
    buf[76..80].copy_from_slice(&metadata_size.to_le_bytes());
    buf[100..104].copy_from_slice(&encryption_method.to_le_bytes());
    // CRC over entire block, stored at total_block_size + 4
    let crc = crc32fast::hash(&buf[..total_block_size]);
    let crc_offset = total_block_size + 4;
    buf[crc_offset..crc_offset + 4].copy_from_slice(&crc.to_le_bytes());
    buf
}

fn make_corrupt_block() -> Vec<u8> {
    vec![0u8; 256]
}

fn build_volume(offsets: [u64; 3], block0: &[u8], block1: &[u8], block2: &[u8]) -> Vec<u8> {
    let max_end = offsets
        .iter()
        .enumerate()
        .map(|(i, &offset)| {
            usize::try_from(offset).expect("the test volume offset fits in usize")
                + [block0, block1, block2][i].len()
        })
        .max()
        .unwrap_or(512);
    let total = max_end.max(512);
    let mut vol = vec![0u8; total];
    let header = make_volume_header_bytes(offsets);
    vol[..512].copy_from_slice(&header);
    for (i, &offset) in offsets.iter().enumerate() {
        let block = [block0, block1, block2][i];
        let start = usize::try_from(offset).expect("the test volume offset fits in usize");
        vol[start..start + block.len()].copy_from_slice(block);
    }
    vol
}

#[test]
fn debug_output_holds_no_datum_bytes() {
    // A clear-key protector stores a key in the datums.
    let mut block = make_fve_block_bytes(1, 0x8004);
    block[112..192].fill(0xA5);
    let crc = crc32fast::hash(&block[..192]);
    block[196..200].copy_from_slice(&crc.to_le_bytes());
    let image = build_volume([0x1000, 0x2000, 0x3000], &block, &block, &block);

    let header = VolumeHeader::from_bytes(&image[..512]).unwrap();
    let (block, _) = validate_all_blocks(&image, &header).unwrap();
    assert_eq!(block.datum_data(), [0xA5; 80]);
    let volume = BitLockerVolume::open(Cursor::new(image)).unwrap();
    for output in [format!("{block:?}"), format!("{volume:?}")] {
        assert!(!output.contains("165"), "{output}");
    }
}

#[test]
fn selects_valid_block_when_others_corrupt() {
    let b0 = make_corrupt_block();
    let b1 = make_fve_block_bytes(1, 0x8004);
    let b2 = make_corrupt_block();
    let offsets = [0x1000, 0x2000, 0x3000];
    let vol = build_volume(offsets, &b0, &b1, &b2);
    let vh = VolumeHeader::from_bytes(&vol[..512]).unwrap();
    let (block, diag) = validate_all_blocks(&vol, &vh).unwrap();
    assert_eq!(diag.selected_block(), 1);
    assert_eq!(block.encryption_method_raw(), 0x8004);
    assert!(matches!(diag.block_statuses()[0], BlockStatus::Invalid(_)));
    assert!(matches!(diag.block_statuses()[1], BlockStatus::Valid));
    assert!(matches!(diag.block_statuses()[2], BlockStatus::Invalid(_)));
}

#[test]
fn selects_highest_version_when_multiple_valid() {
    let b0 = make_fve_block_bytes(1, 0x8004);
    let b1 = make_fve_block_bytes(2, 0x8004);
    let b2 = make_fve_block_bytes(1, 0x8004);
    let offsets = [0x1000, 0x2000, 0x3000];
    let vol = build_volume(offsets, &b0, &b1, &b2);
    let vh = VolumeHeader::from_bytes(&vol[..512]).unwrap();
    let (_, diag) = validate_all_blocks(&vol, &vh).unwrap();
    assert_eq!(diag.selected_block(), 1);
}

#[test]
fn reports_all_corrupt_when_none_valid() {
    let b0 = make_corrupt_block();
    let b1 = make_corrupt_block();
    let b2 = make_corrupt_block();
    let offsets = [0x1000, 0x2000, 0x3000];
    let vol = build_volume(offsets, &b0, &b1, &b2);
    let vh = VolumeHeader::from_bytes(&vol[..512]).unwrap();
    let err = validate_all_blocks(&vol, &vh).unwrap_err();
    assert!(matches!(
        err,
        BitLockerError::AllMetadataBlocksCorrupt { .. }
    ));
}

#[test]
fn diagnostics_reports_disagreement() {
    let b0 = make_fve_block_bytes(1, 0x8004);
    let b1 = make_fve_block_bytes(1, 0x8005); // Different encryption method
    let b2 = make_corrupt_block();
    let offsets = [0x1000, 0x2000, 0x3000];
    let vol = build_volume(offsets, &b0, &b1, &b2);
    let vh = VolumeHeader::from_bytes(&vol[..512]).unwrap();
    let (_, diag) = validate_all_blocks(&vol, &vh).unwrap();
    assert!(diag.has_disagreements());
}

#[test]
fn diagnostics_reports_per_block_status() {
    let b0 = make_fve_block_bytes(1, 0x8004);
    let b1 = make_corrupt_block();
    let b2 = make_fve_block_bytes(1, 0x8004);
    let offsets = [0x1000, 0x2000, 0x3000];
    let vol = build_volume(offsets, &b0, &b1, &b2);
    let vh = VolumeHeader::from_bytes(&vol[..512]).unwrap();
    let (_, diag) = validate_all_blocks(&vol, &vh).unwrap();
    assert_eq!(diag.block_statuses().len(), 3);
    assert!(matches!(diag.block_statuses()[0], BlockStatus::Valid));
    assert!(matches!(diag.block_statuses()[1], BlockStatus::Invalid(_)));
    assert!(matches!(diag.block_statuses()[2], BlockStatus::Valid));
    assert!(!diag.has_disagreements());
}

// --- Test helper for FVE blocks with VMK datums ---

fn make_vmk_datum_bytes(protection_type: u16) -> Vec<u8> {
    let total_size: u16 = 36; // header(8) + guid(16) + time(8) + unk(2) + prot(2)
    let mut buf = vec![0u8; usize::from(total_size)];
    buf[0..2].copy_from_slice(&total_size.to_le_bytes());
    buf[2..4].copy_from_slice(&ENTRY_TYPE_VMK.to_le_bytes());
    buf[4..6].copy_from_slice(&VALUE_TYPE_VMK.to_le_bytes());
    buf[8..24].copy_from_slice(&[0xCC; 16]); // GUID
    buf[34..36].copy_from_slice(&protection_type.to_le_bytes());
    buf
}

fn make_fve_block_with_vmk(encryption_method: u32, protection_type: u16) -> Vec<u8> {
    let vmk = make_vmk_datum_bytes(protection_type);
    let metadata_size =
        48 + u32::try_from(vmk.len()).expect("the test VMK datum length fits in u32");
    // Round up to 16-byte alignment (V2 size field loses low 4 bits)
    let total_block_size = ((64
        + usize::try_from(metadata_size)
            .expect("the test metadata size fits in the host address space"))
        + 15)
        & !15;
    // Buffer = block + 8-byte validations structure
    let mut buf = vec![0u8; total_block_size + 8];
    buf[0..8].copy_from_slice(b"-FVE-FS-");
    // Block header size field at offset 8 (V2: total_block_size >> 4)
    let size_field = u16::try_from(total_block_size >> 4)
        .expect("the test block's 16-byte unit count fits in u16");
    buf[0x08..0x0A].copy_from_slice(&size_field.to_le_bytes());
    buf[0x0A..0x0C].copy_from_slice(&2u16.to_le_bytes());
    buf[0x10..0x18].copy_from_slice(&1_048_576u64.to_le_bytes());
    buf[64..68].copy_from_slice(&metadata_size.to_le_bytes());
    buf[68..72].copy_from_slice(&1u32.to_le_bytes()); // version
    buf[72..76].copy_from_slice(&48u32.to_le_bytes()); // header size
    buf[76..80].copy_from_slice(&metadata_size.to_le_bytes());
    buf[100..104].copy_from_slice(&encryption_method.to_le_bytes());
    // Place VMK datum after metadata header (offset 112 = 64+48)
    buf[112..112 + vmk.len()].copy_from_slice(&vmk);
    // CRC over entire block, stored at total_block_size + 4
    let crc = crc32fast::hash(&buf[..total_block_size]);
    let crc_offset = total_block_size + 4;
    buf[crc_offset..crc_offset + 4].copy_from_slice(&crc.to_le_bytes());
    buf
}

#[test]
fn open_parses_metadata() {
    let b = make_fve_block_with_vmk(0x8004, 0x0800);
    let offsets = [0x1000, 0x2000, 0x3000];
    let vol = build_volume(offsets, &b, &b, &b);
    let bv = BitLockerVolume::open(Cursor::new(vol)).unwrap();
    let meta = bv.metadata();
    assert_eq!(meta.encryption_method(), EncryptionMethod::Aes128Xts);
    assert_eq!(meta.bytes_per_sector(), 512);
    assert_eq!(meta.total_sectors(), 2_097_152);
    assert_eq!(meta.encrypted_volume_size(), 1_048_576);
    assert_eq!(meta.bitlocker_version(), 2);
}

#[test]
fn open_exposes_protectors() {
    let b = make_fve_block_with_vmk(0x8004, 0x0800);
    let offsets = [0x1000, 0x2000, 0x3000];
    let vol = build_volume(offsets, &b, &b, &b);
    let bv = BitLockerVolume::open(Cursor::new(vol)).unwrap();
    let protectors = bv.metadata().key_protectors();
    assert_eq!(protectors.len(), 1);
    assert_eq!(
        protectors[0].protector_type(),
        ProtectorType::RecoveryPassword
    );
    assert_eq!(protectors[0].guid(), &[0xCC; 16]);
}

#[test]
fn open_exposes_diagnostics() {
    let b = make_fve_block_with_vmk(0x8004, 0x0800);
    let offsets = [0x1000, 0x2000, 0x3000];
    let vol = build_volume(offsets, &b, &b, &b);
    let bv = BitLockerVolume::open(Cursor::new(vol)).unwrap();
    // All three blocks are identical; max_by_key returns the last match
    assert!(bv.metadata().metadata_diagnostics().selected_block() < 3);
}

#[test]
fn open_rejects_non_bitlocker() {
    let b = make_fve_block_with_vmk(0x8004, 0x0800);
    let offsets = [0x1000, 0x2000, 0x3000];
    let mut vol = build_volume(offsets, &b, &b, &b);
    vol[3..11].copy_from_slice(b"NTFS    ");
    let err = BitLockerVolume::open(Cursor::new(vol)).unwrap_err();
    assert!(matches!(err, BitLockerError::InvalidMetadata { .. }));
}

#[test]
fn open_rejects_a_volume_size_that_overflows() {
    let block = make_fve_block_bytes(1, 0x8004);
    let mut vol = build_volume([0x1000, 0x2000, 0x3000], &block, &block, &block);
    vol[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        BitLockerVolume::open(Cursor::new(vol)),
        Err(BitLockerError::SectorLayoutError { .. })
    ));
}

#[test]
fn open_rejects_a_boot_sector_backup_area_that_overflows() {
    let mut block = make_fve_block_bytes(1, 0x8004);
    block[0x1C..0x20].copy_from_slice(&16_u32.to_le_bytes());
    block[0x38..0x40].copy_from_slice(&(u64::MAX - 512).to_le_bytes());
    let end = block.len() - 8;
    let crc = crc32fast::hash(&block[..end]);
    block[end + 4..].copy_from_slice(&crc.to_le_bytes());
    let vol = build_volume([0x1000, 0x2000, 0x3000], &block, &block, &block);
    assert!(matches!(
        BitLockerVolume::open(Cursor::new(vol)),
        Err(BitLockerError::SectorLayoutError { .. })
    ));
}

#[test]
fn open_rejects_unsupported_encryption_method() {
    let b = make_fve_block_with_vmk(0x9999, 0x0800);
    let offsets = [0x1000, 0x2000, 0x3000];
    let vol = build_volume(offsets, &b, &b, &b);
    let err = BitLockerVolume::open(Cursor::new(vol)).unwrap_err();
    assert!(matches!(
        err,
        BitLockerError::UnsupportedEncryptionMethod { .. }
    ));
}

#[test]
fn a_volume_without_memory_is_an_error() {
    let block = make_fve_block_bytes(1, 0x8004);
    let image = build_volume([0x1000, 0x2000, 0x3000], &block, &block, &block);
    fsmnt_testkit::fail_each_allocation(
        || Cursor::new(image.clone()),
        BitLockerVolume::open,
        |error| matches!(error, BitLockerError::OutOfMemory),
    );
}
