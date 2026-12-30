//! `diagnose_boot_sector`.

use super::*;

#[test]
fn test_diagnose_boot_sector_buffer_too_small() {
    let diagnosis = diagnose_boot_sector(&[0u8; 128]);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::BufferTooSmall)
    );
}

#[test]
fn test_diagnose_boot_sector_all_zeroes() {
    let diagnosis = diagnose_boot_sector(&[0u8; 512]);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::AllZeroes)
    );
}

#[test]
fn test_diagnose_boot_sector_invalid_signature() {
    let mut buffer = [0u8; 512];
    buffer[3..11].copy_from_slice(b"NTFS    ");
    let diagnosis = diagnose_boot_sector(&buffer);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::InvalidBootSignature)
    );
}

#[test]
fn test_diagnose_boot_sector_unknown_with_hints() {
    let mut buffer = [0u8; 512];
    buffer[510] = 0x55;
    buffer[511] = 0xAA;
    buffer[3..11].copy_from_slice(b"NTFS    ");
    // invalid bytes per sector keeps this from parsing as NTFS
    buffer[0x0B..0x0D].copy_from_slice(&123u16.to_le_bytes());

    let diagnosis = diagnose_boot_sector(&buffer);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::UnknownFilesystem {
            ntfs_oem_hint: true,
            exfat_hint: false,
            bitlocker_hint: false,
            mbr_layout_hint: true,
        })
    );
}

#[test]
fn test_diagnose_boot_sector_unsupported_hpfs() {
    let mut buffer = [0u8; 512];
    buffer[510] = 0x55;
    buffer[511] = 0xAA;
    buffer[3..11].copy_from_slice(b"HPFS    ");
    buffer[0x0B..0x0D].copy_from_slice(&512u16.to_le_bytes());
    buffer[0x0D] = 1;
    buffer[0x0E..0x10].copy_from_slice(&1u16.to_le_bytes());
    buffer[0x10] = 2;
    buffer[0x11..0x13].copy_from_slice(&512u16.to_le_bytes());
    buffer[0x13..0x15].copy_from_slice(&0u16.to_le_bytes());
    buffer[0x15] = 0xF8;
    buffer[0x16..0x18].copy_from_slice(&9u16.to_le_bytes());
    buffer[0x20..0x24].copy_from_slice(&32768u32.to_le_bytes());

    let diagnosis = diagnose_boot_sector(&buffer);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::UnsupportedFilesystem(
            FilesystemType::Hpfs
        ))
    );
}

#[test]
fn unknown_diagnosis_reports_exfat_zeroed_bpb_hint_when_bpb_is_all_zero() {
    // OEM "NTFS    " (so ntfs_oem_hint=true, exfat_oem_hint=false) plus
    // an all-zero BPB region. Parse fails at bytes_per_sector=0 and
    // falls through to partition-table parsing, which (no valid entries)
    // returns UnknownFilesystem — exposing the hint flags. This catches
    // both `b == 0 → b != 0` (would flip the zeroed-region check) and
    // `|| → &&` in the exfat_hint combination (would AND the two
    // exfat sub-hints, losing the zeroed-region signal).
    let mut buffer = [0u8; 512];
    buffer[510] = 0x55;
    buffer[511] = 0xAA;
    buffer[3..11].copy_from_slice(b"NTFS    ");
    // BPB region [0x0B..0x40] left all-zero on purpose.

    let diagnosis = diagnose_boot_sector(&buffer);
    assert_eq!(
        diagnosis,
        BootSectorDiagnosis::Unknown(BootSectorUnknownReason::UnknownFilesystem {
            ntfs_oem_hint: true,
            exfat_hint: true,
            bitlocker_hint: false,
            mbr_layout_hint: true,
        })
    );
}
