//! Tests of the boot sector structures and of the filesystem detection.

mod apfs_probe;
mod bitlocker;
mod btrfs_probe;
mod detection;
mod detection_types;
mod diagnosis;
mod dos_bpb;
mod exfat;
mod ext_probe;
mod ext_start_check;
mod fat;
mod fat_type;
mod header;
mod layout;
mod ntfs;
mod qnx6_probe;

use super::*;

/// Stamp the boot signature into bytes 0x1FE..0x200.
fn stamp_boot_signature(buf: &mut [u8; 512]) {
    buf[510] = 0x55;
    buf[511] = 0xAA;
}

/// Build a DOS BPB-bearing boot sector with the given parameters and OEM.
/// `total_16` is encoded in the 16-bit `total_sectors_16` slot; if zero,
/// `total_32` carries the 32-bit slot.
#[expect(clippy::too_many_arguments, reason = "mirrors the BPB layout")]
fn build_dos_boot_sector(
    oem: [u8; 8],
    bytes_per_sector: u16,
    sectors_per_cluster: u8,
    reserved_sectors: u16,
    num_fats: u8,
    root_entry_count: u16,
    total_16: u16,
    spf16: u16,
    total_32: u32,
) -> [u8; 512] {
    let mut buf = [0u8; 512];
    buf[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    buf[3..11].copy_from_slice(&oem);
    buf[0x0B..0x0D].copy_from_slice(&bytes_per_sector.to_le_bytes());
    buf[0x0D] = sectors_per_cluster;
    buf[0x0E..0x10].copy_from_slice(&reserved_sectors.to_le_bytes());
    buf[0x10] = num_fats;
    buf[0x11..0x13].copy_from_slice(&root_entry_count.to_le_bytes());
    buf[0x13..0x15].copy_from_slice(&total_16.to_le_bytes());
    buf[0x15] = 0xF8;
    buf[0x16..0x18].copy_from_slice(&spf16.to_le_bytes());
    buf[0x18..0x1A].copy_from_slice(&63u16.to_le_bytes());
    buf[0x1A..0x1C].copy_from_slice(&255u16.to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());
    buf[0x20..0x24].copy_from_slice(&total_32.to_le_bytes());
    stamp_boot_signature(&mut buf);
    buf
}
