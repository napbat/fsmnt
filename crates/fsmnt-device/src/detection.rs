//! Staged filesystem detection over a byte source.

mod dos;
mod f2fs;
mod qnx6;

use alloc::vec::Vec;

use fsmnt_parser_core::io::{self, ErrorKind, ReadAt};
use fsmnt_parser_core::io_error_kind;
use fsmnt_parser_core::memory::try_zeroed;

use crate::reader::RangeError;
use crate::{
    BTRFS_PRIMARY_SUPERBLOCK_OFFSET, BTRFS_SUPERBLOCK_PROBE_SIZE, DetectedBootSector,
    ExtBackupSuperblock, FS_DETECT_PROBE_SIZE, is_btrfs_primary_superblock,
};

pub use f2fs::f2fs_size_from_second_superblock;

pub(crate) struct DetectionProbe {
    pub(crate) detected: DetectedBootSector,
    pub(crate) prefix: Vec<u8>,
}

/// Detect a filesystem or partition table at `offset`.
///
/// Common formats are classified from a short prefix. If that prefix is
/// unknown, the probe goes directly to Btrfs's primary superblock rather
/// than reading the intervening bytes.
///
/// # Errors
///
/// Returns an error when a required read fails, or when
/// adding the Btrfs superblock offset would overflow.
pub fn detect_boot_sector_at(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
) -> io::Result<DetectedBootSector> {
    let detected = probe_at(source, offset)?.detected;
    if detected != DetectedBootSector::Unknown {
        return Ok(detected);
    }
    Ok(detect_backup_boot_sector_at(source, offset, None)?.unwrap_or(DetectedBootSector::Unknown))
}

/// Like [`detect_boot_sector_at`], for a volume known to span exactly
/// `length` bytes from `offset` (a partition, a bounded image window).
///
/// The bound enables format-defined end-relative recovery metadata.
///
/// # Errors
///
/// Returns an error when a required read fails.
pub fn detect_boot_sector_within(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
    length: u64,
) -> io::Result<DetectedBootSector> {
    let probe = probe_at(source, offset)?;
    let detected = probe.detected;
    if let Some(recovered) =
        qnx6::detect_backup_over_primary(source, offset, length, detected, &probe.prefix)?
    {
        return Ok(recovered);
    }
    if detected != DetectedBootSector::Unknown {
        return Ok(detected);
    }
    Ok(detect_backup_near_start(source, offset, Some(length))?
        .unwrap_or(DetectedBootSector::Unknown))
}

/// Classify a volume whose primary metadata is unreadable by consulting the
/// redundant boot regions defined by supported formats. End-relative copies
/// are probed only when `length` is known.
///
/// A backup that reports a different sector size than the one it was found
/// at is a coincidence and is ignored. Returns `Ok(None)` when no backup
/// stands up. Drivers perform the same lookup and open the volume through
/// the copy, so a positive result here dispatches to a driver that can
/// actually read the volume.
///
/// # Errors
///
/// Returns an error when a required read fails.
pub fn detect_backup_boot_sector_at(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
    length: Option<u64>,
) -> io::Result<Option<DetectedBootSector>> {
    if let Some(length) = length
        && let Some(detected) = qnx6::detect_backup(source, offset, length)?
    {
        return Ok(Some(detected));
    }
    detect_backup_near_start(source, offset, length)
}

/// Looks for the copies that do not need the end of the volume.
fn detect_backup_near_start(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
    length: Option<u64>,
) -> io::Result<Option<DetectedBootSector>> {
    if let Some(detected) = dos::detect_backup(source, offset, length)? {
        return Ok(Some(detected));
    }
    let f2fs = f2fs_size_from_second_superblock(source, offset)?;
    Ok(f2fs.map(|_| DetectedBootSector::F2fs))
}

/// If `offset` holds an ext **backup** superblock, return the block group
/// it belongs to.
///
/// [`detect_boot_sector_at`] deliberately reports such offsets as
/// [`DetectedBootSector::Unknown`] — a backup copy is not the start of a
/// filesystem, and opening from one yields a volume with no readable files.
/// This companion probe lets a caller explain *why* an offset was rejected
/// ("backup superblock of group N; the filesystem starts earlier") instead
/// of a bare "no filesystem". Returns `None` for a primary superblock and
/// for non-ext data.
///
/// # Errors
///
/// Returns an error when the read at `offset` fails.
pub fn ext_backup_superblock_at(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
) -> io::Result<Option<u16>> {
    Ok(ext_backup_superblock_info_at(source, offset)?.map(|info| info.group))
}

/// Like [`ext_backup_superblock_at`], but also reports the geometry the
/// copy records, so the caller can compute where the filesystem starts
/// with [`ExtBackupSuperblock::filesystem_start`].
///
/// # Errors
///
/// Returns an error when the read at `offset` fails.
pub fn ext_backup_superblock_info_at(
    source: &(impl ReadAt + ?Sized),
    offset: u64,
) -> io::Result<Option<ExtBackupSuperblock>> {
    let prefix = prefix_at(source, offset, FS_DETECT_PROBE_SIZE)?;
    Ok(fsmnt_parser_core::ext_backup_superblock_info(&prefix))
}

pub(crate) fn probe_at(source: &(impl ReadAt + ?Sized), offset: u64) -> io::Result<DetectionProbe> {
    let prefix = prefix_at(source, offset, FS_DETECT_PROBE_SIZE)?;
    let mut detected = DetectedBootSector::from_bytes(&prefix);

    if detected == DetectedBootSector::Unknown {
        let superblock_offset = add(offset, BTRFS_PRIMARY_SUPERBLOCK_OFFSET)?;
        let superblock = prefix_at(source, superblock_offset, BTRFS_SUPERBLOCK_PROBE_SIZE)?;
        if is_btrfs_primary_superblock(&superblock) {
            detected = DetectedBootSector::Btrfs;
        }
    }

    Ok(DetectionProbe { detected, prefix })
}

fn add(base: u64, relative: u64) -> Result<u64, RangeError> {
    base.checked_add(relative).ok_or(RangeError::Overflow)
}

/// Reads up to `length` bytes at `offset`. At the end of the source, the result
/// is shorter.
fn prefix_at(source: &(impl ReadAt + ?Sized), offset: u64, length: usize) -> io::Result<Vec<u8>> {
    let mut buffer = try_zeroed(length)?;
    let mut filled = 0;
    while filled < buffer.len() {
        match source.read_at(add(offset, filled as u64)?, &mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if io_error_kind(&error) == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    buffer.truncate(filled);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::BTRFS_SUPERBLOCK_MAGIC;

    fn btrfs_image() -> Vec<u8> {
        let offset = usize::try_from(BTRFS_PRIMARY_SUPERBLOCK_OFFSET).expect("offset fits usize");
        let mut image = vec![0_u8; offset + BTRFS_SUPERBLOCK_PROBE_SIZE];
        let superblock = &mut image[offset..];
        superblock[0x30..0x38].copy_from_slice(&BTRFS_PRIMARY_SUPERBLOCK_OFFSET.to_le_bytes());
        superblock[0x40..0x48].copy_from_slice(&BTRFS_SUPERBLOCK_MAGIC);
        superblock[0x70..0x78].copy_from_slice(&1_073_741_824u64.to_le_bytes());
        superblock[0x78..0x80].copy_from_slice(&16_777_216u64.to_le_bytes());
        superblock[0x88..0x90].copy_from_slice(&1u64.to_le_bytes());
        superblock[0x90..0x94].copy_from_slice(&4096u32.to_le_bytes());
        superblock[0x94..0x98].copy_from_slice(&16_384u32.to_le_bytes());
        image
    }

    #[test]
    fn staged_probe_detects_btrfs() {
        let source = btrfs_image();

        assert_eq!(
            detect_boot_sector_at(&source, 0).expect("detect"),
            DetectedBootSector::Btrfs
        );
    }

    #[test]
    fn known_prefix_does_not_require_btrfs_region() {
        let mut fat = vec![0_u8; 512];
        fat[0x0b..0x0d].copy_from_slice(&512u16.to_le_bytes());
        fat[0x0d] = 1;
        fat[0x0e..0x10].copy_from_slice(&1u16.to_le_bytes());
        fat[0x10] = 2;
        fat[0x11..0x13].copy_from_slice(&224u16.to_le_bytes());
        fat[0x13..0x15].copy_from_slice(&2880u16.to_le_bytes());
        fat[0x16..0x18].copy_from_slice(&9u16.to_le_bytes());
        fat[510] = 0x55;
        fat[511] = 0xaa;
        let source = fat;

        assert_eq!(
            detect_boot_sector_at(&source, 0).expect("detect"),
            DetectedBootSector::Fat12
        );
    }
}
