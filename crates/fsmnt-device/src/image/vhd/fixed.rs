//! Fixed VHD files: the bytes of the disk, and then a footer.

use std::fs::File;
use std::hash::{BuildHasher as _, RandomState};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::{DiskType, FOOTER_SIZE, MAX_VIRTUAL_SIZE, SECTOR_SIZE, VhdError, load_footer};

/// The times of a VHD count from the start of the year 2000.
const EPOCH: Duration = Duration::from_hours(24 * 10_957);

/// Returns the length of the disk in a fixed VHD. Its bytes start at the start
/// of the file.
pub(in crate::image) fn disk_length(file: &mut File, file_length: u64) -> Result<u64, VhdError> {
    let footer = load_footer(file, file_length)?;
    if footer.disk_type != DiskType::Fixed {
        return Err(VhdError::NotFixed);
    }
    // The writer must not reach the footer.
    let footer_size = u64::try_from(FOOTER_SIZE).map_err(|_| VhdError::OutOfBounds)?;
    if footer.current_size > file_length.saturating_sub(footer_size) {
        return Err(VhdError::OutOfBounds);
    }
    Ok(footer.current_size)
}

/// Makes the footer for a disk of `length` bytes.
pub(in crate::image) fn new_footer(length: u64) -> Result<[u8; FOOTER_SIZE], VhdError> {
    if length == 0 || length > MAX_VIRTUAL_SIZE || !length.is_multiple_of(SECTOR_SIZE) {
        return Err(VhdError::InvalidLength(length));
    }
    let mut footer = [0; FOOTER_SIZE];
    let mut put = |offset: usize, bytes: &[u8]| {
        footer[offset..offset + bytes.len()].copy_from_slice(bytes);
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH + EPOCH)
        .unwrap_or_default();
    put(0, b"conectix");
    // This bit is always set.
    put(8, &2_u32.to_be_bytes());
    put(12, &0x0001_0000_u32.to_be_bytes());
    // A fixed disk has no other header.
    put(16, &u64::MAX.to_be_bytes());
    put(
        24,
        &u32::try_from(now.as_secs())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    put(28, b"fsmn");
    put(32, &0x0001_0000_u32.to_be_bytes());
    put(36, b"Wi2k");
    // The original size, and the current one.
    put(40, &length.to_be_bytes());
    put(48, &length.to_be_bytes());
    put(56, &geometry(length / SECTOR_SIZE));
    put(60, &2_u32.to_be_bytes());
    // The identifier only has to differ from the ones of other files.
    for (offset, half) in [(68, 0_u8), (76, 1)] {
        put(
            offset,
            &RandomState::new().hash_one((now, half)).to_be_bytes(),
        );
    }
    let sum: u32 = footer.iter().map(|byte| u32::from(*byte)).sum();
    footer[64..68].copy_from_slice(&(!sum).to_be_bytes());
    Ok(footer)
}

/// The cylinders, heads and sectors for a number of sectors, as the appendix of
/// the VHD specification calculates them.
fn geometry(sectors: u64) -> [u8; 4] {
    let sectors = sectors.min(65_535 * 16 * 255);
    let (per_track, heads) = if sectors >= 65_535 * 16 * 63 {
        (255, 16)
    } else {
        [17_u8, 31, 63]
            .into_iter()
            .map(|per_track| {
                let tracks = sectors / u64::from(per_track);
                let least = if per_track == 17 { 4 } else { 16 };
                let heads = u8::try_from(tracks.div_ceil(1024)).unwrap_or(u8::MAX);
                (per_track, heads.max(least))
            })
            .find(|(per_track, heads)| {
                let tracks = sectors / u64::from(*per_track);
                *heads <= 16 && tracks < u64::from(*heads) * 1024
            })
            .unwrap_or((63, 16))
    };
    let cylinders = sectors / u64::from(per_track) / u64::from(heads);
    let [high, low] = u16::try_from(cylinders).unwrap_or(u16::MAX).to_be_bytes();
    [high, low, heads, per_track]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_geometry_follows_the_specification() {
        const MIB: u64 = 2048;
        for (sectors, [cylinders, heads, per_track]) in [
            (4 * MIB, [120_u16, 4, 17]),
            (100 * MIB, [1_003, 12, 17]),
            (200 * MIB, [825, 16, 31]),
            (1024 * MIB, [2_080, 16, 63]),
            (127 * 1024 * MIB, [65_278, 16, 255]),
            (2048 * 1024 * MIB, [65_535, 16, 255]),
        ] {
            let [high, low, found_heads, found_per_track] = geometry(sectors);
            assert_eq!(
                [
                    u16::from_be_bytes([high, low]),
                    found_heads.into(),
                    found_per_track.into()
                ],
                [cylinders, heads, per_track],
                "{sectors} sectors"
            );
        }
    }

    #[test]
    fn only_a_length_in_whole_sectors_is_a_disk() {
        for length in [0, 511, 513, MAX_VIRTUAL_SIZE + 512] {
            assert!(new_footer(length).is_err(), "{length}");
        }
    }
}
