//! The attributes of a block device in sysfs.

use std::fs;
use std::path::Path;

/// sysfs counts in sectors of this size, whatever the device has.
const SECTOR_SIZE: u64 = 512;

/// Reads an attribute without the white space around it. Returns `None` if it is
/// not there or empty.
pub(super) fn read(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

/// Reads an attribute with a number of sectors, and returns the number of bytes.
pub(super) fn read_sectors(path: &Path) -> Option<u64> {
    sectors_to_bytes(&read(path)?)
}

/// Returns the length of a block device in bytes.
pub(super) fn length(device: &Path) -> Option<u64> {
    read_sectors(&device.join("size"))
}

/// Returns the logical sector size of a block device in bytes.
pub(super) fn logical_sector_size(device: &Path) -> Option<u32> {
    read(&device.join("queue/logical_block_size"))?.parse().ok()
}

fn sectors_to_bytes(text: &str) -> Option<u64> {
    text.parse::<u64>().ok()?.checked_mul(SECTOR_SIZE)
}

#[cfg(test)]
mod tests {
    use super::sectors_to_bytes;

    #[test]
    fn a_length_counts_sectors_of_512_bytes() {
        assert_eq!(sectors_to_bytes("1024"), Some(524_288));
        assert_eq!(sectors_to_bytes("0"), Some(0));
        assert_eq!(sectors_to_bytes("garbage"), None);
        assert_eq!(sectors_to_bytes(&u64::MAX.to_string()), None);
    }
}
