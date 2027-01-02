//! The table of the regions of a mirror that Windows wrote (`SPACEDRT`).
//!
//! Windows notes a region before it writes to it, and removes all regions when it
//! detaches the virtual disk. A shutdown does not remove them. After a crash, the
//! copies of the mirror can be different in these regions, and only there.
//!
//! The table is at the start of its hidden disk and 8 KiB before the end. Windows
//! writes the two places in turn. All numbers are little endian.

use fsmnt_parser_core::bytes::{le_u32, le_u64};
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::try_zeroed;

use crate::checksum::crc32_without;
use crate::error::{Result, of_copy};
use crate::hidden::HiddenDisk;
use crate::volume::Copies;

const SIGNATURE: [u8; 8] = *b"SPACEDRT";
/// The length of a table.
const PAGE: usize = 4096;
/// The distance between the second table and the end of the disk.
const BEFORE_END: u64 = 0x2000;
const CHECKSUM: usize = 0x14;
/// Where the list of the regions starts, and the length of an entry.
const REGIONS: usize = 0x18;
const ENTRY: usize = 8;

/// Returns what the newest table tells. A table that cannot be read or that is damaged is
/// not an error, because it does not change what a read of the virtual disk returns. But
/// it can be the newest one, so the other one then tells nothing.
pub(crate) fn read(disk: &HiddenDisk<'_>) -> Result<Copies> {
    let mut page = try_zeroed(PAGE)?;
    let mut newest = None;
    let mut is_complete = true;
    let second = disk.length().saturating_sub(BEFORE_END);
    for offset in [0, second] {
        let mut is_there = false;
        for copy in 0..disk.copies() {
            if of_copy(disk.read(copy, offset, &mut page))?.is_ok() {
                let table = parse(&page);
                is_there = true;
                is_complete &= table.is_some();
                newest = newest.max(table);
            }
        }
        is_complete &= is_there;
    }
    Ok(match newest.filter(|_| is_complete) {
        Some((_, 0)) => Copies::Same,
        Some((_, regions)) => Copies::Written { regions },
        None => Copies::Unknown,
    })
}

/// Returns the generation of a table and the number of its regions.
fn parse(page: &[u8]) -> Option<(u64, u32)> {
    let count = le_u32(page, 0x10);
    let length = usize::try_from(count).ok()?.checked_mul(ENTRY)?;
    let table = page.get(..REGIONS.checked_add(length)?)?;
    let is_valid = table.starts_with(&SIGNATURE)
        && is_checksum(crc32_without(table, CHECKSUM), le_u32(table, CHECKSUM));
    is_valid.then(|| (le_u64(table, 8), count))
}
