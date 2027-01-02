//! A metadata area: its header and the circular buffer with the text.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes;
use fsmnt_parser_core::is_checksum;
use fsmnt_parser_core::memory::OutOfMemory;

use crate::checksum::checksum;
use crate::disk::Disk;
use crate::error::{AreaFault, LvmError, Result};
use crate::io::ReadAt;

/// The header fills one sector. The buffer comes after it.
const HEADER_SIZE: usize = 512;
const BUFFER_START: u64 = 512;

const MAGIC: &[u8; 16] = b" LVM2 x[5A%r0N*>";

/// The longest text that the crate reads. The default area has 1 MiB, and a text
/// fills at most half of it.
const MAX_TEXT: u64 = 16 << 20;

/// LVM does not keep the text in an area with this flag up to date.
const IGNORED: u32 = 1;

/// Reads the text of the area at `offset`. `None` if the area is empty or LVM
/// ignores it.
pub(crate) fn read_text<S: ReadAt + ?Sized>(
    disk: &Disk<'_, S>,
    offset: u64,
) -> Result<Option<Vec<u8>>> {
    let fail = |fault| LvmError::Area { offset, fault };
    let header = disk.read(offset, HEADER_SIZE)?;
    if &header[4..20] != MAGIC {
        return Err(fail(AreaFault::Magic));
    }
    if !is_checksum(checksum(&[&header[4..]]), bytes::le_u32(&header, 0)) {
        return Err(fail(AreaFault::HeaderChecksum));
    }
    if bytes::le_u32(&header, 20) != 1 {
        return Err(fail(AreaFault::Version));
    }
    let size = bytes::le_u64(&header, 32);
    if bytes::le_u64(&header, 24) != offset
        || size <= BUFFER_START
        || offset.checked_add(size).is_none()
    {
        return Err(fail(AreaFault::Geometry));
    }

    // The first location is the committed text. A second one is for a change
    // that did not finish.
    let text_offset = bytes::le_u64(&header, 40);
    let text_size = bytes::le_u64(&header, 48);
    let flags = bytes::le_u32(&header, 60);
    // Old versions wrote the flags in the byte order of the computer.
    let flags = if flags > 0xff {
        flags.swap_bytes()
    } else {
        flags
    };
    if text_offset == 0 || flags & IGNORED != 0 {
        return Ok(None);
    }
    if text_size == 0
        || text_size > size - BUFFER_START
        || !(BUFFER_START..size).contains(&text_offset)
    {
        return Err(fail(AreaFault::TextLocation));
    }
    if text_size > MAX_TEXT {
        return Err(fail(AreaFault::TextSize));
    }

    let to_usize = |length| usize::try_from(length).map_err(|_| fail(AreaFault::TextSize));
    let first = text_size.min(size - text_offset);
    let mut text = disk.read(offset + text_offset, to_usize(first)?)?;
    if first < text_size {
        // The text goes on after the header.
        let rest = disk.read(offset + BUFFER_START, to_usize(text_size - first)?)?;
        text.try_reserve_exact(rest.len())
            .map_err(OutOfMemory::from)?;
        text.extend_from_slice(&rest);
    }
    if !is_checksum(checksum(&[&text]), bytes::le_u32(&header, 56)) {
        return Err(fail(AreaFault::TextChecksum));
    }
    Ok(Some(text))
}
