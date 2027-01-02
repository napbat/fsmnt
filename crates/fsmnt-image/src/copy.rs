//! Copies all bytes of a drive, a partition or an image, also from a disk with
//! bad sectors.

use std::io::{self, SeekFrom, Write};
use std::ops::Range;
use std::sync::mpsc;
use std::thread;

use fsmnt_device::DeviceReader;
use nostdio::Progress;
use sha2::{Digest as _, Sha256};
use tracing::debug;

/// The bytes of one read from the source.
const BLOCK: usize = 4 * 1024 * 1024;
/// The blocks that wait for the target while the source is faster.
const QUEUE: usize = 2;

/// What [`copy_media`] found.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyReport {
    /// The number of bytes in the copy.
    pub length: u64,
    /// The SHA-256 of the copy. It includes the zeros for the bad sectors.
    pub sha256: [u8; 32],
    /// The parts that the source could not read, in their order. They are zeros
    /// in the copy.
    pub unreadable: Vec<Range<u64>>,
}

impl CopyReport {
    /// Returns the number of bytes that the source could not read.
    #[must_use]
    pub fn unreadable_bytes(&self) -> u64 {
        self.unreadable
            .iter()
            .map(|range| range.end - range.start)
            .sum()
    }
}

/// Why a copy did not reach the end. A bad sector is no error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CopyError {
    /// The target does not take the bytes.
    #[error("cannot write the copy: {0}")]
    Write(#[source] io::Error),
    /// The caller cancelled the copy through its progress function.
    #[error("the copy was cancelled")]
    Cancelled,
}

/// Copies `length` bytes from `source` to `target`, and makes their SHA-256.
///
/// If the source cannot read a part, this tries smaller and smaller pieces down
/// to `sector_size`. What is still bad becomes zeros in the copy, and an entry in
/// [`CopyReport::unreadable`].
///
/// With `skip_zeros`, the target must already have zeros, as a new
/// [`ImageWriter`](crate::ImageWriter) does. The file then needs no space for the
/// empty parts of a disk, if its filesystem supports that.
///
/// `progress` gets the number of bytes that are done, and `length`. It returns
/// `false` to cancel.
///
/// # Errors
///
/// Returns an error if `target` cannot be written, or if `progress` cancels.
pub fn copy_media(
    source: &mut dyn DeviceReader,
    length: u64,
    sector_size: u32,
    target: &mut (impl Write + io::Seek),
    skip_zeros: bool,
    progress: &mut dyn Progress,
) -> Result<CopyReport, CopyError> {
    let sector = usize::try_from(sector_size.max(1)).unwrap_or(BLOCK);
    thread::scope(|scope| {
        let (full, blocks) = mpsc::sync_channel::<(Vec<u8>, Vec<Range<u64>>)>(QUEUE);
        let (empty, buffers) = mpsc::channel::<Vec<u8>>();
        scope.spawn(move || {
            let mut position = 0;
            while position < length {
                let size = usize::try_from(length - position).map_or(BLOCK, |left| left.min(BLOCK));
                // The first blocks have no buffer to use again.
                let mut block = buffers.try_recv().unwrap_or_default();
                block.resize(size, 0);
                let mut bad = Vec::new();
                read_piece(source, position, &mut block, sector, &mut bad);
                // The other side is gone after an error or a cancel.
                if full.send((block, bad)).is_err() {
                    return;
                }
                position += to_u64(size);
            }
        });

        let mut hash = Sha256::new();
        let mut unreadable: Vec<Range<u64>> = Vec::new();
        let mut done = 0;
        let mut is_seek_needed = true;
        if !progress.report(0, length) {
            return Err(CopyError::Cancelled);
        }
        for (block, bad) in blocks {
            hash.update(&block);
            if skip_zeros && block.iter().all(|byte| *byte == 0) {
                is_seek_needed = true;
            } else {
                if is_seek_needed {
                    target
                        .seek(SeekFrom::Start(done))
                        .map_err(CopyError::Write)?;
                    is_seek_needed = false;
                }
                target.write_all(&block).map_err(CopyError::Write)?;
            }
            for range in bad {
                match unreadable.last_mut() {
                    Some(last) if last.end == range.start => last.end = range.end,
                    _ => unreadable.push(range),
                }
            }
            done += to_u64(block.len());
            if !progress.report(done, length) {
                return Err(CopyError::Cancelled);
            }
            // The reading thread can already be done.
            let _ = empty.send(block);
        }
        target.flush().map_err(CopyError::Write)?;
        Ok(CopyReport {
            length,
            sha256: hash.finalize().into(),
            unreadable,
        })
    })
}

/// Fills `buffer` from `position`. A part that cannot be read becomes zeros and
/// goes to `bad`.
fn read_piece(
    source: &mut dyn DeviceReader,
    position: u64,
    buffer: &mut [u8],
    sector: usize,
    bad: &mut Vec<Range<u64>>,
) {
    let result = source
        .seek(SeekFrom::Start(position))
        .and_then(|_| source.read_exact(buffer));
    let Err(error) = result else {
        return;
    };
    if buffer.len() <= sector {
        debug!(position, %error, "a sector cannot be read");
        buffer.fill(0);
        bad.push(position..position + to_u64(buffer.len()));
        return;
    }
    // Both halves start at a whole sector.
    let middle = buffer.len().div_ceil(sector).div_ceil(2) * sector;
    let (left, right) = buffer.split_at_mut(middle.min(buffer.len() - 1));
    read_piece(source, position, left, sector, bad);
    read_piece(source, position + to_u64(left.len()), right, sector, bad);
}

fn to_u64(length: usize) -> u64 {
    u64::try_from(length).expect("a buffer length fits u64")
}

#[cfg(test)]
mod tests;
