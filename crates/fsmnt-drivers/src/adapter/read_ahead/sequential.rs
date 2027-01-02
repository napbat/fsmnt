//! Large reads for a scan that reads a table from its start to its end.

use alloc::vec::Vec;
use core::mem;

use fsmnt_parser_core::io::{self, Read, ReadAt, Seek, SeekFrom};
use fsmnt_parser_core::memory::try_resize;

use super::worker::{Request, Worker, perform, with_worker};
use super::{Window, seek_position, to_u64};

/// Calls `scan` with a reader that reads ahead. With `std`, a second thread does
/// that, so that the device works while `scan` looks at the bytes that are
/// already here.
///
/// `table_length` is the number of bytes that `scan` reads in sequence.
pub(crate) fn with_read_ahead<T>(
    source: &dyn ReadAt,
    table_length: u64,
    scan: impl FnOnce(&mut ReadAhead<'_>) -> T,
) -> T {
    with_worker(source, |worker| {
        scan(&mut ReadAhead {
            source,
            worker,
            ahead: None,
            spare: Vec::new(),
            window: Vec::new(),
            window_start: 0,
            size: Window::new(table_length),
            left: table_length,
            position: 0,
            direct_end: None,
        })
    })
}

/// A reader that reads ahead while the caller reads in sequence.
///
/// A scan of a table reads one small record after the other, and each small
/// read of a device costs a system call. A read at another position, for
/// example of an attribute outside the table, goes directly to the source and
/// does not discard the window.
pub(crate) struct ReadAhead<'s> {
    source: &'s dyn ReadAt,
    worker: Worker<'s>,
    /// The start of the window after the current one, which the worker reads.
    ahead: Option<u64>,
    /// A buffer for the next request.
    spare: Vec<u8>,
    window: Vec<u8>,
    window_start: u64,
    size: Window,
    /// The bytes of the table that no window had yet.
    left: u64,
    position: u64,
    /// The end of the last direct read. A read from here is sequential.
    direct_end: Option<u64>,
}

impl ReadAhead<'_> {
    /// The bytes of the window from the position.
    fn buffered(&self) -> &[u8] {
        self.position
            .checked_sub(self.window_start)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| self.window.get(offset..))
            .unwrap_or_default()
    }

    fn window_end(&self) -> u64 {
        self.window_start + to_u64(self.window.len())
    }

    /// Makes a request with the spare buffer. `None` if there is no memory.
    fn request(&mut self, start: u64, length: usize) -> Option<Request> {
        let mut buffer = mem::take(&mut self.spare);
        try_resize(&mut buffer, length).ok()?;
        Some(Request { start, buffer })
    }

    /// Replaces the window by the bytes from the position, and returns whether
    /// there are some. Without memory for a window, and after an error, the
    /// caller reads directly.
    fn fill(&mut self) -> bool {
        let follows = !self.window.is_empty() && self.position == self.window_end();
        let mut answer = None;
        if let Some(start) = self.ahead.take()
            && let Some(ahead) = self.worker.answer()
        {
            if start == self.position {
                answer = Some(ahead);
            } else {
                self.spare = ahead.buffer;
            }
        }
        let answer = match answer {
            Some(answer) => answer,
            None => match self.request(self.position, self.size.length) {
                Some(request) => perform(self.source, request),
                None => return false,
            },
        };
        self.spare = mem::replace(&mut self.window, answer.buffer);
        self.window_start = self.position;
        let Ok(filled) = answer.result else {
            self.window.clear();
            self.size.shrink();
            return false;
        };
        let is_full = filled == self.window.len();
        self.window.truncate(filled);
        self.left = self.left.saturating_sub(to_u64(filled));
        if is_full && filled == self.size.length {
            self.size.learn(answer.duration);
        }
        // Two windows in sequence show that the caller goes on. After a jump,
        // the next part of the table can be anywhere.
        if follows && is_full && self.left > 0 {
            let length = usize::try_from(self.left)
                .map_or(self.size.length, |left| left.min(self.size.length));
            let end = self.window_end();
            if let Some(request) = self.request(end, length)
                && self.worker.ask(request)
            {
                self.ahead = Some(end);
            }
        }
        true
    }
}

impl Read for ReadAhead<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.buffered().is_empty() {
            let is_sequential = (!self.window.is_empty() && self.position == self.window_end())
                || self.direct_end == Some(self.position);
            // One bad sector must not take the whole window with it, so an
            // error of the large read leads to the direct read.
            if !is_sequential || !self.fill() {
                let count = self.source.read_at(self.position, buffer)?;
                self.position += to_u64(count);
                self.direct_end = Some(self.position);
                return Ok(count);
            }
        }
        let buffered = self.buffered();
        let count = buffered.len().min(buffer.len());
        buffer[..count].copy_from_slice(&buffered[..count]);
        self.position += to_u64(count);
        Ok(count)
    }
}

impl Seek for ReadAhead<'_> {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        self.position = seek_position(self.source, self.position, target)?;
        Ok(self.position)
    }
}
