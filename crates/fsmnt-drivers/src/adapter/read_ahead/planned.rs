//! Large reads for a scan that knows before which parts of the source it needs.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::ops::Range;

use fsmnt_parser_core::io::{self, Read, ReadAt, Seek, SeekFrom};
use fsmnt_parser_core::memory::{OutOfMemory, try_collect, try_push, try_resize};

use super::worker::{Request, Worker, with_worker};
use super::{Window, seek_position, to_u64};

/// To read a gap of this length costs less than to start another read after it.
const LARGEST_GAP: u64 = 64 * 1024;
/// The windows that the worker has to do. A thread must not wait for the
/// caller, but each one needs memory.
const AHEAD: usize = 2;
/// The bytes of a plan that the size of a window depends on. It limits a window
/// to 16 MiB.
const LARGEST_PLAN: u64 = 1024 * 1024 * 1024;

/// Calls `scan` with a reader that reads the parts of `plan` ahead, in the order
/// of the source. With `std`, a second thread does that.
///
/// `scan` can leave out parts of the plan, but it must not go back. A read at
/// another position goes directly to the source and does not disturb the plan.
pub(crate) fn with_planned_reads<T>(
    source: &dyn ReadAt,
    plan: impl IntoIterator<Item = Range<u64>>,
    scan: impl FnOnce(&mut PlannedReader<'_>) -> T,
) -> T {
    // Without memory for a plan, each read goes directly to the source.
    let plan = merge(plan).unwrap_or_default();
    let length: u64 = plan.iter().map(|part| part.end - part.start).sum();
    with_worker(source, |worker| {
        scan(&mut PlannedReader {
            source,
            worker,
            next: plan.first().map_or(0, |part| part.start),
            plan,
            part: 0,
            ahead: VecDeque::new(),
            spare: Vec::new(),
            window: Vec::new(),
            window_start: 0,
            size: Window::new(length.min(LARGEST_PLAN)),
            position: 0,
        })
    })
}

/// Sorts the parts, and puts those together that overlap or have a small gap.
fn merge(plan: impl IntoIterator<Item = Range<u64>>) -> Result<Vec<Range<u64>>, OutOfMemory> {
    let parts = plan.into_iter().filter(|part| !part.is_empty());
    let mut parts = try_collect(parts)?;
    parts.sort_unstable_by_key(|part| part.start);
    parts.dedup_by(|next, part| {
        let is_near = next.start.saturating_sub(part.end) <= LARGEST_GAP;
        if is_near {
            part.end = part.end.max(next.end);
        }
        is_near
    });
    Ok(parts)
}

/// The reader of [`with_planned_reads`].
pub(crate) struct PlannedReader<'s> {
    source: &'s dyn ReadAt,
    worker: Worker<'s>,
    /// The parts to read, in order and with gaps between them.
    plan: Vec<Range<u64>>,
    /// The index of the part of the next request, and the position of the
    /// request in it.
    part: usize,
    next: u64,
    /// The windows after the current one, in order. The worker reads them.
    ahead: VecDeque<Range<u64>>,
    /// Buffers for the next requests.
    spare: Vec<Vec<u8>>,
    window: Vec<u8>,
    window_start: u64,
    size: Window,
    position: u64,
}

impl PlannedReader<'_> {
    /// The bytes of the window from the position.
    fn buffered(&self) -> &[u8] {
        self.position
            .checked_sub(self.window_start)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| self.window.get(offset..))
            .unwrap_or_default()
    }

    /// Gives the worker the next parts of the plan. Without memory for a window,
    /// the worker gets no more parts, and the caller reads directly.
    fn ask_ahead(&mut self) {
        while self.ahead.len() < AHEAD
            && let Some(part) = self.plan.get(self.part)
        {
            let length = usize::try_from(part.end - self.next)
                .map_or(self.size.length, |rest| rest.min(self.size.length));
            let span = self.next..self.next + to_u64(length);
            let end = part.end;
            let mut buffer = self.spare.pop().unwrap_or_default();
            if self.ahead.try_reserve(1).is_err() || try_resize(&mut buffer, length).is_err() {
                return;
            }
            let request = Request {
                start: span.start,
                buffer,
            };
            if !self.worker.ask(request) {
                return;
            }
            self.next = span.end;
            if span.end == end {
                self.part += 1;
                if let Some(part) = self.plan.get(self.part) {
                    self.next = part.start;
                }
            }
            self.ahead.push_back(span);
        }
    }

    /// Whether a window that is still to come has the position.
    fn is_planned(&self) -> bool {
        let next = self.ahead.front().map_or(self.next, |span| span.start);
        let after = self.plan.partition_point(|part| part.end <= self.position);
        self.position >= next
            && self
                .plan
                .get(after)
                .is_some_and(|part| part.contains(&self.position))
    }

    /// Replaces the window by the next one of the plan, and returns its place.
    fn advance(&mut self) -> Option<Range<u64>> {
        self.ask_ahead();
        let span = self.ahead.pop_front()?;
        let answer = self.worker.answer()?;
        let old = core::mem::replace(&mut self.window, answer.buffer);
        // A lost buffer only costs another allocation.
        let _ = try_push(&mut self.spare, old);
        self.window_start = span.start;
        if let Ok(filled) = answer.result {
            if filled == self.size.length {
                self.size.learn(answer.duration);
            }
            self.window.truncate(filled);
        } else {
            // One bad sector must not take the whole window with it, so the
            // caller gets direct reads for this part.
            self.window.clear();
            self.size.shrink();
        }
        // A thread goes on while the caller looks at the window.
        self.ask_ahead();
        Some(span)
    }
}

impl Read for PlannedReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.buffered().is_empty() && self.is_planned() {
            while let Some(span) = self.advance() {
                if span.contains(&self.position) {
                    break;
                }
            }
        }
        let buffered = self.buffered();
        let count = if buffered.is_empty() {
            self.source.read_at(self.position, buffer)?
        } else {
            let count = buffered.len().min(buffer.len());
            buffer[..count].copy_from_slice(&buffered[..count]);
            count
        };
        self.position += to_u64(count);
        Ok(count)
    }
}

impl Seek for PlannedReader<'_> {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        self.position = seek_position(self.source, self.position, target)?;
        Ok(self.position)
    }
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use super::super::tests::{TABLE, source};
    use super::*;

    fn read_at(
        reader: &mut PlannedReader<'_>,
        position: u64,
        length: usize,
    ) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; length];
        reader.seek(SeekFrom::Start(position))?;
        reader.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    #[test]
    fn a_plan_takes_few_reads_and_other_reads_do_not_disturb_it() {
        let source = source(4 * TABLE);
        let expected = &source.inner;
        let at = |position: u64, length: usize| {
            let start = usize::try_from(position).expect("fits");
            expected[start..start + length].to_vec()
        };
        let far = to_u64(3 * TABLE);
        let small_gap = 8192..65536;
        let plan = [far..far + 65536, 0..4096, small_gap.clone()];
        with_planned_reads(&source, plan, |reader| {
            assert_eq!(read_at(reader, 0, 4096).expect("first"), at(0, 4096));
            // Outside of the plan.
            let other = to_u64(2 * TABLE + 7);
            assert_eq!(read_at(reader, other, 100).expect("other"), at(other, 100));
            for position in small_gap.step_by(1024) {
                let record = read_at(reader, position, 1024).expect("a record");
                assert_eq!(record, at(position, 1024));
            }
            // The scan leaves the start of this part out.
            let last = far + 32768;
            assert_eq!(read_at(reader, last, 32768).expect("last"), at(last, 32768));
            // Going back is not fast, but it works.
            assert_eq!(read_at(reader, 0, 4096).expect("again"), at(0, 4096));
        });
        // Two windows, and two reads outside of them.
        assert_eq!(source.reads(), 4);
    }

    #[test]
    fn a_bad_sector_only_fails_its_own_record() {
        let mut source = source(TABLE);
        source.bad = Some(5 * 1024 + 3);
        let plan = core::iter::once(0..to_u64(TABLE));
        let failed: Vec<u64> = with_planned_reads(&source, plan, |reader| {
            (0..1024)
                .filter(|record| read_at(reader, record * 1024, 1024).is_err())
                .collect()
        });
        assert_eq!(failed, [5]);
    }

    #[test]
    fn a_plan_can_go_past_the_end_of_the_source() {
        let source = source(5000);
        let plan = core::iter::once(0..1 << 40);
        with_planned_reads(&source, plan, |reader| {
            assert_eq!(read_at(reader, 4096, 904).expect("the end").len(), 904);
            let error = read_at(reader, 8192, 1).expect_err("nothing is there");
            assert_eq!(
                fsmnt_parser_core::io_error_kind(&error),
                io::ErrorKind::UnexpectedEof
            );
        });
    }

    #[test]
    fn an_empty_plan_only_has_direct_reads() {
        let source = source(5000);
        with_planned_reads(&source, [], |reader| {
            assert_eq!(read_at(reader, 0, 10).expect("the start").len(), 10);
            assert_eq!(reader.seek(SeekFrom::End(-1)).expect("the end"), 4999);
        });
    }
}
