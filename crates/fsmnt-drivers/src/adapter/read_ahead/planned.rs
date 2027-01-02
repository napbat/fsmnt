//! Large reads for a scan that knows before which parts of the source it needs.

use std::collections::VecDeque;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::sync::mpsc::{Receiver, Sender};

use super::{Answer, Request, Window, no_thread, seek_position, to_u64, with_reading_thread};

/// To read a gap of this length costs less than to start another read after it.
const LARGEST_GAP: u64 = 64 * 1024;
/// The windows that the reading thread has to do. It must not wait for the
/// caller, but each one needs memory.
const AHEAD: usize = 2;
/// The bytes of a plan that the size of a window depends on. It limits a window
/// to 16 MiB.
const LARGEST_PLAN: u64 = 1024 * 1024 * 1024;

/// Calls `scan` with a reader that reads the parts of `plan` ahead on a second
/// thread, in the order of the source.
///
/// `scan` can leave out parts of the plan, but it must not go back. A read at
/// another position goes directly to the source and does not disturb the plan.
pub(crate) fn with_planned_reads<R, T>(
    source: &mut R,
    plan: impl IntoIterator<Item = Range<u64>>,
    scan: impl FnOnce(&mut PlannedReader) -> T,
) -> T
where
    R: Read + Seek + Send,
{
    let plan = merge(plan);
    let length: u64 = plan.iter().map(|part| part.end - part.start).sum();
    with_reading_thread(source, |requests, answers| {
        scan(&mut PlannedReader {
            requests,
            answers,
            next: plan.first().map_or(0, |part| part.start),
            plan,
            part: 0,
            ahead: VecDeque::with_capacity(AHEAD),
            spare: Vec::new(),
            window: Vec::new(),
            window_start: 0,
            size: Window::new(length.min(LARGEST_PLAN)),
            position: 0,
        })
    })
}

/// Sorts the parts, and puts those together that overlap or have a small gap.
fn merge(plan: impl IntoIterator<Item = Range<u64>>) -> Vec<Range<u64>> {
    let mut parts: Vec<_> = plan.into_iter().filter(|part| !part.is_empty()).collect();
    parts.sort_unstable_by_key(|part| part.start);
    parts.dedup_by(|next, part| {
        let is_near = next.start.saturating_sub(part.end) <= LARGEST_GAP;
        if is_near {
            part.end = part.end.max(next.end);
        }
        is_near
    });
    parts
}

/// A window that the reading thread reads or that it has read.
struct Ahead {
    span: Range<u64>,
    /// `None` while the thread still reads it.
    answer: Option<Answer>,
}

/// The reader of [`with_planned_reads`].
pub(crate) struct PlannedReader {
    requests: Sender<Request>,
    answers: Receiver<Answer>,
    /// The parts to read, in order and with gaps between them.
    plan: Vec<Range<u64>>,
    /// The index of the part of the next request, and the position of the
    /// request in it.
    part: usize,
    next: u64,
    /// The windows after the current one, in order.
    ahead: VecDeque<Ahead>,
    /// Buffers for the next requests.
    spare: Vec<Vec<u8>>,
    window: Vec<u8>,
    window_start: u64,
    size: Window,
    position: u64,
}

impl PlannedReader {
    /// The bytes of the window from the position.
    fn buffered(&self) -> &[u8] {
        self.position
            .checked_sub(self.window_start)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| self.window.get(offset..))
            .unwrap_or_default()
    }

    fn ask(&mut self, from: SeekFrom, length: usize) -> io::Result<()> {
        let mut buffer = self.spare.pop().unwrap_or_default();
        buffer.resize(length, 0);
        self.requests
            .send(Request { from, buffer })
            .map_err(no_thread)
    }

    /// Gives the thread the next parts of the plan.
    fn ask_ahead(&mut self) -> io::Result<()> {
        while self.ahead.len() < AHEAD
            && let Some(part) = self.plan.get(self.part)
        {
            let length = usize::try_from(part.end - self.next)
                .map_or(self.size.length, |rest| rest.min(self.size.length));
            let span = self.next..self.next + to_u64(length);
            self.next = span.end;
            if span.end == part.end {
                self.part += 1;
                if let Some(part) = self.plan.get(self.part) {
                    self.next = part.start;
                }
            }
            self.ask(SeekFrom::Start(span.start), length)?;
            self.ahead.push_back(Ahead { span, answer: None });
        }
        Ok(())
    }

    /// Whether a window that is still to come has the position.
    fn is_planned(&self) -> bool {
        let next = self
            .ahead
            .front()
            .map_or(self.next, |ahead| ahead.span.start);
        let after = self.plan.partition_point(|part| part.end <= self.position);
        self.position >= next
            && self
                .plan
                .get(after)
                .is_some_and(|part| part.contains(&self.position))
    }

    /// Replaces the window by the next one of the plan, and returns its place.
    fn advance(&mut self) -> io::Result<Option<Range<u64>>> {
        self.ask_ahead()?;
        let Some(Ahead { span, answer }) = self.ahead.pop_front() else {
            return Ok(None);
        };
        let answer = match answer {
            Some(answer) => answer,
            None => self.answers.recv().map_err(no_thread)?,
        };
        let old = std::mem::replace(&mut self.window, answer.buffer);
        self.spare.push(old);
        self.window_start = span.start;
        if let Ok((_, filled)) = answer.result {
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
        // The thread goes on while the caller looks at the window.
        self.ask_ahead()?;
        Ok(Some(span))
    }

    /// Asks, and waits for the answer.
    fn read_now(&mut self, from: SeekFrom, length: usize) -> io::Result<Answer> {
        // The answers come in the order of the requests.
        for ahead in &mut self.ahead {
            if ahead.answer.is_none() {
                ahead.answer = Some(self.answers.recv().map_err(no_thread)?);
            }
        }
        self.ask(from, length)?;
        self.answers.recv().map_err(no_thread)
    }
}

impl Read for PlannedReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.buffered().is_empty() && self.is_planned() {
            while let Some(span) = self.advance()? {
                if span.contains(&self.position) {
                    break;
                }
            }
        }
        let buffered = self.buffered();
        if buffered.is_empty() {
            let answer = self.read_now(SeekFrom::Start(self.position), buffer.len())?;
            let result = answer.result.map(|(_, count)| {
                buffer[..count].copy_from_slice(&answer.buffer[..count]);
                count
            });
            self.spare.push(answer.buffer);
            let count = result?;
            self.position += to_u64(count);
            return Ok(count);
        }
        let count = buffered.len().min(buffer.len());
        buffer[..count].copy_from_slice(&buffered[..count]);
        self.position += to_u64(count);
        Ok(count)
    }
}

impl Seek for PlannedReader {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        self.position = match seek_position(self.position, target)? {
            Some(position) => position,
            None => self.read_now(target, 0)?.result?.0,
        };
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{TABLE, source};
    use super::*;

    fn read_at(reader: &mut PlannedReader, position: u64, length: usize) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; length];
        reader.seek(SeekFrom::Start(position))?;
        reader.read_exact(&mut bytes)?;
        Ok(bytes)
    }

    #[test]
    fn a_plan_takes_few_reads_and_other_reads_do_not_disturb_it() {
        let mut source = source(4 * TABLE);
        let expected = source.inner.get_ref().clone();
        let at = |position: u64, length: usize| {
            let start = usize::try_from(position).expect("fits");
            expected[start..start + length].to_vec()
        };
        let far = to_u64(3 * TABLE);
        let small_gap = 8192..65536;
        let plan = [far..far + 65536, 0..4096, small_gap.clone()];
        with_planned_reads(&mut source, plan, |reader| {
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
        assert_eq!(source.reads, 4);
    }

    #[test]
    fn a_bad_sector_only_fails_its_own_record() {
        let mut source = source(TABLE);
        source.bad = Some(5 * 1024 + 3);
        let plan = std::iter::once(0..to_u64(TABLE));
        let failed: Vec<u64> = with_planned_reads(&mut source, plan, |reader| {
            (0..1024)
                .filter(|record| read_at(reader, record * 1024, 1024).is_err())
                .collect()
        });
        assert_eq!(failed, [5]);
    }

    #[test]
    fn a_plan_can_go_past_the_end_of_the_source() {
        let mut source = source(5000);
        let plan = std::iter::once(0..1 << 40);
        with_planned_reads(&mut source, plan, |reader| {
            assert_eq!(read_at(reader, 4096, 904).expect("the end").len(), 904);
            let error = read_at(reader, 8192, 1).expect_err("nothing is there");
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        });
    }

    #[test]
    fn an_empty_plan_only_has_direct_reads() {
        let mut source = source(5000);
        with_planned_reads(&mut source, [], |reader| {
            assert_eq!(read_at(reader, 0, 10).expect("the start").len(), 10);
            assert_eq!(reader.seek(SeekFrom::End(-1)).expect("the end"), 4999);
        });
    }
}
