//! A progress line on a terminal.

use std::io::{self, IsTerminal as _, Write as _};
use std::time::{Duration, Instant};

use crate::size::format_size;

/// The time between two lines. A faster line cannot be read.
const INTERVAL: Duration = Duration::from_millis(200);

/// Shows how many bytes are done, if stderr is a terminal.
#[derive(Debug)]
pub(crate) struct ByteProgress {
    label: &'static str,
    start: Instant,
    last: Option<Instant>,
    is_terminal: bool,
}

impl ByteProgress {
    pub(crate) fn new(label: &'static str) -> Self {
        Self {
            label,
            start: Instant::now(),
            last: None,
            is_terminal: io::stderr().is_terminal(),
        }
    }

    /// The form of a progress function of the library. It never cancels.
    pub(crate) fn report(&mut self, done: u64, total: u64) -> bool {
        let is_due = self.last.is_none_or(|last| last.elapsed() >= INTERVAL);
        if self.is_terminal && is_due {
            self.last = Some(Instant::now());
            let elapsed = self.start.elapsed().as_millis().max(1);
            let speed = u128::from(done) * 1000 / elapsed;
            let amount = if total == 0 {
                format_size(done)
            } else {
                let percent = u128::from(done) * 100 / u128::from(total);
                format!(
                    "{percent}%  {} of {}",
                    format_size(done),
                    format_size(total)
                )
            };
            // A lost progress line is no reason to stop the work.
            let _ = write!(
                io::stderr(),
                "\r\x1b[K{} {amount}  {}/s",
                self.label,
                format_size(u64::try_from(speed).unwrap_or(u64::MAX - 1)),
            );
        }
        true
    }
}

impl Drop for ByteProgress {
    fn drop(&mut self) {
        if self.is_terminal && self.last.is_some() {
            let _ = write!(io::stderr(), "\r\x1b[K");
        }
    }
}
