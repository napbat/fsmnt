//! Random operations from several threads.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::ScopedJoinHandle;
use std::time::Duration;

/// After this time without the end of an operation, the threads wait for each other.
const LIMIT: Duration = Duration::from_secs(60);
const STEP: Duration = Duration::from_millis(20);

/// Numbers that look random. Each run gives the same ones.
#[derive(Clone, Debug)]
pub struct Random(u64);

impl Random {
    /// Makes a sequence of its own for each `seed`.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self(seed)
    }

    /// Returns the next number (`SplitMix64`).
    pub const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        value ^ (value >> 31)
    }

    /// Returns a number below `limit`.
    ///
    /// # Panics
    ///
    /// Panics if `limit` is zero.
    pub fn below(&mut self, limit: usize) -> usize {
        let value = self.next() % limit as u64;
        usize::try_from(value).expect("a number below the limit")
    }
}

/// Runs `operation` `rounds` times in each of `threads` threads. It gets the number of
/// its thread, and random numbers to choose what to do.
///
/// The numbers of a thread are the same in each run, but not the order of the threads.
///
/// If no operation ends for 60 seconds, the threads wait for each other. The process
/// then stops, because nothing can end such a thread.
///
/// # Panics
///
/// Panics if an operation panics.
pub fn stress(threads: usize, rounds: usize, operation: impl Fn(usize, &mut Random) + Sync) {
    let done = AtomicU64::new(0);
    let is_over = AtomicBool::new(false);
    std::thread::scope(|scope| {
        scope.spawn(|| watch(&done, &is_over));
        let workers: Vec<_> = (0..threads)
            .map(|thread| {
                let (done, operation) = (&done, &operation);
                scope.spawn(move || {
                    let mut random = Random::new(thread as u64);
                    for _ in 0..rounds {
                        operation(thread, &mut random);
                        done.fetch_add(1, Ordering::Relaxed);
                    }
                })
            })
            .collect();
        let results: Vec<_> = workers.into_iter().map(ScopedJoinHandle::join).collect();
        is_over.store(true, Ordering::Relaxed);
        for result in results {
            result.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
        }
    });
}

fn watch(done: &AtomicU64, is_over: &AtomicBool) {
    let (mut last, mut idle) = (0, Duration::ZERO);
    while !is_over.load(Ordering::Relaxed) {
        std::thread::sleep(STEP);
        let now = done.load(Ordering::Relaxed);
        idle = if now == last {
            idle + STEP
        } else {
            Duration::ZERO
        };
        last = now;
        if idle >= LIMIT {
            eprintln!("the threads wait for each other after {now} operations");
            std::process::abort();
        }
    }
}
