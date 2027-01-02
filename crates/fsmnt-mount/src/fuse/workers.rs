//! The threads that answer requests at the same time.
//!
//! On Linux, `fuser` reads the requests on several threads, and each one answers
//! its own request. On the other systems it has one thread, because it refuses
//! another number there. That thread then hands the slow requests to a pool,
//! together with their reply objects.

use std::io;
use std::num::NonZero;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread;

/// The limits for the number of threads. The threads mostly wait for the source,
/// so a small computer also has a use for several.
const THREADS: std::ops::RangeInclusive<usize> = 8..=32;

/// Returns the number of requests to answer at the same time.
pub(super) fn count() -> usize {
    thread::available_parallelism()
        .map_or(1, NonZero::get)
        .clamp(*THREADS.start(), *THREADS.end())
}

type Job = Box<dyn FnOnce() + Send>;

/// Threads that end when the pool goes away.
pub(super) struct Pool {
    jobs: Sender<Job>,
}

impl Pool {
    pub(super) fn new(threads: usize) -> io::Result<Self> {
        let (jobs, receiver) = channel::<Job>();
        let receiver = Arc::new(Mutex::new(receiver));
        for index in 0..threads {
            let receiver = Arc::clone(&receiver);
            thread::Builder::new()
                .name(format!("fsmnt-fuse-{index}"))
                .spawn(move || work(&receiver))?;
        }
        Ok(Self { jobs })
    }

    /// Runs `job` on a free thread.
    pub(super) fn run(&self, job: impl FnOnce() + Send + 'static) {
        // The threads hold the other end as long as the pool exists. A dropped
        // reply object answers with an error.
        let _ = self.jobs.send(Box::new(job));
    }
}

fn work(jobs: &Mutex<Receiver<Job>>) {
    loop {
        // The guard goes away at the end of this statement, before the work.
        let job = jobs.lock().unwrap().recv();
        let Ok(job) = job else {
            return;
        };
        job();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;

    /// With fewer threads, the jobs would wait for each other forever.
    #[test]
    fn the_jobs_run_at_the_same_time() {
        let pool = Pool::new(4).expect("start the threads");
        let barrier = Arc::new(Barrier::new(5));
        for _ in 0..4 {
            let barrier = Arc::clone(&barrier);
            pool.run(move || {
                barrier.wait();
            });
        }
        barrier.wait();
    }
}
