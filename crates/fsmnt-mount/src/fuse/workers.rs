//! The threads that answer requests at the same time.
//!
//! On Linux, `fuser` reads the requests on several threads, and each one answers
//! its own request. On the other systems it has one thread, because it refuses
//! another number there. That thread then hands each request that uses the filesystem
//! to a pool, together with its reply object.

use std::io;
use std::num::NonZero;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

/// The limits for the number of threads. The threads mostly wait for the source, so a
/// small computer also has a use for several. A read waits only if slow writes keep all
/// of them.
const THREADS: std::ops::RangeInclusive<usize> = 16..=32;

/// Returns the number of requests to answer at the same time.
pub(super) fn count() -> usize {
    thread::available_parallelism()
        .map_or(1, NonZero::get)
        .clamp(*THREADS.start(), *THREADS.end())
}

type Job = Box<dyn FnOnce() + Send>;

/// Threads that end with the pool. The drop waits for the jobs.
pub(super) struct Pool {
    /// `None` only during the drop.
    jobs: Option<Sender<Job>>,
    threads: Vec<JoinHandle<()>>,
}

impl Pool {
    pub(super) fn new(threads: usize) -> io::Result<Self> {
        let (jobs, receiver) = channel::<Job>();
        let receiver = Arc::new(Mutex::new(receiver));
        let threads = (0..threads).map(|index| {
            let receiver = Arc::clone(&receiver);
            thread::Builder::new()
                .name(format!("fsmnt-fuse-{index}"))
                .spawn(move || work(&receiver))
        });
        Ok(Self {
            threads: threads.collect::<io::Result<_>>()?,
            jobs: Some(jobs),
        })
    }

    /// Runs `job` on a free thread.
    pub(super) fn run(&self, job: impl FnOnce() + Send + 'static) {
        // The threads hold the other end as long as the pool exists. A dropped
        // reply object answers with an error.
        if let Some(jobs) = &self.jobs {
            let _ = jobs.send(Box::new(job));
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.jobs = None;
        for thread in self.threads.drain(..) {
            // The panic of a job is in the log already.
            let _ = thread.join();
        }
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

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

    /// A write that the kernel sent before the end of the mount must reach the source.
    #[test]
    fn the_drop_waits_for_the_jobs() {
        let pool = Pool::new(2).expect("start the threads");
        let done = Arc::new(AtomicUsize::new(0));
        for _ in 0..6 {
            let done = Arc::clone(&done);
            pool.run(move || {
                thread::sleep(Duration::from_millis(5));
                done.fetch_add(1, Ordering::Relaxed);
            });
        }
        drop(pool);
        assert_eq!(done.load(Ordering::Relaxed), 6);
    }
}
