//! Crashes and device errors after each write.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use fsmnt_testkit::{Random, SharedImage, checked_locks};

use super::check::{check, check_crashed};
use super::format::{LAYOUTS, Layout};
use super::model::{NEW, Runner, pattern, time};
use super::volume::read;
use crate::io::{self, ReadAt, WriteAt};
use crate::{BtrfsError, BtrfsWriter};

enum Event {
    Write {
        device: usize,
        offset: u64,
        data: Vec<u8>,
    },
    Flush {
        device: usize,
    },
}

/// A device that records each write, and can fail one of them.
#[derive(Clone)]
struct Recorder {
    device: usize,
    image: SharedImage,
    events: Arc<Mutex<Vec<Event>>>,
    /// The number of writes until one fails.
    left: Arc<AtomicUsize>,
}

impl Recorder {
    fn all(images: &[SharedImage]) -> Vec<Self> {
        let events = Arc::new(Mutex::default());
        let left = Arc::new(AtomicUsize::new(usize::MAX));
        let devices = images.iter().enumerate().map(|(device, image)| Self {
            device,
            image: image.clone(),
            events: Arc::clone(&events),
            left: Arc::clone(&left),
        });
        devices.collect()
    }

    fn step(&self, event: Event) -> io::Result<()> {
        if self.left.fetch_sub(1, Ordering::Relaxed) == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.events.lock().unwrap().push(event);
        Ok(())
    }
}

impl ReadAt for Recorder {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.image.read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.image.size()
    }
}

impl WriteAt for Recorder {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        self.step(Event::Write {
            device: self.device,
            offset,
            data: data.to_vec(),
        })?;
        self.image.write_at(offset, data)
    }

    fn flush(&self) -> io::Result<()> {
        self.step(Event::Flush {
            device: self.device,
        })
    }
}

pub(super) fn copy(images: &[SharedImage]) -> Vec<SharedImage> {
    let copies = images.iter().map(|image| {
        let mut bytes = vec![0; usize::try_from(image.size().unwrap()).unwrap()];
        image.read_exact_at(0, &mut bytes).unwrap();
        SharedImage::new(bytes)
    });
    copies.collect()
}

/// Small devices, because each test copies them many times.
fn small(layout: Layout) -> Layout {
    Layout {
        size: [16, 48, 96][layout.node_size >> 15],
        ..layout
    }
}

/// Runs a crash after each write, and calls `visit` with the devices then.
pub(super) fn volumes_after_a_crash(
    layout: Layout,
    seed: u64,
    visit: &mut dyn FnMut(&[SharedImage]),
) {
    crash_after_each_write(small(layout), seed, (3, 15), visit);
}

fn crash_after_each_write(
    layout: Layout,
    seed: u64,
    (commits, steps): (usize, usize),
    visit: &mut dyn FnMut(&[SharedImage]),
) {
    let images = layout.format();
    let base = copy(&images);
    let recorders = Recorder::all(&images);
    let events = Arc::clone(&recorders[0].events);
    let volume = BtrfsWriter::new(recorders, checked_locks()).unwrap();
    let mut runner = Runner::new(&volume, read(&images, 5), seed);
    runner.largest = 20_000;
    // The model at the end of each commit, and the number of events until then.
    let mut states = vec![(0, runner.model.clone())];
    for _ in 0..commits {
        for _ in 0..steps {
            runner.step().unwrap();
            if volume.metadata.share().has_changes {
                continue;
            }
            // The operation was a commit.
            let count = events.lock().unwrap().len();
            if states.last().unwrap().0 < count {
                states.push((count, runner.model.clone()));
            }
        }
        volume.flush().unwrap();
        states.push((events.lock().unwrap().len(), runner.model.clone()));
    }

    let events = events.lock().unwrap();
    let mut random = Random::new(seed);
    // The writes that are on the devices for sure, and the other ones.
    let durable = base;
    let mut pending: Vec<usize> = Vec::new();
    for count in 0..=events.len() {
        let state = states.iter().rposition(|(end, _)| *end <= count).unwrap();
        let allowed = &states[state..states.len().min(state + 2)];
        let mut check_crash = |kept: &dyn Fn(usize) -> bool| {
            let images = copy(&durable);
            for &index in pending.iter().filter(|index| kept(**index)) {
                apply(&images, &events[index]);
            }
            check_crashed(&images);
            visit(&images);
            let found = read(&images, 5);
            let differences: Vec<_> = allowed
                .iter()
                .map(|(_, model)| model.difference(&found))
                .collect();
            assert!(
                differences.iter().any(Option::is_none),
                "{layout:?}, {seed}, after {count} events: {differences:?}"
            );
        };
        check_crash(&|_| true);
        if pending.len() > 1 {
            // A device can lose any writes since its last flush.
            let lost = random.next() | random.next();
            check_crash(&|index| lost >> (index % 64) & 1 == 0);
        }
        match events.get(count) {
            Some(Event::Write { .. }) => pending.push(count),
            Some(Event::Flush { device: flushed }) => pending.retain(|&index| {
                let is_flushed =
                    matches!(&events[index], Event::Write { device, .. } if device == flushed);
                if is_flushed {
                    apply(&durable, &events[index]);
                }
                !is_flushed
            }),
            None => {}
        }
    }
}

fn apply(images: &[SharedImage], event: &Event) {
    if let Event::Write {
        device,
        offset,
        data,
    } = event
    {
        images[*device].write_all_at(*offset, data).unwrap();
    }
}

#[test]
fn a_crash_leaves_the_state_of_a_commit() {
    for (seed, layout) in LAYOUTS.into_iter().enumerate() {
        crash_after_each_write(small(layout), seed as u64, (2, 12), &mut |_| {});
    }
}

#[test]
#[ignore = "only for a long search"]
fn many_crashes_leave_the_state_of_a_commit() {
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= 90 {
                        break;
                    }
                    let layout = small(LAYOUTS[seed % LAYOUTS.len()]);
                    crash_after_each_write(layout, seed as u64 + 50, (4, 30), &mut |_| {});
                }
            });
        }
    });
}

/// A device error is an error of the request, and the next one tries again.
#[test]
fn a_device_error_loses_no_change() {
    for layout in LAYOUTS {
        let layout = small(layout);
        let mut fails_at = 0;
        loop {
            let images = layout.format();
            let recorders = Recorder::all(&images);
            let left = Arc::clone(&recorders[0].left);
            let volume = BtrfsWriter::new(recorders, checked_locks()).unwrap();
            let file = volume.create_file("file", &NEW, time(1)).unwrap();
            volume
                .write(&file, 0, &pattern(1, 20_000), time(2))
                .unwrap();
            volume.flush().unwrap();

            left.store(fails_at, Ordering::Relaxed);
            let written = volume.write(&file, 5000, &pattern(2, 9000), time(3));
            let flushed = volume.flush();
            let errors = [written.as_ref().err(), flushed.as_ref().err()];
            let has_failed = errors.iter().any(Option::is_some);
            for error in errors.into_iter().flatten() {
                assert!(matches!(error, BtrfsError::Io(_)), "{error:?}");
            }

            left.store(usize::MAX, Ordering::Relaxed);
            // The failed commit is also the base of the next changes.
            volume
                .write(&file, 30_000, &pattern(3, 5000), time(4))
                .unwrap();
            volume.finish(time(5)).unwrap();
            check(&images);
            let mut expected = pattern(1, 20_000);
            if written.is_ok() {
                expected[5000..14_000].copy_from_slice(&pattern(2, 9000));
            }
            expected.resize(30_000, 0);
            expected.extend(pattern(3, 5000));
            let mut found = vec![0; 40_000];
            let count = volume.read(&file, 0, &mut found).unwrap();
            assert!(
                found[..count] == expected,
                "{layout:?}, the write {fails_at}"
            );
            if !has_failed {
                break;
            }
            fails_at += 1;
        }
        assert!(fails_at > 5);
    }
}
