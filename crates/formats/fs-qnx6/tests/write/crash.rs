//! Stops and write errors at each write of a list of operations.

use std::sync::Mutex;

use fs_qnx6::io::{self, ReadAt, WriteAt};
use fs_qnx6::{Qnx6Error, Qnx6Writer, Result};
use fsmnt_testkit::checked_locks;

use crate::support::{Contents, LAYOUTS, NEW, TIME, check, pattern};

#[derive(Clone)]
enum Event {
    Write(u64, Vec<u8>),
    Flush,
}

/// A source that records each write, and can fail one of them.
struct Faulty(Mutex<State>);

struct State {
    image: Vec<u8>,
    events: Vec<Event>,
    fail_at: Option<usize>,
    /// Whether the write that fails still changes the source.
    is_late: bool,
    count: usize,
}

impl Faulty {
    fn new(image: Vec<u8>, fail_at: Option<usize>, is_late: bool) -> Self {
        Self(Mutex::new(State {
            image,
            events: Vec::new(),
            fail_at,
            is_late,
            count: 0,
        }))
    }
}

impl State {
    fn step(&mut self) -> bool {
        self.count += 1;
        self.fail_at == Some(self.count - 1)
    }
}

impl ReadAt for Faulty {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.lock().expect("lock").image.read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.0.lock().expect("lock").image.size()
    }
}

impl WriteAt for Faulty {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        let mut state = self.0.lock().expect("lock");
        let fails = state.step();
        if !fails || state.is_late {
            let start = usize::try_from(offset).expect("a small image");
            state.image[start..start + data.len()].copy_from_slice(data);
            state.events.push(Event::Write(offset, data.to_vec()));
        }
        if fails {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(data.len())
    }

    fn flush(&self) -> io::Result<()> {
        let mut state = self.0.lock().expect("lock");
        if state.step() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        state.events.push(Event::Flush);
        Ok(())
    }
}

/// Runs operations that use each path of the writer. An operation can fail, and the
/// others go on.
fn run(volume: &Qnx6Writer<Faulty>) -> Vec<Qnx6Error> {
    type Step = fn(&Qnx6Writer<Faulty>) -> Result<()>;
    const LONG: &[u8] = b"one/a file with a name that is long";
    fn fill(volume: &Qnx6Writer<Faulty>, path: &[u8], seed: u8) -> Result<()> {
        let file = volume.create_file(path, &NEW)?;
        volume.write(&file, 0, &pattern(seed, 2500), TIME)?;
        volume.write(&file, 14_000, &pattern(seed, 1000), TIME)?;
        Ok(())
    }
    let steps: [Step; 17] = [
        |volume| volume.create_directory(b"one", &NEW),
        |volume| volume.create_directory(b"one/below", &NEW),
        |volume| fill(volume, b"first", 1),
        Qnx6Writer::flush,
        |volume| fill(volume, LONG, 2),
        |volume| {
            for number in 0..20 {
                volume.create_file(format!("one/{number}").as_bytes(), &NEW)?;
            }
            volume.flush()
        },
        |volume| {
            let file = volume.open(b"first")?;
            volume.set_size(&file, 1000, TIME)?;
            volume.set_size(&file, 6000, TIME)?;
            volume.write(&file, 500, &pattern(9, 1000), TIME)?;
            Ok(())
        },
        Qnx6Writer::flush,
        |volume| volume.rename(b"one/below", b"moved", false, TIME),
        |volume| volume.rename(b"first", b"moved/first", false, TIME),
        |volume| {
            fill(volume, b"new", 3)?;
            volume.rename(b"new", LONG, true, TIME)
        },
        Qnx6Writer::flush,
        |volume| {
            let file = volume.open(LONG)?;
            volume.remove_file(LONG, TIME)?;
            volume.write(&file, 5000, b"more", TIME)?;
            volume.flush()
        },
        |volume| volume.create_link(b"one/3", b"link", TIME),
        |volume| volume.create_symbolic_link(b"symbolic", b"one/3", &NEW),
        |volume| {
            volume.create_directory(b"gone", &NEW)?;
            volume.flush()?;
            volume.remove_directory(b"gone", TIME)
        },
        Qnx6Writer::flush,
    ];
    steps.iter().filter_map(|step| step(volume).err()).collect()
}

fn open(source: Faulty) -> Qnx6Writer<Faulty> {
    Qnx6Writer::new(source, checked_locks()).expect("open for writes")
}

/// Writes only some bytes, as a device does when the power goes.
fn apply(image: &mut [u8], event: &Event) {
    if let Event::Write(offset, data) = event {
        let offset = usize::try_from(*offset).expect("a small image");
        image[offset..offset + data.len()].copy_from_slice(data);
    }
}

#[test]
fn a_stop_leaves_the_last_snapshot() {
    for layout in LAYOUTS {
        let mut image = layout.build();
        let volume = open(Faulty::new(image.clone(), None, false));
        let errors = run(&volume);
        assert!(errors.is_empty(), "{errors:?}");
        let events = volume.source().0.lock().expect("lock").events.clone();
        let end = volume.source().0.lock().expect("lock").image.clone();

        // The snapshot can change only with the write of a superblock.
        let mut last = check(&image);
        let mut snapshots = 1;
        // The writes since the last flush can get to the source in any order.
        let mut open_writes: Vec<Event> = Vec::new();
        for event in &events {
            match event {
                Event::Flush => {
                    for event in open_writes.drain(..) {
                        apply(&mut image, &event);
                    }
                    let now = check(&image);
                    if now != last {
                        snapshots += 1;
                        last = now;
                    }
                }
                Event::Write(offset, _) => {
                    let is_superblock = *offset < 0x3000 || *offset == image.len() as u64 - 0x1000;
                    assert!(
                        !is_superblock || open_writes.is_empty(),
                        "a flush is missing"
                    );
                    open_writes.push(event.clone());
                    if !is_superblock {
                        // Only this write, without the ones before it.
                        let mut partial = image.clone();
                        apply(&mut partial, event);
                        assert_eq!(check(&partial), last);
                    }
                }
            }
        }
        assert!(snapshots >= 6, "{snapshots}");
        assert!(image == end);
    }
}

#[test]
fn a_write_error_keeps_the_changes_for_the_next_snapshot() {
    let layout = LAYOUTS[1];
    let complete = {
        let volume = open(Faulty::new(layout.build(), None, false));
        run(&volume);
        check(&volume.source().0.lock().expect("lock").image)
    };
    for is_late in [false, true] {
        let mut fail_at = 0;
        let mut same: u32 = 0;
        loop {
            let mut volume = open(Faulty::new(layout.build(), Some(fail_at), is_late));
            let errors = run(&volume);
            assert!(errors.len() <= 1, "{errors:?}");
            volume.finish().expect("finish");
            let state = volume.source().0.lock().expect("lock");
            let found: Contents = check(&state.image);
            same += u32::from(found == complete);
            if state.count <= fail_at {
                assert_eq!(found, complete);
                break;
            }
            fail_at += 1;
        }
        assert!(fail_at > 100);
        // A failed snapshot loses no change.
        assert!(same as usize > fail_at / 2, "{same} of {fail_at}");
    }
}
