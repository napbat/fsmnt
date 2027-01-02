//! Stops and write errors at each write of a list of operations.

use std::sync::Mutex;

use fs_apfs::io::{self, ReadAt, WriteAt};
use fs_apfs::{ApfsError, ApfsNewKind, ApfsWriter, Result};
use fsmnt_testkit::checked_locks;

use crate::check::{Contents, check, contents, snapshots};
use crate::support::{FILLED, NEW, SENSITIVE, SMALL, TIME, empty, pattern};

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
fn run(volume: &ApfsWriter<Faulty>) -> Vec<ApfsError> {
    type Step = fn(&ApfsWriter<Faulty>) -> Result<()>;
    const LONG: &str = "one/a file with a name that is long";
    fn create_directory(volume: &ApfsWriter<Faulty>, path: &str) -> Result<()> {
        volume.create(path, ApfsNewKind::Directory, &NEW)
    }
    fn fill(volume: &ApfsWriter<Faulty>, path: &str, seed: u8) -> Result<()> {
        let file = volume.create_file(path, &NEW)?;
        volume.write(&file, 0, &pattern(seed, 2500), TIME)?;
        volume.write(&file, 40_000, &pattern(seed, 1000), TIME)?;
        Ok(())
    }
    let steps: [Step; 17] = [
        |volume| create_directory(volume, "one"),
        |volume| create_directory(volume, "one/below"),
        |volume| fill(volume, "first", 1),
        ApfsWriter::flush,
        |volume| fill(volume, LONG, 2),
        |volume| {
            for number in 0..20 {
                volume.create_file(&format!("one/{number}"), &NEW)?;
            }
            volume.flush()
        },
        |volume| {
            let file = volume.open("first")?;
            volume.set_size(&file, 1000, TIME)?;
            volume.set_size(&file, 9000, TIME)?;
            volume.write(&file, 500, &pattern(9, 1000), TIME)?;
            Ok(())
        },
        ApfsWriter::flush,
        |volume| volume.rename("one/below", "moved", false, TIME),
        |volume| volume.rename("first", "moved/first", false, TIME),
        |volume| {
            fill(volume, "new", 3)?;
            volume.rename("new", LONG, true, TIME)
        },
        ApfsWriter::flush,
        |volume| {
            let file = volume.open(LONG)?;
            volume.remove_file(LONG, TIME)?;
            volume.write(&file, 5000, b"more", TIME)?;
            volume.flush()
        },
        |volume| volume.create_link("one/3", "new link", TIME),
        |volume| volume.create("symbolic", ApfsNewKind::SymbolicLink(b"one/3"), &NEW),
        |volume| {
            create_directory(volume, "gone")?;
            volume.flush()?;
            volume.remove_directory("gone", TIME)
        },
        ApfsWriter::flush,
    ];
    steps.iter().filter_map(|step| step(volume).err()).collect()
}

fn open(source: Faulty) -> ApfsWriter<Faulty> {
    ApfsWriter::new(source, 0, true, checked_locks()).expect("open for writes")
}

/// Writes only some bytes, as a device does when the power goes.
fn apply(image: &mut [u8], event: &Event) {
    if let Event::Write(offset, data) = event {
        let offset = usize::try_from(*offset).expect("a small image");
        image[offset..offset + data.len()].copy_from_slice(data);
    }
}

/// Whether an event writes a superblock of the container.
fn is_superblock(event: &Event) -> bool {
    matches!(event, Event::Write(_, data) if data[32..36] == *b"NXSB")
}

#[test]
fn a_stop_leaves_the_last_checkpoint() {
    for name in [SMALL, SENSITIVE, FILLED[0], FILLED[2]] {
        let mut image = empty(name);
        let frozen = snapshots(&image);
        let mut volume = open(Faulty::new(image.clone(), None, false));
        let errors = run(&volume);
        assert!(errors.is_empty(), "{errors:?}");
        volume.finish().expect("finish");
        let events = volume.source().0.lock().expect("lock").events.clone();
        let end = volume.source().0.lock().expect("lock").image.clone();

        // What the volume has can change only with the write of a superblock.
        let mut last = check(&image);
        let mut checkpoints = 0;
        // The writes since the last flush can get to the source in any order.
        let mut open_writes: Vec<Event> = Vec::new();
        for event in &events {
            match event {
                Event::Flush => {
                    for event in open_writes.drain(..) {
                        apply(&mut image, &event);
                    }
                    let now = check(&image);
                    checkpoints += u32::from(now != last);
                    last = now;
                }
                Event::Write(offset, data) if is_superblock(event) => {
                    assert!(open_writes.is_empty(), "a flush is missing");
                    // Only a part of it. The reader needs the first one for the geometry,
                    // and a drive writes its 4096 bytes in one step.
                    if *offset > 0 {
                        let mut partial = image.clone();
                        apply(&mut partial, &Event::Write(*offset, data[..64].to_vec()));
                        assert_eq!(contents(&partial), last);
                    }
                    open_writes.push(event.clone());
                }
                Event::Write(..) => {
                    // Only this write, without the ones before it.
                    let mut partial = image.clone();
                    apply(&mut partial, event);
                    assert_eq!(check(&partial), last);
                    open_writes.push(event.clone());
                }
            }
        }
        assert!(checkpoints >= 5, "{checkpoints}");
        assert!(image == end);
        assert_eq!(snapshots(&image), frozen);
    }
}

#[test]
fn a_write_error_keeps_the_changes_for_the_next_checkpoint() {
    let complete = {
        let volume = open(Faulty::new(empty(SENSITIVE), None, false));
        run(&volume);
        check(&volume.source().0.lock().expect("lock").image)
    };
    for is_late in [false, true] {
        let mut fail_at = 0;
        let mut same: u32 = 0;
        loop {
            let mut volume = open(Faulty::new(empty(SENSITIVE), Some(fail_at), is_late));
            let errors = run(&volume);
            assert!(errors.len() <= 1, "{errors:?}");
            // This can have the error too.
            if volume.finish().is_err() {
                volume.finish().expect("finish");
            }
            let state = volume.source().0.lock().expect("lock");
            let found: Contents = check(&state.image);
            same += u32::from(found == complete);
            if state.count <= fail_at {
                assert_eq!(found, complete);
                break;
            }
            fail_at += 1;
        }
        assert!(fail_at > 60, "{fail_at}");
        // A failed checkpoint loses no change.
        assert!(same as usize > fail_at / 2, "{same} of {fail_at}");
    }
}
