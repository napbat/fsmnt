//! Behavior without memory and with a small stack.

use std::cell::Cell;

use fs_apfs::{ApfsAttributeChange, ApfsError, ApfsNewKind, ApfsWriter, Result};
use fsmnt_testkit::{SharedImage, checked_locks, fail_each_allocation, stack_depth};

use crate::check::check;
use crate::support::{FILLED, NEW, TIME, bytes, empty, open};

const LONG: &str = "Gr\u{f6}\u{df}e: a name whose case folding needs the stack";

static DATA: [u8; 20_000] = [7; 20_000];

/// A volume with several levels in its catalog, and a snapshot.
fn image() -> SharedImage {
    SharedImage::new(empty(FILLED[2]))
}

fn is_out_of_memory(error: &ApfsError) -> bool {
    match error {
        ApfsError::OutOfMemory => true,
        ApfsError::Io(error) => fsmnt_testkit::is_out_of_memory(error),
        _ => false,
    }
}

type Step = fn(&ApfsWriter<SharedImage>) -> Result<()>;

/// Each operation. A failed one changes nothing, so the program can try it again.
const STEPS: [(&str, Step); 16] = [
    ("create a directory", |volume| {
        volume.create("d", ApfsNewKind::Directory, &NEW)
    }),
    ("create a file", |volume| {
        volume.create_file("d/f", &NEW).map(drop)
    }),
    ("write", |volume| {
        let file = volume.open("d/f")?;
        volume.write(&file, 3000, &DATA, TIME).map(drop)
    }),
    ("flush", ApfsWriter::flush),
    ("read", |volume| {
        let file = volume.open("d/f")?;
        volume.read(&file, 0, &mut [0; 15_000]).map(drop)
    }),
    ("overwrite", |volume| {
        let file = volume.open("d/f")?;
        volume.write(&file, 100, &DATA[..700], TIME).map(drop)
    }),
    ("rename", |volume| volume.rename("d/f", LONG, false, TIME)),
    ("link", |volume| volume.create_link(LONG, "new link", TIME)),
    ("symbolic link", |volume| {
        volume.create("s", ApfsNewKind::SymbolicLink(b"target"), &NEW)
    }),
    ("attributes", |volume| {
        volume.set_attributes("s", &ApfsAttributeChange::default(), TIME)
    }),
    ("cut", |volume| {
        let file = volume.open("new link")?;
        volume.set_size(&file, 600, TIME)
    }),
    ("store an attribute", |volume| {
        let value = Some(&DATA[..3000]);
        volume
            .set_attribute("s", "name", value, |_| true, TIME)
            .map(drop)
    }),
    ("read attributes", |volume| volume.attributes("s").map(drop)),
    ("list", |volume| volume.visit_directory("/", |_, _| Ok(()))),
    ("change a clone", |volume| {
        let file = volume.open("adopt/clone")?;
        volume.write(&file, 5000, &DATA[..9000], TIME).map(drop)
    }),
    ("remove", |volume| volume.remove_file(LONG, TIME)),
];

#[test]
fn an_operation_without_memory_changes_nothing() {
    fail_each_allocation(
        image,
        |image| ApfsWriter::new(image, 0, false, checked_locks()).map(drop),
        is_out_of_memory,
    );
    // The container before the last two steps. So a step has changes in memory too.
    let mut before = image();
    let failures = Cell::new(0);
    for (index, (_, step)) in STEPS.iter().enumerate() {
        let (done, last) = match index.checked_sub(1) {
            None => (None, None),
            Some(last) => (
                last.checked_sub(1).map(|done| STEPS[done].1),
                Some(STEPS[last].1),
            ),
        };
        if let Some(done) = done {
            let mut volume = open(&before);
            done(&volume).expect("a step");
            volume.finish().expect("finish");
        }
        let start = bytes(&before);
        before = SharedImage::new(start.clone());
        fail_each_allocation(
            || {
                let volume = open(&SharedImage::new(start.clone()));
                if let Some(last) = last {
                    last(&volume).expect("a step");
                }
                Box::new(volume)
            },
            |volume| step(&volume).map_err(|error| (error, volume)),
            |(error, volume)| {
                // The failure is over, and it left nothing behind.
                step(volume).expect("try it again");
                volume.flush().expect("flush");
                // The check is slow.
                failures.set(failures.get() + 1);
                if failures.get() % 16 == 0 {
                    check(&bytes(volume.source()));
                }
                is_out_of_memory(error)
            },
        );
    }
}

#[test]
fn a_change_needs_a_small_stack() {
    let limit = if cfg!(debug_assertions) { 96 } else { 6 } * 1024;
    let source = image();
    let (volume, depth) = stack_depth(|| ApfsWriter::new(source, 0, false, checked_locks()));
    assert!(depth < limit, "open: {depth}");
    let volume = volume.expect("open");
    for (name, step) in STEPS {
        let (result, depth) = stack_depth(|| step(&volume));
        result.expect(name);
        // The test itself has a buffer of 15000 bytes for the read.
        let own = if name == "read" { 16 * 1024 } else { 0 };
        assert!(depth < limit + own, "{name}: {depth}");
    }
}
