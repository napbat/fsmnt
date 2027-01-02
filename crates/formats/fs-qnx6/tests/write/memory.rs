//! Behavior without memory and with a small stack.

use fs_qnx6::{Qnx6AttributeChange, Qnx6Error, Qnx6Writer, Result};
use fsmnt_testkit::{SharedImage, checked_locks, fail_each_allocation, stack_depth};

use crate::support::{LAYOUTS, NEW, TIME, check};
use crate::volume::bytes;

const LONG: &[u8] = b"a name with more than 27 bytes in it";

static DATA: [u8; 20_000] = [7; 20_000];

/// The volume with two levels in its inode tree.
fn image() -> SharedImage {
    SharedImage::new(LAYOUTS[4].build())
}

fn is_out_of_memory(error: &Qnx6Error) -> bool {
    match error {
        Qnx6Error::AllocationFailed => true,
        Qnx6Error::Io(error) => fsmnt_testkit::is_out_of_memory(error),
        _ => false,
    }
}

type Step = fn(&Qnx6Writer<SharedImage>) -> Result<()>;

/// Each operation. A failed one changes nothing, so the program can try it again.
const STEPS: [(&str, Step); 13] = [
    ("create a directory", |volume| {
        volume.create_directory(b"d", &NEW)
    }),
    ("create a file", |volume| {
        volume.create_file(b"d/f", &NEW).map(drop)
    }),
    ("write", |volume| {
        let file = volume.open(b"d/f")?;
        volume.write(&file, 3000, &DATA, TIME).map(drop)
    }),
    ("flush", Qnx6Writer::flush),
    ("read", |volume| {
        let file = volume.open(b"d/f")?;
        volume.read(&file, 0, &mut [0; 15_000]).map(drop)
    }),
    ("overwrite", |volume| {
        let file = volume.open(b"d/f")?;
        volume.write(&file, 100, &DATA[..700], TIME).map(drop)
    }),
    ("rename", |volume| volume.rename(b"d/f", LONG, false, TIME)),
    ("link", |volume| volume.create_link(LONG, b"link", TIME)),
    ("symbolic link", |volume| {
        volume.create_symbolic_link(b"s", b"target", &NEW)
    }),
    ("attributes", |volume| {
        volume.set_attributes(b"s", &Qnx6AttributeChange::default(), TIME)
    }),
    ("cut", |volume| {
        let file = volume.open(b"link")?;
        volume.set_size(&file, 600, TIME)
    }),
    ("list", |volume| volume.read_directory(b"/").map(drop)),
    ("remove", |volume| volume.remove_file(LONG, TIME)),
];

#[test]
fn an_operation_without_memory_changes_nothing() {
    fail_each_allocation(
        image,
        |image| Qnx6Writer::new(image, checked_locks()).map(drop),
        is_out_of_memory,
    );
    for (index, (_, step)) in STEPS.iter().enumerate() {
        fail_each_allocation(
            || {
                let volume = Qnx6Writer::new(image(), checked_locks()).expect("open");
                for (name, step) in &STEPS[..index] {
                    step(&volume).expect(name);
                }
                Box::new(volume)
            },
            |volume| step(&volume).map_err(|error| (error, volume)),
            |(error, volume)| {
                // The failure is over, and it left nothing behind.
                step(volume).expect("try it again");
                volume.flush().expect("flush");
                check(&bytes(volume.source()));
                is_out_of_memory(error)
            },
        );
    }
}

#[test]
fn a_change_needs_a_small_stack() {
    let limit = if cfg!(debug_assertions) { 96 } else { 6 } * 1024;
    let source = image();
    let (volume, depth) = stack_depth(|| Qnx6Writer::new(source, checked_locks()));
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
