//! Runs an operation under the conditions of a driver.

use core::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_vfs::{FsErrorKind, FsResult};

use super::{HEAP, console, stack};

/// How many operations used too much stack. The kernel goes on, to show all of them.
static TOO_DEEP: AtomicUsize = AtomicUsize::new(0);

/// The most stack that an operation may use. A thread of the Windows kernel has
/// 24 KiB, and one of Linux has 16 KiB, for all layers together.
#[derive(Clone, Copy)]
pub(super) enum Limit {
    /// The open of a volume. The system does it on a thread without other layers.
    Open = 12 * 1024,
    /// A request for an open volume.
    Request = 8 * 1024,
}

/// Returns the result of `operation`. Each of its allocations fails one time,
/// which must give an error and not stop the kernel.
pub(super) fn examine<T>(
    name: &str,
    limit: Limit,
    mut operation: impl FnMut() -> FsResult<T>,
) -> T {
    let (result, depth) = stack::depth(&mut operation);
    let result = result.unwrap_or_else(|error| panic!("{name}: {error}"));
    let mut number = 0;
    while fails(name, number, &mut operation).is_some() {
        number += 1;
    }
    report(name, limit, number, depth);
    result
}

/// What an operation did when one of its allocations failed.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Outcome {
    /// It can do without the memory.
    Done,
    OutOfMemory,
}

/// Runs `operation`, whose allocation `number` fails. Returns `None` if it has fewer
/// allocations.
pub(super) fn fails<T>(
    name: &str,
    number: usize,
    operation: impl FnOnce() -> FsResult<T>,
) -> Option<Outcome> {
    HEAP.watch(Some(number));
    let result = operation();
    let count = HEAP.stop();
    match result {
        Ok(_) => (count > number).then_some(Outcome::Done),
        Err(error) if error.kind() == FsErrorKind::OutOfMemory => Some(Outcome::OutOfMemory),
        Err(error) => panic!("{name}: without allocation {number}: {error}"),
    }
}

pub(super) fn report(name: &str, limit: Limit, allocations: usize, depth: usize) {
    console::print(format_args!(
        "  {name}: {allocations} allocations, {depth} bytes of stack"
    ));
    let limit = limit as usize;
    if depth > limit {
        console::print(format_args!(", but the limit is {limit}"));
        TOO_DEEP.fetch_add(1, Ordering::Relaxed);
    }
    console::print(format_args!("\n"));
}

/// Panics if an operation used too much stack.
pub(super) fn finish() {
    let count = TOO_DEEP.load(Ordering::Relaxed);
    assert_eq!(count, 0, "{count} operations use too much stack");
}
