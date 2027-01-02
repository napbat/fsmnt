//! Failed allocations on command.

use std::alloc::{GlobalAlloc, Layout, System};
use std::backtrace::Backtrace;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::fmt::Debug;
use std::process::{Command, Output};

/// The name of the operation that a child process examines, and its call number.
const OPERATION: &str = "FSMNT_TESTKIT_OPERATION";
/// The one allocation that a child process makes fail. Without it, the process
/// goes through all of them.
const ALLOCATION: &str = "FSMNT_TESTKIT_ALLOCATION";
const CASE: &str = "fsmnt-testkit: allocation ";
/// The end of the type name of a closure. The name of its function comes before.
const CLOSURE: &str = "::{{closure}}";
const DONE: &str = "fsmnt-testkit: complete ";

/// The allocator of the system, which can also fail.
///
/// Install it in a test binary for [`fail_each_allocation`] and
/// [`count_allocations`]:
///
/// ```
/// #[global_allocator]
/// static ALLOCATOR: fsmnt_testkit::FailingAllocator = fsmnt_testkit::FailingAllocator;
/// # let (_, count) = fsmnt_testkit::count_allocations(|| Box::new(1));
/// # assert_eq!(count, 1);
/// ```
#[derive(Clone, Copy, Debug)]
pub struct FailingAllocator;

/// What the allocator does for one thread.
#[derive(Clone, Copy)]
struct Watch {
    is_active: bool,
    /// The allocations since the start.
    count: usize,
    /// The number of the allocation that fails.
    fails_at: Option<usize>,
    /// Whether the failed allocation prints its place.
    is_traced: bool,
}

impl Watch {
    const OFF: Self = Self {
        is_active: false,
        count: 0,
        fails_at: None,
        is_traced: false,
    };
}

thread_local! {
    static WATCH: Cell<Watch> = const { Cell::new(Watch::OFF) };
    static CALLS: RefCell<HashMap<&'static str, usize>> = RefCell::default();
}

/// Counts an allocation, and returns whether it must fail.
fn must_fail(size: usize) -> bool {
    // A thread that ends has no state, and no allocation of it must fail.
    WATCH
        .try_with(|state| {
            let mut watch = state.get();
            if !watch.is_active {
                return false;
            }
            let fails = watch.fails_at == Some(watch.count);
            watch.count += 1;
            if fails && watch.is_traced {
                // The trace also allocates.
                state.set(Watch::OFF);
                eprintln!("{size} bytes at\n{}", Backtrace::force_capture());
            }
            state.set(watch);
            fails
        })
        .unwrap_or(false)
}

#[expect(
    unsafe_code,
    reason = "a global allocator is an unsafe trait, and the only way to fail an allocation"
)]
// SAFETY: Each call goes to the allocator of the system without a change, or
// returns null, which tells the caller that the allocation failed. A failed
// `realloc` leaves the old memory as it is.
unsafe impl GlobalAlloc for FailingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if must_fail(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: The caller keeps the contract of `alloc`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if must_fail(layout.size()) {
            return std::ptr::null_mut();
        }
        // SAFETY: The caller keeps the contract of `alloc_zeroed`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, memory: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if must_fail(size) {
            return std::ptr::null_mut();
        }
        // SAFETY: The caller keeps the contract of `realloc`, and all memory of
        // this allocator comes from the system.
        unsafe { System.realloc(memory, layout, size) }
    }

    unsafe fn dealloc(&self, memory: *mut u8, layout: Layout) {
        // SAFETY: The caller keeps the contract of `dealloc`, and all memory of
        // this allocator comes from the system.
        unsafe { System.dealloc(memory, layout) }
    }
}

/// Runs `operation`, and returns its result and the number of its allocations.
/// Each growth of a collection counts. Other threads do not count.
///
/// # Panics
///
/// Panics if [`FailingAllocator`] is not the global allocator of the process.
pub fn count_allocations<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let ((), probe) = watch(None, false, || {
        drop(std::hint::black_box(Box::new(0_u8)));
    });
    assert_eq!(
        probe, 1,
        "the test binary needs `#[global_allocator] static ALLOCATOR: FailingAllocator`"
    );
    watch(None, false, operation)
}

fn watch<T>(fails_at: Option<usize>, is_traced: bool, operation: impl FnOnce() -> T) -> (T, usize) {
    WATCH.set(Watch {
        is_active: true,
        count: 0,
        fails_at,
        is_traced,
    });
    let result = operation();
    (result, WATCH.replace(Watch::OFF).count)
}

/// Shows that `operation` returns an error when any one of its allocations
/// fails. Returns the number of allocations of the complete operation.
///
/// The allocations of `setup` do not fail. `operation` runs again and again: the
/// first allocation fails, then the second one, and so on, until none fails. It
/// can also succeed without the memory. An error must be one for which
/// `is_out_of_memory` is true, and without a failed allocation there must be no
/// error.
///
/// An allocation that has no error, such as `Box::new`, stops the process. So the
/// cases run in a child process, which runs only the calling test. If it stops,
/// the message of this function has the place of the allocation.
///
/// Call this in the body of the test, with a closure for `setup` or `operation`:
/// the name of the test comes from the type of the closure.
///
/// ```no_run
/// # use fsmnt_parser_core::{io, memory::try_zeroed};
/// #[test]
/// fn a_table_without_memory_is_an_error() {
///     let count = fsmnt_testkit::fail_each_allocation(
///         || 512,
///         |length| try_zeroed(length).map_err(io::Error::from),
///         fsmnt_testkit::is_out_of_memory,
///     );
///     assert_eq!(count, 1);
/// }
/// ```
///
/// # Panics
///
/// Panics if a case stops the process or has a wrong result, or if
/// [`FailingAllocator`] is not the global allocator of the process.
pub fn fail_each_allocation<S, T, E: Debug>(
    mut setup: impl FnMut() -> S,
    mut operation: impl FnMut(S) -> Result<T, E>,
    is_out_of_memory: impl Fn(&E) -> bool,
) -> usize {
    let names = [
        std::any::type_name_of_val(&operation),
        std::any::type_name_of_val(&setup),
    ];
    let is_closure = |name: &&str| name.ends_with(CLOSURE);
    let name = names.into_iter().find(is_closure).unwrap_or(names[0]);
    let call = CALLS.with_borrow_mut(|calls| {
        let call = calls.entry(name).or_default();
        *call += 1;
        *call
    });
    let key = format!("{name} {call}");

    let input = setup();
    let (result, count) = count_allocations(|| operation(input));
    if let Err(error) = result {
        panic!("the operation fails with all its memory: {error:?}");
    }

    match std::env::var(OPERATION) {
        Err(_) => run_in_child(name, &key),
        Ok(wanted) if wanted == key => {
            let only = std::env::var(ALLOCATION).ok();
            let only = only.map(|number| number.parse().expect("the parent gives a number"));
            for number in only.map_or(0..usize::MAX, |number| number..number + 1) {
                let input = setup();
                eprintln!("{CASE}{number}");
                let (result, count) = watch(Some(number), only.is_some(), || operation(input));
                match result {
                    Err(error) => assert!(
                        count > number && is_out_of_memory(&error),
                        "the failed allocation {number} gives another error: {error:?}"
                    ),
                    Ok(_) if count <= number => break,
                    Ok(_) => {}
                }
            }
            eprintln!("{DONE}{key}");
            std::process::exit(0);
        }
        // The child process examines another operation of this test.
        Ok(_) => {}
    }
    count
}

/// Returns whether `error` says that the system has no memory.
#[must_use]
pub fn is_out_of_memory(error: &fsmnt_parser_core::io::Error) -> bool {
    fsmnt_parser_core::io_error_kind(error) == fsmnt_parser_core::ErrorKind::OutOfMemory
}

fn run_in_child(name: &str, key: &str) {
    let path = name.split(CLOSURE).next().unwrap_or(name);
    let test = path.split_once("::").map_or(path, |(_, test)| test);
    let run = |allocation: Option<&str>| -> (Output, String) {
        let mut command = Command::new(std::env::current_exe().expect("the path of the test"));
        command
            .args([test, "--exact", "--nocapture", "--include-ignored"])
            .env(OPERATION, key)
            .env_remove(ALLOCATION);
        if let Some(allocation) = allocation {
            command.env(ALLOCATION, allocation);
        }
        let output = command.output().expect("start the test again");
        let log = String::from_utf8_lossy(&output.stderr).into_owned();
        (output, log)
    };

    let (output, log) = run(None);
    if output.status.success() && log.contains(DONE) {
        return;
    }
    let mut cases = log.lines().filter_map(|line| line.strip_prefix(CASE));
    let Some(number) = cases.next_back() else {
        panic!(
            "the child process did not reach the operation; `setup` or `operation` must be a \
             closure in the body of the test `{test}`\n{}{log}",
            String::from_utf8_lossy(&output.stdout)
        );
    };
    let (_, trace) = run(Some(number));
    panic!("the operation does not survive that its allocation {number} fails:\n{trace}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[global_allocator]
    static ALLOCATOR: FailingAllocator = FailingAllocator;

    fn two_buffers() -> Result<(Vec<u8>, Vec<u8>), std::collections::TryReserveError> {
        let (mut first, mut second) = (Vec::new(), Vec::new());
        first.try_reserve(10)?;
        second.try_reserve(10)?;
        Ok((first, second))
    }

    #[test]
    fn each_allocation_fails_one_time() {
        for _ in 0..2 {
            let count = fail_each_allocation(|| (), |()| two_buffers(), |_| true);
            assert_eq!(count, 2);
        }
    }

    #[test]
    #[should_panic(expected = "does not survive that its allocation 2 fails")]
    fn an_abort_is_a_message_with_the_place() {
        fail_each_allocation(
            || (),
            |()| two_buffers().map(|buffers| (buffers, Box::new(std::hint::black_box(1)))),
            |_| true,
        );
    }

    #[test]
    #[should_panic(expected = "the failed allocation 0 gives another error")]
    fn a_wrong_error_is_a_failure() {
        fail_each_allocation(|| (), |()| two_buffers(), |_| false);
    }

    #[test]
    fn only_the_operation_counts() {
        let before = [1_u8];
        let (sum, count) = count_allocations(|| before.iter().sum::<u8>());
        assert_eq!((sum, count), (1, 0));
    }
}
