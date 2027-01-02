//! The stack that an operation needs.

/// The bytes that the measurement fills. An operation cannot use more.
const PAINTED: usize = 4 * 1024 * 1024;
/// The bytes next to the frame of the caller that stay as they are, because the
/// code that fills the stack uses them itself.
const MARGIN: usize = 2048;
const WORD: usize = size_of::<u64>();
/// A value that a program writes rarely.
const PAINT: u64 = 0xA5C3_5A3C_96E1_7B2D;

/// Runs `operation` in a new thread, and returns its result and the bytes of
/// stack that it used.
///
/// The thread fills its stack with a pattern first. The result counts to the
/// deepest byte that changed, and is at least 2048. A build without optimization
/// uses much more stack than a release build: compare with a limit that fits the
/// profile.
///
/// # Panics
///
/// Panics if the operation panics or uses more than 4 MiB.
pub fn stack_depth<T: Send>(operation: impl FnOnce() -> T + Send) -> (T, usize) {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(PAINTED + 1024 * 1024)
            .spawn_scoped(scope, || measure(operation))
            .expect("start a thread")
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

#[inline(never)]
fn measure<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let anchor = 0_u64;
    let base = (&raw const *std::hint::black_box(&anchor)).expose_provenance();
    let top = base - MARGIN;
    paint(top);
    let result = call(operation);
    let untouched = count_paint(top - PAINTED);
    assert_ne!(untouched, 0, "the operation uses more than 4 MiB of stack");
    (result, MARGIN + PAINTED - untouched)
}

/// Keeps the frame of the operation out of the one of `measure`, which the
/// pattern does not cover.
#[inline(never)]
fn call<T>(operation: impl FnOnce() -> T) -> T {
    operation()
}

/// Fills the stack below `top`, from high to low addresses: the system adds pages
/// to a stack only in this order.
#[expect(unsafe_code, reason = "only a raw pointer reaches the unused stack")]
#[inline(never)]
fn paint(top: usize) {
    let mut address = top;
    while address > top - PAINTED {
        address -= WORD;
        let word = std::ptr::with_exposed_provenance_mut::<u64>(address);
        // SAFETY: The address is aligned and in the stack of this thread, which is
        // 1 MiB larger than the painted part. It is `MARGIN` bytes below the frame
        // of the caller. This frame and the ones of the functions that it calls
        // need less, so no live value is there.
        unsafe { word.write_volatile(PAINT) };
    }
}

/// Returns how many bytes from `bottom` still have the pattern.
#[expect(unsafe_code, reason = "only a raw pointer reaches the unused stack")]
fn count_paint(bottom: usize) -> usize {
    let mut count = 0;
    while count < PAINTED {
        let word = std::ptr::with_exposed_provenance::<u64>(bottom + count);
        // SAFETY: The address is aligned, and `paint` wrote a value to it. Each
        // bit pattern is a valid `u64`.
        if unsafe { word.read_volatile() } != PAINT {
            break;
        }
        count += WORD;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn use_stack<const LENGTH: usize>() -> u8 {
        let bytes = std::hint::black_box([1_u8; LENGTH]);
        bytes[LENGTH / 2]
    }

    #[test]
    fn the_depth_contains_the_arrays_of_the_operation() {
        let (result, small) = stack_depth(use_stack::<64>);
        assert_eq!(result, 1);
        let (_, large) = stack_depth(use_stack::<200_000>);
        assert!(small < 20_000, "{small}");
        assert!((200_000..900_000).contains(&large), "{large}");
    }

    #[test]
    #[should_panic(expected = "from the operation")]
    fn a_panic_goes_to_the_caller() {
        stack_depth(|| panic!("from the operation"));
    }
}
