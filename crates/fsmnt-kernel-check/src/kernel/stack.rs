//! The stack of the kernel, and how much of it an operation needs.

#![expect(unsafe_code, reason = "only a raw pointer reaches the unused stack")]

use core::cell::UnsafeCell;
use core::hint::black_box;

pub(super) const STACK_SIZE: usize = 128 * 1024;
/// The bytes below the caller that the measurement uses itself.
const MARGIN: usize = 512;
/// A value that a program writes rarely.
const PAINT: u64 = 0xA5C3_5A3C_96E1_7B2D;

#[repr(C, align(4096))]
pub(super) struct Stack(UnsafeCell<[u64; STACK_SIZE / 8]>);

// SAFETY: The processor uses the stack. This module reaches only the words below
// the frames that are in use.
unsafe impl Sync for Stack {}

pub(super) static STACK: Stack = Stack(UnsafeCell::new([0; STACK_SIZE / 8]));

/// Runs `operation`, and returns its result and the bytes of stack that it used.
/// Interrupts are off, so nothing else uses the stack.
#[inline(never)]
pub(super) fn depth<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let anchor = 0_u64;
    let bottom = STACK.0.get().cast::<u64>();
    let here = (&raw const *black_box(&anchor)).addr() - MARGIN;
    let words = (here - bottom.addr()) / size_of::<u64>();
    for index in (0..words).rev() {
        // SAFETY: The word is in the stack, and `MARGIN` bytes below the frame of
        // this function. So no live value is there.
        unsafe { bottom.add(index).write_volatile(PAINT) };
    }
    let result = call(operation);
    let untouched = (0..words)
        // SAFETY: The word is in the stack, and the loop above wrote it.
        .take_while(|&index| unsafe { bottom.add(index).read_volatile() } == PAINT)
        .count();
    assert_ne!(untouched, 0, "the operation uses the complete stack");
    (result, MARGIN + (words - untouched) * size_of::<u64>())
}

/// Keeps the frame of the operation out of the one of `depth`.
#[inline(never)]
fn call<T>(operation: impl FnOnce() -> T) -> T {
    operation()
}
