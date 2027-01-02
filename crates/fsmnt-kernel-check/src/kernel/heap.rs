//! An allocator that can fail on command.

#![expect(unsafe_code, reason = "a global allocator is an unsafe trait")]

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr::null_mut;

use spin::Mutex;

const SIZE: usize = 32 << 20;
/// The largest alignment that the allocator can give.
const PAGE: usize = 4096;
/// The smallest block. It can hold the pointer of the list of free blocks.
const SMALLEST: usize = 16;

#[repr(C, align(4096))]
struct Memory(UnsafeCell<[u8; SIZE]>);

// SAFETY: Only the allocator reaches the memory, and it gives each part to one
// owner.
unsafe impl Sync for Memory {}

static MEMORY: Memory = Memory(UnsafeCell::new([0; SIZE]));

/// The heap of the kernel. Each block has a power of two as its length.
pub(super) struct Heap(Mutex<State>);

struct State {
    /// The first free block of each length. A free block starts with the pointer
    /// to the next one.
    free: [*mut u8; usize::BITS as usize],
    /// The bytes of [`MEMORY`] that were given out at least one time.
    used: usize,
    /// The allocations since the start of the watch.
    count: usize,
    fails_at: Option<usize>,
}

// SAFETY: The pointers go to blocks that nobody else owns.
unsafe impl Send for State {}

impl Heap {
    pub(super) const fn new() -> Self {
        Self(Mutex::new(State {
            free: [null_mut(); usize::BITS as usize],
            used: 0,
            count: 0,
            fails_at: None,
        }))
    }

    /// Starts to count the allocations. The one with the number `fails_at` fails.
    pub(super) fn watch(&self, fails_at: Option<usize>) {
        let mut state = self.0.lock();
        state.count = 0;
        state.fails_at = fails_at;
    }

    /// Returns the number of allocations. No later one fails on command.
    pub(super) fn stop(&self) -> usize {
        let mut state = self.0.lock();
        state.fails_at = None;
        state.count
    }
}

/// The length of the block for an allocation, or `None` if there is none.
fn block_size(layout: Layout) -> Option<usize> {
    let size = layout.size().max(layout.align()).max(SMALLEST);
    (layout.align() <= PAGE && size <= SIZE).then(|| size.next_power_of_two())
}

// SAFETY: A block comes from the list of free blocks or from the unused part of
// the memory, so it has one owner. Its length and its alignment are those of
// `block_size`, which are at least those of the layout.
unsafe impl GlobalAlloc for Heap {
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "each block is aligned to 16 bytes at least"
    )]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let mut state = self.0.lock();
        let fails = state.fails_at == Some(state.count);
        state.count += 1;
        let Some(size) = block_size(layout).filter(|_| !fails) else {
            return null_mut();
        };
        let class = size.trailing_zeros() as usize;
        let block = state.free[class];
        if !block.is_null() {
            // SAFETY: `dealloc` wrote the pointer to this free block, and each
            // block is aligned to 16 bytes.
            state.free[class] = unsafe { block.cast::<*mut u8>().read() };
            return block;
        }
        let start = state.used.next_multiple_of(size.min(PAGE));
        if start + size > SIZE {
            return null_mut();
        }
        state.used = start + size;
        // SAFETY: The offset is inside the memory.
        unsafe { MEMORY.0.get().cast::<u8>().add(start) }
    }

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "each block is aligned to 16 bytes at least"
    )]
    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        let Some(size) = block_size(layout) else {
            return;
        };
        let mut state = self.0.lock();
        let class = size.trailing_zeros() as usize;
        // SAFETY: The caller gives the block back, and a block has at least 16
        // aligned bytes.
        unsafe { block.cast::<*mut u8>().write(state.free[class]) };
        state.free[class] = block;
    }
}
