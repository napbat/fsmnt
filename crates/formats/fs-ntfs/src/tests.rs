//! The work of a filesystem driver: open, lookup, listing and reads, for many
//! threads, with failed allocations, and on a small stack.

mod image;
mod memory;
mod threads;

use fsmnt_testkit::FailingAllocator;

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;
