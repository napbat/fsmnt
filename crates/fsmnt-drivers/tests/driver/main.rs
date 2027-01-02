//! What a driver of an operating system needs from each filesystem: requests of
//! many threads, and errors instead of a stop when the memory is short.
//!
//! The tests use images of the `testdata/` scripts of the format crates, if they
//! exist, and images that `fsmnt-testkit` makes.

mod images;
mod memory;
mod threads;
mod writes;

#[global_allocator]
static ALLOCATOR: fsmnt_testkit::FailingAllocator = fsmnt_testkit::FailingAllocator;
