//! Checks of the write side on volumes in memory.

mod crash;
mod damage;
mod linux;
mod memory;
mod support;
mod threads;
mod tree;
mod volume;

#[global_allocator]
static ALLOCATOR: fsmnt_testkit::FailingAllocator = fsmnt_testkit::FailingAllocator;
