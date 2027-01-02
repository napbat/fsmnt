//! Checks of the write side on volumes in memory.

mod check;
mod faults;
mod files;
mod model;
mod support;
mod threads;
mod torture;
mod tree;
mod volume;

use fsmnt_testkit::FailingAllocator;

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;
