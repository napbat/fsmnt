//! A real mount with the driver of the system. Without a driver, or without the
//! right to mount, the tests check nothing.
#![cfg(any(unix, windows))]

mod flush;
mod git;
mod listing;
mod slow;
mod stress;
mod support;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
