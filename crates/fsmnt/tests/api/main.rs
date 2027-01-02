//! Integration tests of the public API: how a source is located, opened and
//! composed.

mod btrfs;
mod deleted;
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
mod disk;
mod drive;
mod fstab;
mod image;
mod managed;
mod support;
