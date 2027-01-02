//! Checks of the drivers on images that the tools of each filesystem made.
//!
//! The `testdata/` scripts of the format crates make the images. A test whose
//! image is absent does nothing.

mod apfs_write;
mod btrfs;
mod details;
mod exfat;
mod ext;
mod ext_write;
mod f2fs;
mod fat;
mod model;
mod ntfs_write;
mod qnx6;
mod registry;
mod slots;
