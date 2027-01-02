//! Checks of the drivers on images that the tools of each filesystem made.
//!
//! The `testdata/` scripts of the format crates make the images. A test whose
//! image is absent does nothing.

mod btrfs;
mod exfat;
mod ext;
mod f2fs;
mod fat;
mod model;
mod registry;
