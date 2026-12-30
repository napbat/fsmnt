//! Checks of the parser on images that `mkfs.btrfs` made.
//!
//! `testdata/gen-fixtures.sh` makes the images. A test whose image is absent
//! does nothing.

mod basic;
#[cfg(feature = "std")]
mod recovery;
#[cfg(feature = "std")]
mod translation_trees;
