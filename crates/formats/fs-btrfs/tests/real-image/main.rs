//! Checks of the parser on images that `mkfs.btrfs` made.
//!
//! `testdata/gen-fixtures.sh` makes the images. A test whose image is absent
//! does nothing.

mod basic;
mod image_file;
mod memory;
mod recovery;
mod translation_trees;
