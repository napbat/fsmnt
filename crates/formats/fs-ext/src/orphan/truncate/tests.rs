//! Unit tests of the truncate of orphan inodes.

mod extent_index;
mod extent_root;
mod indirect;
mod retain_cutoff;

use fsmnt_testkit::Cursor;

use super::*;
