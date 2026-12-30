//! Unit tests of the extent-tree surgery for fast-commit replay.

mod add_range;
mod del_range;
mod del_range_bigalloc;
mod encoding;
mod malformed_tree;
mod shrink_inode;
mod support;
mod tree_growth;

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;

use super::{
    ExtentReplayReason, ExtentSurgeon, ExtentSurgeryOutcome, RawExtent, encode_extent_len,
};
use crate::error::ExtError;
use crate::ext::Ext;
use crate::io::{Seek as _, SeekFrom};
use crate::orphan::Mutator;
use support::*;
