//! Tests of the reparse point parsers.

mod app_exec_link;
mod lx_symlink;
mod mount_point;
mod nfs;
mod point;
mod symbolic_link;
mod tags;
mod utf16;

use super::*;

/// Helper: build an `NtfsReparsePoint` with the given tag and data.
fn make_reparse_point(tag: u32, data: &[u8]) -> NtfsReparsePoint {
    NtfsReparsePoint {
        tag,
        guid: None,
        data: {
            let mut av = ArrayVec::new();
            av.try_extend_from_slice(data).expect("test data too large");
            av
        },
    }
}
