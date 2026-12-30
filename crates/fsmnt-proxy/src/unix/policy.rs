//! The rule for what the server hands out.

use std::fs::Metadata;
use std::os::unix::fs::FileTypeExt;

/// Return whether `metadata`, which belongs to `path`, is a storage device.
///
/// This accepts a block device, and also a raw disk node on macOS.
pub(super) fn is_storage_device(path: &str, metadata: &Metadata) -> bool {
    let kind = metadata.file_type();
    kind.is_block_device()
        || (cfg!(target_os = "macos") && kind.is_char_device() && is_raw_disk_path(path))
}

/// Return whether `path` is a raw disk node, such as `/dev/rdisk3s1`.
///
/// Most character devices are not disks, so the name must decide. Only root can
/// add a name to `/dev`, and the exact form leaves no room for a symlink.
fn is_raw_disk_path(path: &str) -> bool {
    path.strip_prefix("/dev/rdisk").is_some_and(|numbers| {
        numbers
            .split('s')
            .all(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
    })
}

#[cfg(test)]
mod tests;
