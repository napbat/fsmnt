//! The `unmount` command.

use crate::output::{Output, UnmountDocument};

/// Unmount whatever `fsmnt` has mounted at `mountpoint`.
pub(crate) fn handle_unmount(
    mountpoint: &str,
    output: Output,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    fsmnt::unmount(mountpoint)?;
    output.emit(&UnmountDocument::new(mountpoint));
    Ok(())
}
