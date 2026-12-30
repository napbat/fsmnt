//! Path-derived state for the ext adapter.

use fs_ext::ExtFileKind;

use super::EXT4_ROOT_INO;

/// What a path names inside the mounted volume.
#[derive(Clone, Copy)]
pub(super) enum Target {
    /// The mount root, which salvage mode treats specially.
    Root,
    /// An inode reached through the directory tree, or directly by number
    /// under the salvage directory.
    Inode(u32),
    /// The synthetic salvage directory itself. It has no inode: its entries
    /// are produced by sweeping the inode tables.
    SalvageRoot,
}

impl Target {
    /// The inode backing this target, or `None` for the synthetic salvage
    /// directory.
    pub(super) const fn inode(self) -> Option<u32> {
        match self {
            Self::Root => Some(EXT4_ROOT_INO),
            Self::Inode(inum) => Some(inum),
            Self::SalvageRoot => None,
        }
    }
}

/// What a path names, with the inode's kind once a caller needs it.
pub(super) struct ExtNode {
    pub(super) target: Target,
    pub(super) kind: Option<ExtFileKind>,
}
