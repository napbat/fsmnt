//! What a path of an ext volume leads to.

use super::EXT4_ROOT_INO;

/// What a path names inside the mounted volume.
#[derive(Clone, Copy, Debug)]
pub enum Target {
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
