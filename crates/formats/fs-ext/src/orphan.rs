//! Orphan-inode recovery: walks the legacy `s_last_orphan` chain and the
//! modern orphan file, applies Level-2 unlink bookkeeping on top of a
//! `JournalReplay`, and produces a composable overlay artifact.
//!
//! `mutator`, `mapping` and `htree_mutate` change the metadata. The replay of
//! fast commits and `ExtWriter` use them too.
//!
//! See `docs/superpowers/specs/2026-04-22-fs-ext-orphan-handling-design.md`.

mod apply;
mod ea_inode;
pub(crate) mod htree_mutate;
pub(crate) mod mapping;
pub(crate) mod mutator;
pub(crate) mod parse;
pub(crate) mod plan;
mod replay;
mod shared_xattr;
mod truncate;

pub(crate) use htree_mutate::HtreeSurgeon;
pub(crate) use mapping::MappedRun;
pub(crate) use mutator::{DirReplayOutcome, LinkCountChange, Mutator, MutatorError};
pub(crate) use plan::OrphanOverlayDelta;
pub(crate) use replay::release_inodes;
pub(crate) use truncate::walk_indirect_map;

pub use replay::OrphanReplay;

pub use plan::{
    LegacyOrphanEntry, OrphanDisposition, OrphanFileEntry, OrphanPlan, OrphanPosition,
    OrphanSourceKind, OrphanStop, OrphanStopReason, OrphanWarning, OrphanWarningKind,
};
