//! Readers that map one window of a source: a partition, a medium that starts
//! inside its filesystem, a source with whole-sector access, and a source that
//! cannot deliver each sector.

mod leading_gap;
mod partition;
mod sector;
mod tolerant;

pub use leading_gap::{AbsentHead, LeadingGapReader};
pub use partition::PartitionReader;
pub use sector::SectorReader;
pub use tolerant::{ReadSubstitutions, TolerantReader};
