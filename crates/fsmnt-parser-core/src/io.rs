//! The I/O traits of the parsers.
//!
//! [`Read`], [`Write`], [`Seek`], [`SeekFrom`], [`Error`], [`Cursor`] and [`Progress`] come
//! from the crate `nostdio`. With the `std` feature, the ones that `std::io` also
//! has are the types of `std::io`. A driver makes an error from the code of its
//! system with [`from_raw_os_error`], and gets it back with [`raw_os_error`].
//!
//! The `std` feature of this crate also turns on `nostdio/std`. If another
//! crate of the same build turns on `nostdio/std`, turn on `std` here too.

pub use crate::error::ErrorKind;
pub use nostdio::{
    Cursor, IoError as Error, NoProgress, Progress, Read, Seek, SeekFrom, Write, from_raw_os_error,
    raw_os_error,
};

/// The result of an I/O operation.
pub type Result<T> = core::result::Result<T, Error>;

mod attached;
pub use attached::Attached;

mod block_cache;
pub use block_cache::BlockCache;

mod chain;
pub use chain::{ChainCursor, ChainStart, ClusterChains, read_chain, visit_chain};

mod grow;
pub use grow::read_growing;

mod shared;
pub use shared::{ReadAt, ReadCursor, WriteAt};

mod staged;
pub use staged::{DEFAULT_STAGE_BYTES, Mirrors, Rank, Staged, StagedSectors, StagedSource};

#[cfg(test)]
mod test_support;

mod traits;
pub use traits::{FsReadSeek, seek_target};
