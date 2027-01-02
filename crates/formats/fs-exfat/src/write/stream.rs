//! The clusters of one file or directory.

use alloc::vec::Vec;

use fsmnt_parser_core::io::{Rank, Staged};
use fsmnt_parser_core::memory::OutOfMemory;

use super::bitmap::Bitmap;
use super::table::Table;
use super::write_zeros;
use crate::error::{ExFatError, Result};
use crate::exfat::ExFat;
use crate::io::{Read, Seek, Write};

/// The clusters of the volume, and what tells who uses them.
#[derive(Debug)]
pub(super) struct Space {
    pub(super) bitmap: Bitmap,
    pub(super) table: Table,
    heap: u64,
    pub(super) cluster_size: u32,
    pub(super) clusters: u32,
}

impl Space {
    pub(super) fn new(exfat: &ExFat, bitmap: Bitmap) -> Result<Self> {
        Ok(Self {
            bitmap,
            table: Table::new(exfat)?,
            heap: exfat.cluster_heap_offset(),
            cluster_size: exfat.cluster_size(),
            clusters: exfat.cluster_count(),
        })
    }

    /// The offset in the volume of a cluster.
    fn offset(&self, cluster: u32) -> Result<u64> {
        let index = cluster
            .checked_sub(2)
            .filter(|&index| index < self.clusters)
            .ok_or(ExFatError::InvalidCluster { cluster })?;
        Ok(self.heap + u64::from(index) * u64::from(self.cluster_size))
    }

    /// The number of clusters for `size` bytes.
    pub(super) fn clusters_for(&self, size: u64) -> Result<u32> {
        u32::try_from(size.div_ceil(u64::from(self.cluster_size)))
            .ok()
            .filter(|&count| count <= self.clusters)
            .ok_or(ExFatError::DiskFull)
    }

    /// The bytes that `clusters` hold.
    pub(super) fn bytes(&self, clusters: u32) -> u64 {
        u64::from(clusters) * u64::from(self.cluster_size)
    }
}

/// Clusters that belong to no file yet: the first one and the length of each run.
#[derive(Debug)]
pub(super) struct NewClusters(pub(super) Vec<(u32, u32)>);

impl NewClusters {
    /// Makes the clusters free again, after another error.
    pub(super) fn release<T: Read + Write + Seek>(
        &self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
    ) {
        for cluster in self
            .0
            .iter()
            .flat_map(|&(first, count)| first..first + count)
        {
            let _ = space.bitmap.release(fs, cluster);
        }
    }
}

/// A list of clusters that can grow and shrink.
///
/// It is contiguous as long as possible. The FAT does not describe a contiguous
/// stream, and its entry set has a flag for that.
#[derive(Clone, Copy, Debug)]
pub(super) struct Stream {
    first: Option<u32>,
    count: u32,
    contiguous: bool,
    /// The index and the cluster of the last access in a chain, so that the
    /// next one does not start at the front.
    cursor: Option<(u32, u32)>,
    /// Whether all clusters are valid, in use, and in the stream only once.
    checked: bool,
}

impl Stream {
    /// A stream without clusters.
    pub(super) const fn empty() -> Self {
        Self {
            first: None,
            count: 0,
            contiguous: false,
            cursor: None,
            checked: true,
        }
    }

    /// The stream that an entry states. Call [`check`](Self::check) before a
    /// change.
    pub(super) const fn new(first: u32, count: u32, contiguous: bool) -> Self {
        Self {
            first: Some(first),
            count,
            contiguous,
            cursor: None,
            checked: false,
        }
    }

    /// The FAT chain from `first` to its end.
    pub(super) fn whole_chain<T: Read + Write + Seek>(
        space: &mut Space,
        fs: &mut Staged<'_, T>,
        first: u32,
    ) -> Result<Self> {
        let (mut count, mut last) = (1, first);
        while let Some(next) = space.table.next(fs, last)? {
            if count == space.clusters {
                return Err(chain_loop(space));
            }
            count += 1;
            last = next;
        }
        let mut stream = Self::new(first, count, false);
        stream.check(space, fs)?;
        Ok(stream)
    }

    pub(super) const fn first(&self) -> Option<u32> {
        self.first
    }

    pub(super) const fn count(&self) -> u32 {
        self.count
    }

    /// Whether [`check`](Self::check) was successful.
    pub(super) const fn is_checked(&self) -> bool {
        self.checked
    }

    pub(super) const fn is_contiguous(&self) -> bool {
        self.contiguous
    }

    /// Checks that the stream has only its own clusters, as far as the
    /// allocation shows it. A change of a damaged stream could harm other files.
    pub(super) fn check<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
    ) -> Result<()> {
        if self.checked {
            return Ok(());
        }
        let Some(first) = self.first else {
            return Ok(());
        };
        let mut cluster = first;
        // A chain that comes back to an older cluster meets this one, because
        // the distance between its moves doubles.
        let (mut mark, mut distance, mut steps) = (first, 1_u32, 0);
        for index in 0..self.count {
            if index > 0 {
                cluster = self.cluster_at(space, fs, index)?;
                if cluster == mark {
                    return Err(chain_loop(space));
                }
                steps += 1;
                if steps == distance {
                    (mark, steps) = (cluster, 0);
                    distance = distance.saturating_mul(2);
                }
            }
            if !space.bitmap.is_used(cluster) {
                return Err(ExFatError::InvalidCluster { cluster });
            }
        }
        self.checked = true;
        Ok(())
    }

    /// Returns the cluster at `index`, which is below the count.
    fn cluster_at<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
        index: u32,
    ) -> Result<u32> {
        let first = self.first.unwrap_or(0);
        if self.contiguous {
            return first
                .checked_add(index)
                .ok_or(ExFatError::InvalidCluster { cluster: first });
        }
        let (mut position, mut cluster) = self
            .cursor
            .filter(|&(position, _)| position <= index)
            .unwrap_or((0, first));
        while position < index {
            cluster = space
                .table
                .next(fs, cluster)?
                .ok_or(ExFatError::InvalidCluster { cluster })?;
            position += 1;
        }
        self.cursor = Some((position, cluster));
        Ok(cluster)
    }

    /// Adds `count` clusters that hold zeros. A failure adds none.
    pub(super) fn grow_with_zeros<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
        count: u32,
    ) -> Result<()> {
        let new = self.reserve(space, fs, count, None)?;
        let cleared = new.0.iter().try_for_each(|&(start, length)| {
            let size = space.bytes(length);
            write_zeros(fs, space.offset(start)?, size)
        });
        if let Err(error) = cleared {
            new.release(space, fs);
            return Err(error);
        }
        self.append(space, fs, &new)
    }

    /// Takes `count` clusters that can follow this stream. They belong to nothing
    /// until [`append`](Self::append). A failure takes none. `owner` identifies a file that
    /// can grow again.
    pub(super) fn reserve<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
        count: u32,
        owner: Option<usize>,
    ) -> Result<NewClusters> {
        self.check(space, fs)?;
        if count > space.bitmap.free_count() {
            return Err(ExFatError::DiskFull);
        }
        let mut last = match self.count.checked_sub(1) {
            Some(index) => Some(self.cluster_at(space, fs, index)?),
            None => None,
        };
        let mut new = NewClusters(Vec::new());
        let mut left = count;
        let mut take = || {
            while left > 0 {
                // `new` must name each cluster that is taken.
                new.0.try_reserve(1).map_err(OutOfMemory::from)?;
                let (start, length) = space.bitmap.take_run(fs, last, left, owner)?;
                new.0.push((start, length));
                last = Some(start + length - 1);
                left -= length;
            }
            Ok(())
        };
        let result = take();
        if let Err(error) = result {
            new.release(space, fs);
            return Err(error);
        }
        if let (Some(owner), Some(last), 1..) = (owner, last, self.count) {
            space.bitmap.reserve_after(owner, last, self.count);
        }
        Ok(new)
    }

    /// Adds clusters from [`reserve`](Self::reserve) to the end. A failure makes them
    /// free again.
    pub(super) fn append<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
        new: &NewClusters,
    ) -> Result<()> {
        let old = *self;
        let result = self.link(space, fs, new);
        if result.is_err() {
            *self = old;
            // Report the first error. If the chain cannot end at its old end,
            // the new clusters must stay in use.
            if self.end_chain(space, fs).is_ok() {
                new.release(space, fs);
            }
        }
        result
    }

    fn link<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
        new: &NewClusters,
    ) -> Result<()> {
        for &(start, length) in &new.0 {
            let last = match self.count.checked_sub(1) {
                Some(index) => Some(self.cluster_at(space, fs, index)?),
                None => None,
            };
            match last {
                None => {
                    self.first = Some(start);
                    self.contiguous = true;
                }
                Some(last) if self.contiguous && start == last + 1 => {}
                Some(last) => {
                    if self.contiguous {
                        // The FAT did not describe the stream until now.
                        space
                            .table
                            .link_run(fs, self.first.unwrap_or(last), self.count)?;
                        self.contiguous = false;
                        self.cursor = None;
                    }
                    space.table.link_run(fs, start, length)?;
                    space.table.link(fs, Rank::Link, last, Some(start))?;
                }
            }
            self.count += length;
        }
        Ok(())
    }

    /// Ends the chain after the last cluster.
    fn end_chain<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
    ) -> Result<()> {
        if self.contiguous || self.count == 0 {
            return Ok(());
        }
        let last = self.cluster_at(space, fs, self.count - 1)?;
        space.table.link(fs, Rank::End, last, None)
    }

    /// Frees all clusters after the first `keep` ones.
    pub(super) fn cut<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
        keep: u32,
    ) -> Result<()> {
        self.check(space, fs)?;
        let Some(left) = self.count.checked_sub(keep).filter(|&left| left > 0) else {
            return Ok(());
        };
        let mut next = Some(self.cluster_at(space, fs, keep)?);
        let old = *self;
        self.count = keep;
        self.cursor = None;
        if keep == 0 {
            *self = Self::empty();
        } else {
            // The chain ends before its old clusters become free.
            self.end_chain(space, fs)?;
        }
        for left in (0..left).rev() {
            let cluster = next.ok_or(ExFatError::InvalidCluster { cluster: 0 })?;
            next = if old.contiguous || left == 0 {
                Some(cluster + 1)
            } else {
                space.table.next(fs, cluster)?
            };
            space.bitmap.release(fs, cluster)?;
        }
        Ok(())
    }

    /// Calls `access` for each piece of `length` bytes at `offset` that is
    /// contiguous in the volume, with the offset in the volume and the length.
    ///
    /// The stream must have these bytes.
    pub(super) fn for_each_piece<T: Read + Write + Seek>(
        &mut self,
        space: &mut Space,
        fs: &mut Staged<'_, T>,
        mut offset: u64,
        mut length: u64,
        mut access: impl FnMut(u64, u64) -> Result<()>,
    ) -> Result<()> {
        let cluster_size = u64::from(space.cluster_size);
        while length > 0 {
            let mut index =
                u32::try_from(offset / cluster_size).map_err(|_| ExFatError::FileTooLarge)?;
            let within = offset % cluster_size;
            let start = self.cluster_at(space, fs, index)?;
            let mut piece = cluster_size - within;
            if self.contiguous {
                piece = length;
            }
            let mut cluster = start;
            while piece < length && space.table.next(fs, cluster)? == Some(cluster + 1) {
                cluster += 1;
                index += 1;
                piece += cluster_size;
                self.cursor = Some((index, cluster));
            }
            let piece = piece.min(length);
            access(space.offset(start)? + within, piece)?;
            offset += piece;
            length -= piece;
        }
        Ok(())
    }
}

fn chain_loop(space: &Space) -> ExFatError {
    ExFatError::ChainLoop {
        max_clusters: space.clusters,
    }
}
