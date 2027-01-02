//! The allocation of clusters.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::try_zeroed;

use super::{read_at, write_at};
use crate::error::{FatError, Result};
use crate::fat::{Fat, FatType};
use crate::io::{Read, Seek, Write};

/// A chain that belongs to no file yet.
#[derive(Clone, Copy, Debug)]
pub(super) struct NewClusters {
    pub(super) first: u32,
    pub(super) last: u32,
    pub(super) count: u32,
}

impl NewClusters {
    /// Whether the clusters follow each other in the volume. The search goes up, and
    /// starts again at the front at most one time, so the two ends show it.
    pub(super) fn is_contiguous(&self) -> bool {
        self.last.checked_sub(self.first) == Some(self.count - 1)
    }
}

/// The FAT with its copies.
///
/// It keeps one sector in memory and writes it when it needs another sector.
/// So the changes reach the source in the order of the calls, except for
/// changes of one sector, which arrive together.
#[derive(Debug)]
pub(super) struct Table {
    kind: FatType,
    /// The number of data clusters. The first one has the number 2.
    clusters: u32,
    /// The byte offset of the first copy to write.
    start: u64,
    copy_size: u64,
    copies: u8,
    block: Vec<u8>,
    /// The offset in the table of the sector in `block`.
    block_start: Option<u64>,
    block_changed: bool,
    free: u32,
    /// Where the search for a free cluster starts.
    next: u32,
}

impl Table {
    pub(super) fn new(fat: &Fat, free: u32) -> Result<Self> {
        Ok(Self {
            kind: fat.fat_type(),
            clusters: fat.total_clusters(),
            start: fat.table_offset(),
            copy_size: u64::from(fat.sectors_per_fat()) * u64::from(fat.sector_size()),
            copies: if fat.active_fat().is_some() {
                1
            } else {
                fat.fat_count()
            },
            block: try_zeroed(usize::from(fat.sector_size()))?,
            block_start: None,
            block_changed: false,
            free,
            next: 2,
        })
    }

    pub(super) const fn free_count(&self) -> u32 {
        self.free
    }

    /// The cluster where the next search starts.
    pub(super) const fn next_search(&self) -> u32 {
        self.next
    }

    /// Takes the start of the search from `cluster` if the volume has it.
    pub(super) fn search_from(&mut self, cluster: u32) {
        self.next = if self.is_cluster(cluster) { cluster } else { 2 };
    }

    fn is_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && cluster - 2 < self.clusters
    }

    /// Writes the changed sector to all copies.
    pub(super) fn flush<T: Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        if let Some(block_start) = self.block_start.filter(|_| self.block_changed) {
            for copy in 0..self.copies {
                let copy_start = self.start + u64::from(copy) * self.copy_size;
                write_at(fs, copy_start + block_start, &self.block)?;
            }
            self.block_changed = false;
        }
        Ok(())
    }

    /// Loads the sector of the byte at `offset`, and returns the index in it.
    fn load<T: Read + Write + Seek>(&mut self, fs: &mut T, offset: u64) -> Result<usize> {
        let size = u64::try_from(self.block.len()).map_err(|_| FatError::BpbOverflow)?;
        let index = offset % size;
        let block_start = offset - index;
        if self.block_start != Some(block_start) {
            self.flush(fs)?;
            self.block_start = None;
            read_at(fs, self.start + block_start, &mut self.block)?;
            self.block_start = Some(block_start);
        }
        usize::try_from(index).map_err(|_| FatError::BpbOverflow)
    }

    /// Returns the raw value of an entry.
    pub(super) fn entry<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        cluster: u32,
    ) -> Result<u32> {
        let (offset, length) = self.kind.entry_position(cluster);
        let mut bytes = [0; 4];
        let index = self.load(fs, offset)?;
        if let Some(stored) = self.block.get(index..index + length) {
            bytes[..length].copy_from_slice(stored);
        } else {
            // An entry of FAT12 can lie in two sectors.
            bytes[0] = self.block[index];
            let index = self.load(fs, offset + 1)?;
            bytes[1] = self.block[index];
        }
        Ok(self.kind.entry_value(cluster, bytes))
    }

    /// Changes the raw value of an entry.
    pub(super) fn set_entry<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        cluster: u32,
        value: u32,
    ) -> Result<()> {
        // The other bits belong to the next entry of FAT12, or are reserved.
        let shift = if self.kind == FatType::Fat12 && cluster & 1 == 1 {
            4
        } else {
            0
        };
        let mask = (self.kind.mask() << shift).to_le_bytes();
        let value = (value << shift).to_le_bytes();
        let (mut offset, length) = self.kind.entry_position(cluster);
        for (mask, value) in mask.into_iter().zip(value).take(length) {
            let index = self.load(fs, offset)?;
            let byte = &mut self.block[index];
            *byte = *byte & !mask | value & mask;
            self.block_changed = true;
            offset += 1;
        }
        Ok(())
    }

    /// Returns the cluster after `cluster`, or `None` at the end of the chain.
    pub(super) fn next<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        cluster: u32,
    ) -> Result<Option<u32>> {
        if !self.is_cluster(cluster) {
            return Err(FatError::InvalidCluster { cluster });
        }
        let value = self.entry(fs, cluster)?;
        let next = self.kind.link(cluster, value)?;
        match next {
            Some(next) if !self.is_cluster(next) => Err(FatError::InvalidCluster { cluster: next }),
            next => Ok(next),
        }
    }

    /// Links `cluster` to `next`, or makes it the end of its chain.
    pub(super) fn link<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        cluster: u32,
        next: Option<u32>,
    ) -> Result<()> {
        self.set_entry(fs, cluster, next.unwrap_or(self.kind.mask()))
    }

    /// Returns the length and the last cluster of a chain.
    pub(super) fn measure<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        first: u32,
    ) -> Result<(u32, u32)> {
        let (mut count, mut last) = (1, first);
        while let Some(next) = self.next(fs, last)? {
            if count == self.clusters {
                return Err(FatError::ClusterChainLoop {
                    max_clusters: self.clusters,
                });
            }
            count += 1;
            last = next;
        }
        Ok((count, last))
    }

    /// Makes a chain of `count` free clusters.
    ///
    /// The chain belongs to nothing yet. A failure allocates nothing.
    pub(super) fn allocate<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        count: u32,
    ) -> Result<NewClusters> {
        if count == 0 || count > self.free {
            return Err(FatError::DiskFull);
        }
        let first = self.allocate_one(fs)?;
        let mut last = first;
        for _ in 1..count {
            let linked = self.allocate_one(fs).and_then(|cluster| {
                self.link(fs, last, Some(cluster))?;
                Ok(cluster)
            });
            match linked {
                Ok(cluster) => last = cluster,
                Err(error) => {
                    // The first error is the one to report.
                    let _ = self.free_chain(fs, first);
                    return Err(error);
                }
            }
        }
        Ok(NewClusters { first, last, count })
    }

    /// Takes the next free cluster, as a chain of one.
    fn allocate_one<T: Read + Write + Seek>(&mut self, fs: &mut T) -> Result<u32> {
        for _ in 0..self.clusters {
            let cluster = self.next;
            self.search_from(cluster + 1);
            if self.entry(fs, cluster)? == 0 {
                self.link(fs, cluster, None)?;
                self.free = self.free.saturating_sub(1);
                return Ok(cluster);
            }
        }
        self.free = 0;
        Err(FatError::DiskFull)
    }

    /// Frees all clusters of a chain from `first` on.
    pub(super) fn free_chain<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        first: u32,
    ) -> Result<()> {
        // A free cluster has no valid link, so a loop ends here.
        let mut next = Some(first);
        while let Some(cluster) = next {
            next = self.next(fs, cluster)?;
            self.set_entry(fs, cluster, 0)?;
            self.free += 1;
        }
        Ok(())
    }
}
