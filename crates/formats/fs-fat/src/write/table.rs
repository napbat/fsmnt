//! The allocation of clusters.

use alloc::vec::Vec;

use fsmnt_parser_core::io::{Rank, Staged};
use fsmnt_parser_core::memory::try_zeroed;
use fsmnt_parser_core::reserved::ReservedClusters;

use super::write_at;
use crate::error::{FatError, Result};
use crate::fat::{Fat, FatType};
use crate::io::{Read, Seek, Write};

/// A chain that belongs to no file yet.
#[derive(Clone, Copy, Debug)]
pub(super) struct NewClusters {
    pub(super) first: u32,
    pub(super) last: u32,
    pub(super) count: u32,
    /// Whether the clusters follow each other in the volume.
    pub(super) is_contiguous: bool,
}

/// A file that gets clusters after its old ones.
#[derive(Clone, Copy, Debug)]
pub(super) struct Growth {
    /// Identifies the file.
    pub(super) owner: usize,
    /// Its last cluster, and the number of its clusters.
    pub(super) old: Option<(u32, u32)>,
}

/// A sector of the table.
#[derive(Debug)]
struct Sector {
    bytes: Vec<u8>,
    /// The offset in the table, and the number of commits at the time of the read.
    key: Option<(u64, u64)>,
}

/// The FAT with its copies.
///
/// A cluster that becomes free stays in use on the source until nothing there leads
/// to it. So the search for a free cluster does not look at the newest table, but at
/// the one that the source has after the changes of [`Rank::New`].
#[derive(Debug)]
pub(super) struct Table {
    kind: FatType,
    /// The number of data clusters. The first one has the number 2.
    clusters: u32,
    cluster_size: u32,
    /// The byte offset of the first copy to write.
    start: u64,
    copy_size: u64,
    copies: u8,
    /// The sectors of the last accesses: of the newest table, and of the search.
    newest: Sector,
    search: Sector,
    free: u32,
    /// Where the search for a free cluster starts.
    next: u32,
    reserved: ReservedClusters,
}

/// The rank after all changes.
const NEWEST: Rank = Rank::Free;

/// The most bytes to reserve for a file that grows.
const LARGEST_RESERVE: u32 = 8 * 1024 * 1024;

impl Table {
    pub(super) fn new(fat: &Fat, free: u32) -> Result<Self> {
        let sector = || -> Result<Sector> {
            Ok(Sector {
                bytes: try_zeroed(usize::from(fat.sector_size()))?,
                key: None,
            })
        };
        let (start, copy_size, copies) = fat.written_tables();
        Ok(Self {
            kind: fat.fat_type(),
            clusters: fat.total_clusters(),
            cluster_size: fat.cluster_size(),
            start,
            copy_size,
            copies,
            newest: sector()?,
            search: sector()?,
            free,
            next: 2,
            reserved: ReservedClusters::new(),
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

    /// Returns the value of an entry after the changes up to `rank`.
    fn entry_at<T: Read + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        rank: Rank,
        cluster: u32,
    ) -> Result<[u8; 4]> {
        let (offset, length) = self.kind.entry_position(cluster);
        let sector = if rank == Rank::New {
            &mut self.search
        } else {
            &mut self.newest
        };
        let size = u64::try_from(sector.bytes.len()).map_err(|_| FatError::BpbOverflow)?;
        let mut bytes = [0; 4];
        // An entry of FAT12 can lie in two sectors.
        for (place, byte) in (offset..).zip(&mut bytes[..length]) {
            let within = place % size;
            let key = (place - within, fs.stage().commits());
            if sector.key != Some(key) {
                sector.key = None;
                let start = self.start + key.0;
                fs.read_at_rank(rank, start, &mut sector.bytes)?;
                sector.key = Some(key);
            }
            let within = usize::try_from(within).map_err(|_| FatError::BpbOverflow)?;
            *byte = sector.bytes[within];
        }
        Ok(bytes)
    }

    /// Returns the raw value of an entry.
    pub(super) fn entry<T: Read + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        cluster: u32,
    ) -> Result<u32> {
        let bytes = self.entry_at(fs, NEWEST, cluster)?;
        Ok(self.kind.entry_value(cluster, bytes))
    }

    /// Returns the bytes of an entry with a new raw value.
    fn changed<T: Read + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        cluster: u32,
        value: u32,
    ) -> Result<[u8; 4]> {
        // The other bits belong to the next entry of FAT12, or are reserved.
        let shift = if self.kind == FatType::Fat12 && cluster & 1 == 1 {
            4
        } else {
            0
        };
        let mask = (self.kind.mask() << shift).to_le_bytes();
        let value = (value << shift).to_le_bytes();
        let mut bytes = self.entry_at(fs, NEWEST, cluster)?;
        for ((byte, mask), value) in bytes.iter_mut().zip(mask).zip(value) {
            *byte = *byte & !mask | value & mask;
        }
        Ok(bytes)
    }

    /// Changes the raw value of an entry.
    fn set_entry<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        rank: Rank,
        cluster: u32,
        value: u32,
    ) -> Result<()> {
        let bytes = self.changed(fs, cluster, value)?;
        let (offset, length) = self.kind.entry_position(cluster);
        self.forget();
        Ok(fs.put(rank, self.start + offset, &bytes[..length])?)
    }

    /// Changes the raw value of an entry on the source at once. No change may wait.
    pub(super) fn write_entry<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        cluster: u32,
        value: u32,
    ) -> Result<()> {
        let bytes = self.changed(fs, cluster, value)?;
        let (offset, length) = self.kind.entry_position(cluster);
        self.forget();
        for copy in 0..u64::from(self.copies) {
            let place = self.start + copy * self.copy_size + offset;
            write_at(fs, place, &bytes[..length])?;
        }
        Ok(())
    }

    fn forget(&mut self) {
        (self.newest.key, self.search.key) = (None, None);
    }

    /// The offset in the table of the sector with an entry. It is `None` if the entry
    /// of FAT12 lies in two sectors, which the source does not write together.
    fn sector_of(&self, cluster: u32) -> Option<u64> {
        let (offset, length) = self.kind.entry_position(cluster);
        let (size, length) = (
            u64::try_from(self.newest.bytes.len()).ok()?,
            u64::try_from(length).ok()?,
        );
        (offset % size + length <= size).then_some(offset / size)
    }

    /// Returns the cluster after `cluster`, or `None` at the end of the chain.
    pub(super) fn next<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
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
        fs: &mut Staged<'_, T>,
        rank: Rank,
        cluster: u32,
        next: Option<u32>,
    ) -> Result<()> {
        self.set_entry(fs, rank, cluster, next.unwrap_or(self.kind.mask()))
    }

    /// When an old chain can lead to new clusters. One sector changes as a whole, so
    /// both can go together then.
    pub(super) fn link_rank(&self, last: u32, new: &NewClusters) -> Rank {
        let sector = self.sector_of(last);
        let is_together = new.is_contiguous
            && sector.is_some()
            && [new.first, new.last].map(|cluster| self.sector_of(cluster)) == [sector; 2];
        if is_together { Rank::New } else { Rank::Link }
    }

    /// Returns the length and the last cluster of a chain.
    pub(super) fn measure<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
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

    /// Makes a chain of `count` free clusters, after the old ones of `growth` if
    /// possible.
    ///
    /// The chain belongs to nothing yet. A failure allocates nothing.
    pub(super) fn allocate<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        count: u32,
        growth: Option<Growth>,
    ) -> Result<NewClusters> {
        if count == 0 || count > self.free {
            return Err(FatError::DiskFull);
        }
        let owner = growth.map(|growth| growth.owner);
        let old = growth.and_then(|growth| growth.old);
        let first = self.allocate_one(fs, owner, old.map(|(last, _)| last))?;
        let mut new = NewClusters {
            first,
            last: first,
            count: 1,
            is_contiguous: true,
        };
        while new.count < count {
            let linked = self
                .allocate_one(fs, owner, Some(new.last))
                .and_then(|cluster| {
                    self.link(fs, Rank::New, new.last, Some(cluster))?;
                    Ok(cluster)
                });
            match linked {
                Ok(cluster) => {
                    new.is_contiguous &= cluster == new.last + 1;
                    new.last = cluster;
                    new.count += 1;
                }
                Err(error) => {
                    // The first error is the one to report.
                    let _ = self.free_chain(fs, first);
                    return Err(error);
                }
            }
        }
        if let (Some(owner), Some((_, old_count))) = (owner, old) {
            self.reserve_after(owner, new.last, old_count);
        }
        Ok(new)
    }

    /// Keeps other files away from the clusters after a file that grows step by step.
    /// A larger file gets more of them.
    fn reserve_after(&mut self, owner: usize, last: u32, old_count: u32) {
        let most = (LARGEST_RESERVE / self.cluster_size).max(1);
        let start = last + 1;
        let end = start
            .saturating_add(old_count.clamp(1, most))
            .min(self.clusters + 2);
        self.reserved.reserve(owner, start, end);
        if (start..end).contains(&self.next) {
            self.search_from(end);
        }
    }

    /// Takes the reserved clusters of a file back. The next file can have them, if no
    /// other one came after them.
    pub(super) fn release_reserved(&mut self, owner: usize) {
        if let Some((start, end)) = self.reserved.release(owner)
            && (self.next == end || end == self.clusters + 2 && self.next == 2)
        {
            self.search_from(start);
        }
    }

    /// Takes a free cluster as a chain of one. `last` is the one before it.
    fn allocate_one<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        owner: Option<usize>,
        last: Option<u32>,
    ) -> Result<u32> {
        let after = last
            .map(|last| last + 1)
            .filter(|&after| self.is_cluster(after) && self.sector_of(after).is_some())
            .filter(|&after| self.reserved.end_of_other(owner, after).is_none());
        let after = match after {
            Some(after) if self.is_free(fs, after)? => Some(after),
            _ => None,
        };
        let cluster = match after {
            Some(after) => after,
            None => self.find_free(fs, owner)?,
        };
        self.link(fs, Rank::New, cluster, None)?;
        self.free = self.free.saturating_sub(1);
        if self.next == cluster || after.is_none() {
            self.search_from(cluster + 1);
        }
        Ok(cluster)
    }

    /// Whether a new file can have a cluster.
    fn is_free<T: Read + Seek>(&mut self, fs: &mut Staged<'_, T>, cluster: u32) -> Result<bool> {
        let bytes = self.entry_at(fs, Rank::New, cluster)?;
        Ok(self.kind.entry_value(cluster, bytes) == 0)
    }

    fn find_free<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        owner: Option<usize>,
    ) -> Result<u32> {
        // A chain cannot safely get longer after an entry that lies in two sectors, so
        // such clusters come last.
        if let Some(cluster) = self.search(fs, |table, cluster| {
            let other = table.reserved.end_of_other(owner, cluster);
            other.or_else(|| table.sector_of(cluster).is_none().then_some(cluster + 1))
        })? {
            return Ok(cluster);
        }
        self.reserved.clear();
        if let Some(cluster) = self.search(fs, |_, _| None)? {
            return Ok(cluster);
        }
        // The rest becomes free only when the source has the changes.
        fs.commit()?;
        if let Some(cluster) = self.search(fs, |_, _| None)? {
            return Ok(cluster);
        }
        self.free = 0;
        Err(FatError::DiskFull)
    }

    /// Looks at each cluster once, from the place of the last search on. `skip` gives
    /// the next cluster to look at instead of one that is not for this file.
    fn search<T: Read + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        skip: impl Fn(&Self, u32) -> Option<u32>,
    ) -> Result<Option<u32>> {
        let (middle, end) = (self.next, self.clusters + 2);
        for (mut cluster, end) in [(middle, end), (2, middle)] {
            while cluster < end {
                if let Some(next) = skip(self, cluster) {
                    cluster = next;
                } else if self.is_free(fs, cluster)? {
                    return Ok(Some(cluster));
                } else {
                    cluster += 1;
                }
            }
        }
        Ok(None)
    }

    /// Frees all clusters of a chain from `first` on.
    pub(super) fn free_chain<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        first: u32,
    ) -> Result<()> {
        // A free cluster has no valid link, so a loop ends here.
        let mut next = Some(first);
        while let Some(cluster) = next {
            next = self.next(fs, cluster)?;
            self.set_entry(fs, Rank::Free, cluster, 0)?;
            self.free += 1;
        }
        Ok(())
    }
}
