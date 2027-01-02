//! The allocation bitmap on the disk.

use alloc::vec::Vec;

use fsmnt_parser_core::io::{Rank, Staged};
use fsmnt_parser_core::memory::{try_push, try_to_vec};
use fsmnt_parser_core::reserved::ReservedClusters;

use crate::error::{ExFatError, Result};
use crate::exfat::ExFat;
use crate::io::{Read, Seek, Write};

/// The allocation bitmap, with one bit for each cluster.
///
/// The bits are in memory. A cluster that becomes free stays in use on the source until
/// nothing there leads to it. So a file only gets a cluster that is also free after the
/// changes of [`Rank::New`].
#[derive(Debug)]
pub(super) struct Bitmap {
    bits: Vec<u8>,
    /// The number of data clusters. The first one has the number 2.
    clusters: u32,
    /// The offsets in the volume of the clusters that hold the bitmap.
    places: Vec<u64>,
    cluster_size: usize,
    free: u32,
    /// Where the search for a free cluster starts.
    next: u32,
    reserved: ReservedClusters,
}

/// The most bytes to reserve for a file that grows.
const LARGEST_RESERVE: usize = 8 * 1024 * 1024;

impl Bitmap {
    /// Takes the loaded bitmap of `exfat`, which starts at the cluster `first`.
    pub(super) fn open<T: Read + Seek>(exfat: &ExFat, fs: &mut T, first: u32) -> Result<Self> {
        let too_small = ExFatError::NotWritable {
            reason: "its allocation bitmap is too small",
        };
        let loaded = exfat.bitmap().ok_or(ExFatError::MetadataNotLoaded)?;
        let bits = try_to_vec(loaded.bits())?;
        let size = |size: u32| usize::try_from(size).map_err(|_| ExFatError::DiskFull);
        let cluster_size = size(exfat.cluster_size())?;
        if bits.len() < size(exfat.cluster_count().div_ceil(8))? {
            return Err(too_small);
        }
        let mut places = Vec::new();
        let mut chain = exfat.cluster_iter(first);
        while places.len() < bits.len().div_ceil(cluster_size) {
            let Some(cluster) = chain.next(fs).transpose()? else {
                return Err(too_small);
            };
            try_push(&mut places, exfat.cluster_offset(cluster)?)?;
        }
        Ok(Self {
            bits,
            clusters: exfat.cluster_count(),
            places,
            cluster_size,
            free: loaded.free_count(),
            next: 2,
            reserved: ReservedClusters::new(),
        })
    }

    pub(super) const fn free_count(&self) -> u32 {
        self.free
    }

    /// The share of the clusters in use, rounded down.
    pub(super) fn percent_in_use(&self) -> u8 {
        let used = u64::from(self.clusters - self.free) * 100;
        used.checked_div(u64::from(self.clusters))
            .and_then(|percent| u8::try_from(percent).ok())
            .unwrap_or(0)
    }

    /// The index of the byte and the mask of the bit of a cluster.
    fn position(&self, cluster: u32) -> Option<(usize, u8)> {
        let index = cluster
            .checked_sub(2)
            .filter(|&index| index < self.clusters)?;
        Some((usize::try_from(index / 8).ok()?, 1 << (index % 8)))
    }

    /// Whether the volume has this cluster and something uses it.
    pub(super) fn is_used(&self, cluster: u32) -> bool {
        self.position(cluster)
            .is_some_and(|(byte, bit)| self.bits[byte] & bit != 0)
    }

    /// The offset in the volume of a byte of the bitmap.
    fn place(&self, byte: usize) -> Result<u64> {
        let within =
            u64::try_from(byte % self.cluster_size).map_err(|_| ExFatError::FileTooLarge)?;
        Ok(self.places[byte / self.cluster_size] + within)
    }

    /// Whether a new file can have a cluster.
    fn is_free<T: Read + Seek>(&self, fs: &mut Staged<'_, T>, cluster: u32) -> Result<bool> {
        match self.position(cluster) {
            Some((byte, bit)) if self.bits[byte] & bit == 0 => {
                let old = fs.byte_at_rank(Rank::New, self.place(byte)?, self.bits[byte])?;
                Ok(old & bit == 0)
            }
            _ => Ok(false),
        }
    }

    fn set<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        cluster: u32,
        used: bool,
    ) -> Result<()> {
        let (byte, bit) = self
            .position(cluster)
            .ok_or(ExFatError::InvalidCluster { cluster })?;
        let (rank, bits) = if used {
            (Rank::New, self.bits[byte] | bit)
        } else {
            (Rank::Free, self.bits[byte] & !bit)
        };
        fs.put(rank, self.place(byte)?, &[bits])?;
        self.bits[byte] = bits;
        if used {
            self.free -= 1;
        } else {
            self.free += 1;
        }
        Ok(())
    }

    /// Allocates up to `limit` contiguous clusters, after the cluster `last` if
    /// possible. Returns the first one and the count, which is at least 1. `owner`
    /// identifies the file for its reserved clusters.
    pub(super) fn take_run<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        last: Option<u32>,
        limit: u32,
        owner: Option<usize>,
    ) -> Result<(u32, u32)> {
        let is_open =
            |bitmap: &Self, cluster| bitmap.reserved.end_of_other(owner, cluster).is_none();
        let after = match last.and_then(|last| last.checked_add(1)) {
            Some(after) if is_open(self, after) && self.is_free(fs, after)? => Some(after),
            _ => None,
        };
        let start = match after {
            Some(after) => after,
            None => self.find_free(fs, owner)?.ok_or(ExFatError::DiskFull)?,
        };
        let mut count = 0;
        while count < limit {
            let cluster = start + count;
            // The first one can be a cluster that another file had reserved.
            let taken = if count == 0 || is_open(self, cluster) && self.is_free(fs, cluster)? {
                self.set(fs, cluster, true)
            } else {
                break;
            };
            match taken {
                Ok(()) => count += 1,
                // The next call finds the error again, if it stays.
                Err(_) if count > 0 => break,
                Err(error) => return Err(error),
            }
        }
        if after.is_none() || (start..start + count).contains(&self.next) {
            self.next = start + count;
        }
        Ok((start, count))
    }

    /// Keeps other files away from the clusters after a file that grows step by step.
    /// A larger file gets more of them.
    pub(super) fn reserve_after(&mut self, owner: usize, last: u32, old_count: u32) {
        let most = u32::try_from(LARGEST_RESERVE / self.cluster_size).unwrap_or(u32::MAX);
        let start = last + 1;
        let end = start
            .saturating_add(old_count.clamp(1, most.max(1)))
            .min(self.clusters + 2);
        self.reserved.reserve(owner, start, end);
        if (start..end).contains(&self.next) {
            self.next = end;
        }
    }

    /// Takes the reserved clusters of a file back. The next file can have them, if no
    /// other one came after them.
    pub(super) fn release_reserved(&mut self, owner: usize) {
        if let Some((start, end)) = self.reserved.release(owner)
            && self.next == end
        {
            self.next = start;
        }
    }

    /// Finds the next free cluster, and starts again at the front once.
    fn find_free<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        owner: Option<usize>,
    ) -> Result<Option<u32>> {
        if let Some(cluster) = self.search(fs, owner)? {
            return Ok(Some(cluster));
        }
        self.reserved.clear();
        if let Some(cluster) = self.search(fs, None)? {
            return Ok(Some(cluster));
        }
        // The rest becomes free only when the source has the changes.
        fs.commit()?;
        self.search(fs, None)
    }

    fn search<T: Read + Seek>(
        &self,
        fs: &mut Staged<'_, T>,
        owner: Option<usize>,
    ) -> Result<Option<u32>> {
        let end = self.clusters + 2;
        let middle = self.next.clamp(2, end);
        for (mut cluster, end) in [(middle, end), (2, middle)] {
            while cluster < end {
                let Some((byte, _)) = self.position(cluster) else {
                    break;
                };
                // Skip eight clusters in use at a time.
                if (cluster - 2).is_multiple_of(8) && self.bits[byte] == 0xFF {
                    cluster = cluster.saturating_add(8);
                } else if let Some(next) = self.reserved.end_of_other(owner, cluster) {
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

    /// Frees a cluster. Nothing happens if it is free.
    pub(super) fn release<T: Read + Write + Seek>(
        &mut self,
        fs: &mut Staged<'_, T>,
        cluster: u32,
    ) -> Result<()> {
        if self.is_used(cluster) {
            self.set(fs, cluster, false)?;
        }
        Ok(())
    }
}
