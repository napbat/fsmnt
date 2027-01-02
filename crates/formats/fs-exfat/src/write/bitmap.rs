//! The allocation bitmap on the disk.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_to_vec};

use super::write_at;
use crate::error::{ExFatError, Result};
use crate::exfat::ExFat;
use crate::io::{Read, Seek, Write};

/// The allocation bitmap, with one bit for each cluster.
///
/// The bits are in memory. It writes a changed sector when a change needs
/// another sector, so the changes reach the source in the order of the calls.
#[derive(Debug)]
pub(super) struct Bitmap {
    bits: Vec<u8>,
    /// The number of data clusters. The first one has the number 2.
    clusters: u32,
    /// The offsets in the volume of the clusters that hold the bitmap.
    places: Vec<u64>,
    cluster_size: usize,
    sector_size: usize,
    /// The index of the sector that the source does not have yet.
    changed: Option<usize>,
    free: u32,
    /// Where the search for a free cluster starts.
    next: u32,
}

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
            sector_size: size(exfat.bytes_per_sector())?,
            changed: None,
            free: loaded.free_count(),
            next: 2,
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

    fn is_free(&self, cluster: u32) -> bool {
        self.position(cluster)
            .is_some_and(|(byte, bit)| self.bits[byte] & bit == 0)
    }

    /// Writes the changed sector.
    pub(super) fn flush<T: Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        if let Some(sector) = self.changed {
            let start = sector * self.sector_size;
            let end = (start + self.sector_size).min(self.bits.len());
            let within =
                u64::try_from(start % self.cluster_size).map_err(|_| ExFatError::FileTooLarge)?;
            let place = self.places[start / self.cluster_size] + within;
            write_at(fs, place, &self.bits[start..end])?;
            self.changed = None;
        }
        Ok(())
    }

    fn set<T: Write + Seek>(&mut self, fs: &mut T, cluster: u32, used: bool) -> Result<()> {
        let (byte, bit) = self
            .position(cluster)
            .ok_or(ExFatError::InvalidCluster { cluster })?;
        let sector = byte / self.sector_size;
        if self.changed != Some(sector) {
            self.flush(fs)?;
        }
        self.changed = Some(sector);
        if used {
            self.bits[byte] |= bit;
            self.free -= 1;
        } else {
            self.bits[byte] &= !bit;
            self.free += 1;
        }
        Ok(())
    }

    /// Allocates up to `limit` contiguous clusters, after the cluster `last` if
    /// possible. Returns the first one and the count, which is at least 1.
    pub(super) fn take_run<T: Write + Seek>(
        &mut self,
        fs: &mut T,
        last: Option<u32>,
        limit: u32,
    ) -> Result<(u32, u32)> {
        let start = match last.and_then(|last| last.checked_add(1)) {
            Some(after) if self.is_free(after) => after,
            _ => self.find_free().ok_or(ExFatError::DiskFull)?,
        };
        let mut count = 0;
        while count < limit && self.is_free(start + count) {
            match self.set(fs, start + count, true) {
                Ok(()) => count += 1,
                // The next call finds the error again, if it stays.
                Err(_) if count > 0 => break,
                Err(error) => return Err(error),
            }
        }
        self.next = start + count;
        Ok((start, count))
    }

    /// Finds the next free cluster, and starts again at the front once.
    fn find_free(&self) -> Option<u32> {
        let end = self.clusters + 2;
        let start = self.next.clamp(2, end);
        self.find_free_in(start, end)
            .or_else(|| self.find_free_in(2, start))
    }

    fn find_free_in(&self, mut cluster: u32, end: u32) -> Option<u32> {
        while cluster < end {
            let (byte, _) = self.position(cluster)?;
            // Skip eight clusters in use at a time.
            if (cluster - 2).is_multiple_of(8) && self.bits[byte] == 0xFF {
                cluster = cluster.saturating_add(8);
            } else if self.is_free(cluster) {
                return Some(cluster);
            } else {
                cluster += 1;
            }
        }
        None
    }

    /// Frees a cluster. Nothing happens if it is free.
    pub(super) fn release<T: Write + Seek>(&mut self, fs: &mut T, cluster: u32) -> Result<()> {
        if self.is_used(cluster) {
            self.set(fs, cluster, false)?;
        }
        Ok(())
    }
}
