//! The FAT, which links the clusters of a file that is not contiguous.

use alloc::vec;
use alloc::vec::Vec;

use super::{read_at, write_at};
use crate::error::{ExFatError, Result};
use crate::exfat::ExFat;
use crate::io::{Read, Seek, Write};

/// The entry of the last cluster of a chain.
const END: u32 = 0xFFFF_FFFF;

/// The smallest value that ends a chain.
const END_MIN: u32 = 0xFFFF_FFF8;

/// The FAT, with one sector in memory.
///
/// It writes the sector when it needs another one, so the changes reach the
/// source in the order of the calls.
#[derive(Debug)]
pub(super) struct Table {
    start: u64,
    clusters: u32,
    block: Vec<u8>,
    /// The offset in the table of the sector in `block`.
    block_start: Option<u64>,
    block_changed: bool,
}

impl Table {
    pub(super) fn new(exfat: &ExFat) -> Result<Self> {
        let sector_size =
            usize::try_from(exfat.bytes_per_sector()).map_err(|_| ExFatError::DiskFull)?;
        Ok(Self {
            start: exfat.fat_offset(),
            clusters: exfat.cluster_count(),
            block: vec![0; sector_size],
            block_start: None,
            block_changed: false,
        })
    }

    fn is_cluster(&self, cluster: u32) -> bool {
        cluster >= 2 && cluster - 2 < self.clusters
    }

    /// Writes the changed sector.
    pub(super) fn flush<T: Write + Seek>(&mut self, fs: &mut T) -> Result<()> {
        if let Some(block_start) = self.block_start.filter(|_| self.block_changed) {
            write_at(fs, self.start + block_start, &self.block)?;
            self.block_changed = false;
        }
        Ok(())
    }

    /// Loads the sector of an entry, and returns the bytes of the entry.
    fn entry<T: Read + Write + Seek>(&mut self, fs: &mut T, cluster: u32) -> Result<&mut [u8; 4]> {
        let invalid = ExFatError::InvalidCluster { cluster };
        if !self.is_cluster(cluster) {
            return Err(invalid);
        }
        let size = u64::try_from(self.block.len()).map_err(|_| ExFatError::DiskFull)?;
        let offset = u64::from(cluster) * 4;
        let within = offset % size;
        let block_start = offset - within;
        if self.block_start != Some(block_start) {
            self.flush(fs)?;
            self.block_start = None;
            read_at(fs, self.start + block_start, &mut self.block)?;
            self.block_start = Some(block_start);
        }
        usize::try_from(within / 4)
            .ok()
            .and_then(|index| self.block.as_chunks_mut().0.get_mut(index))
            .ok_or(invalid)
    }

    /// Returns the cluster after `cluster`, or `None` at the end of the chain.
    pub(super) fn next<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        cluster: u32,
    ) -> Result<Option<u32>> {
        match u32::from_le_bytes(*self.entry(fs, cluster)?) {
            // The reader takes 0 and 1 for the end too.
            0 | 1 | END_MIN.. => Ok(None),
            next if self.is_cluster(next) => Ok(Some(next)),
            next => Err(ExFatError::InvalidCluster { cluster: next }),
        }
    }

    /// Links `cluster` to `next`, or makes it the end of its chain.
    pub(super) fn link<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        cluster: u32,
        next: Option<u32>,
    ) -> Result<()> {
        *self.entry(fs, cluster)? = next.unwrap_or(END).to_le_bytes();
        self.block_changed = true;
        Ok(())
    }

    /// Makes a chain of `count` contiguous clusters.
    pub(super) fn link_run<T: Read + Write + Seek>(
        &mut self,
        fs: &mut T,
        first: u32,
        count: u32,
    ) -> Result<()> {
        let end = first + count;
        for cluster in first..end {
            self.link(fs, cluster, Some(cluster + 1).filter(|&next| next < end))?;
        }
        Ok(())
    }
}
