//! The clusters of one file.

use super::table::Table;
use super::{read_at, write_at, write_zeros};
use crate::error::{FatError, Result};
use crate::fat::Fat;
use crate::io::{Read, Seek, Write};

/// A list of clusters that can grow and shrink.
#[derive(Debug)]
pub(super) struct Chain {
    first: Option<u32>,
    /// The length and the last cluster, after the first walk over the chain.
    extent: Option<(u32, u32)>,
    /// The index and the cluster of the last access, so that the next one does
    /// not start at the front.
    cursor: Option<(u32, u32)>,
}

impl Chain {
    pub(super) const fn new(first: Option<u32>) -> Self {
        Self {
            first,
            extent: None,
            cursor: None,
        }
    }

    pub(super) const fn first(&self) -> Option<u32> {
        self.first
    }

    /// Returns the number of clusters. The first call checks the whole chain.
    pub(super) fn len<T: Read + Write + Seek>(
        &mut self,
        table: &mut Table,
        fs: &mut T,
    ) -> Result<u32> {
        Ok(self.extent(table, fs)?.map_or(0, |(count, _)| count))
    }

    fn extent<T: Read + Write + Seek>(
        &mut self,
        table: &mut Table,
        fs: &mut T,
    ) -> Result<Option<(u32, u32)>> {
        if self.extent.is_none()
            && let Some(first) = self.first
        {
            self.extent = Some(table.measure(fs, first)?);
        }
        Ok(self.extent)
    }

    /// Returns the cluster at `index`, which is below the length.
    fn cluster_at<T: Read + Write + Seek>(
        &mut self,
        table: &mut Table,
        fs: &mut T,
        index: u32,
    ) -> Result<u32> {
        let front = (0, self.first.unwrap_or(0));
        let (mut position, mut cluster) = self
            .cursor
            .filter(|&(position, _)| position <= index)
            .unwrap_or(front);
        while position < index {
            cluster = table
                .next(fs, cluster)?
                .ok_or(FatError::InvalidCluster { cluster })?;
            position += 1;
        }
        self.cursor = Some((position, cluster));
        Ok(cluster)
    }

    /// Adds `count` clusters with any content. A failure adds none.
    pub(super) fn grow<T: Read + Write + Seek>(
        &mut self,
        table: &mut Table,
        fs: &mut T,
        count: u32,
    ) -> Result<()> {
        let extent = self.extent(table, fs)?;
        let (first, last) = table.allocate(fs, count)?;
        let old_count = if let Some((old_count, old_last)) = extent {
            if let Err(error) = table.link(fs, old_last, Some(first)) {
                // Nothing uses the clusters yet. Report the first error.
                let _ = table.free_chain(fs, first);
                return Err(error);
            }
            old_count
        } else {
            self.first = Some(first);
            0
        };
        self.extent = Some((old_count + count, last));
        Ok(())
    }

    /// Frees all clusters after the first `keep` ones.
    pub(super) fn cut<T: Read + Write + Seek>(
        &mut self,
        table: &mut Table,
        fs: &mut T,
        keep: u32,
    ) -> Result<()> {
        if self.len(table, fs)? <= keep {
            return Ok(());
        }
        let rest = if keep == 0 {
            self.extent = None;
            self.first.take()
        } else {
            let last = self.cluster_at(table, fs, keep - 1)?;
            let rest = table.next(fs, last)?;
            table.link(fs, last, None)?;
            // The chain must end before its old clusters become free.
            table.flush(fs)?;
            self.extent = Some((keep, last));
            rest
        };
        self.cursor = None;
        rest.map_or(Ok(()), |rest| table.free_chain(fs, rest))
    }

    /// Calls `access` for each piece of `length` bytes at `offset` that is
    /// contiguous in the volume, with the offset in the volume and the length.
    ///
    /// The chain must have these bytes.
    fn for_each_piece<T: Read + Write + Seek>(
        &mut self,
        volume: (&Fat, &mut Table),
        fs: &mut T,
        mut offset: u64,
        mut length: u64,
        mut access: impl FnMut(&mut T, u64, u64) -> Result<()>,
    ) -> Result<()> {
        let (fat, table) = volume;
        let cluster_size = u64::from(fat.cluster_size());
        while length > 0 {
            let mut index =
                u32::try_from(offset / cluster_size).map_err(|_| FatError::FileTooLarge)?;
            let within = offset % cluster_size;
            let start = self.cluster_at(table, fs, index)?;
            let mut cluster = start;
            let mut piece = cluster_size - within;
            while piece < length && table.next(fs, cluster)? == Some(cluster + 1) {
                cluster += 1;
                index += 1;
                piece += cluster_size;
            }
            self.cursor = Some((index, cluster));
            let piece = piece.min(length);
            access(fs, fat.cluster_offset(start)? + within, piece)?;
            offset += piece;
            length -= piece;
        }
        Ok(())
    }

    /// Fills `data` from `offset`.
    pub(super) fn read<T: Read + Write + Seek>(
        &mut self,
        volume: (&Fat, &mut Table),
        fs: &mut T,
        offset: u64,
        data: &mut [u8],
    ) -> Result<()> {
        let length = u64::try_from(data.len()).map_err(|_| FatError::FileTooLarge)?;
        let mut rest = data;
        self.for_each_piece(volume, fs, offset, length, |fs, position, piece| {
            let piece = usize::try_from(piece).map_err(|_| FatError::FileTooLarge)?;
            let (now, later) = core::mem::take(&mut rest).split_at_mut(piece);
            rest = later;
            read_at(fs, position, now)
        })
    }

    /// Stores `data` at `offset`.
    pub(super) fn write<T: Read + Write + Seek>(
        &mut self,
        volume: (&Fat, &mut Table),
        fs: &mut T,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let length = u64::try_from(data.len()).map_err(|_| FatError::FileTooLarge)?;
        let mut rest = data;
        self.for_each_piece(volume, fs, offset, length, |fs, position, piece| {
            let piece = usize::try_from(piece).map_err(|_| FatError::FileTooLarge)?;
            let (now, later) = rest.split_at(piece);
            rest = later;
            write_at(fs, position, now)
        })
    }

    /// Stores zeros from `start` to `end`.
    pub(super) fn clear<T: Read + Write + Seek>(
        &mut self,
        volume: (&Fat, &mut Table),
        fs: &mut T,
        start: u64,
        end: u64,
    ) -> Result<()> {
        self.for_each_piece(volume, fs, start, end.saturating_sub(start), write_zeros)
    }
}
