//! The clusters of one file.

use super::table::{NewClusters, Table};
use crate::error::{FatError, Result};
use crate::io::{Read, Seek, Write};

/// A list of clusters that can grow and shrink.
#[derive(Clone, Copy, Debug)]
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

    /// Returns the number of clusters without a walk over the chain. It is `None`
    /// if nobody counted them yet.
    pub(super) fn known_len(&self) -> Option<u32> {
        match self.first {
            Some(_) => self.extent.map(|(count, _)| count),
            None => Some(0),
        }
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

    /// Adds clusters from [`Table::allocate`] to the end. A failure makes them free
    /// again.
    pub(super) fn append<T: Read + Write + Seek>(
        &mut self,
        table: &mut Table,
        fs: &mut T,
        new: NewClusters,
    ) -> Result<()> {
        let linked = match self.extent(table, fs) {
            Ok(Some((old_count, old_last))) => table
                .link(fs, old_last, Some(new.first))
                .map(|()| old_count),
            Ok(None) => {
                self.first = Some(new.first);
                Ok(0)
            }
            Err(error) => Err(error),
        };
        match linked {
            Ok(old_count) => {
                self.extent = Some((old_count + new.count, new.last));
                Ok(())
            }
            Err(error) => {
                // Nothing uses the clusters yet. Report the first error.
                let _ = table.free_chain(fs, new.first);
                Err(error)
            }
        }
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
}
