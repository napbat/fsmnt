//! Reads the data of a file whose clusters are a linked list, as in FAT.

use super::{BlockCache, Error, Read, Seek, SeekFrom};
use crate::memory::{OutOfMemory, Spare};

/// A volume whose table links each cluster to the next one of its file.
pub trait ClusterChains {
    /// The error type of the parser.
    type Error: From<Error> + From<OutOfMemory>;

    /// Returns the number of bytes in a cluster.
    fn cluster_size(&self) -> u32;

    /// Returns the number of bytes of the table to read at a time.
    fn table_block(&self) -> usize;

    /// Returns the offset in the volume of a cluster.
    ///
    /// # Errors
    ///
    /// Returns an error if the volume does not have the cluster.
    fn cluster_offset(&self, cluster: u32) -> Result<u64, Self::Error>;

    /// Returns the cluster after `cluster`, or `None` at the end of the chain.
    ///
    /// # Errors
    ///
    /// Returns an error if the link is damaged or cannot be read.
    fn next_cluster<R: Read + Seek>(
        &self,
        fs: &mut R,
        cluster: u32,
        cache: &mut BlockCache,
    ) -> Result<Option<u32>, Self::Error>;

    /// Checks that a chain can have a cluster with this index. A chain with more
    /// clusters than the volume is a loop.
    ///
    /// # Errors
    ///
    /// Returns an error for a loop.
    fn check_index(&self, index: u32) -> Result<(), Self::Error>;
}

/// The place of the last read in a chain, so that the next one does not start at
/// the front.
#[derive(Debug)]
pub struct ChainCursor {
    index: u32,
    cluster: u32,
    cache: BlockCache,
}

impl ChainCursor {
    /// Moves to the cluster at `index`, and returns whether the chain has it.
    fn move_to<C: ClusterChains, R: Read + Seek>(
        &mut self,
        volume: &C,
        fs: &mut R,
        first: u32,
        index: u32,
    ) -> Result<bool, C::Error> {
        volume.check_index(index)?;
        if index < self.index {
            (self.index, self.cluster) = (0, first);
        }
        while self.index < index {
            let Some(next) = volume.next_cluster(fs, self.cluster, &mut self.cache)? else {
                return Ok(false);
            };
            self.index += 1;
            self.cluster = next;
        }
        Ok(true)
    }

    fn read<C: ClusterChains, R: Read + Seek>(
        &mut self,
        volume: &C,
        fs: &mut R,
        first: u32,
        mut offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, C::Error> {
        let cluster_size = u64::from(volume.cluster_size());
        let mut filled = 0;
        while filled < buffer.len() {
            let index = u32::try_from(offset / cluster_size).unwrap_or(u32::MAX);
            if !self.move_to(volume, fs, first, index)? {
                break;
            }
            let within = offset % cluster_size;
            let start = volume.cluster_offset(self.cluster)? + within;
            let rest = &mut buffer[filled..];
            // One request reads all clusters that follow each other.
            let mut length = cluster_size - within;
            while length < rest.len() as u64
                && let Some(next) = volume.next_cluster(fs, self.cluster, &mut self.cache)?
                && Some(next) == self.cluster.checked_add(1)
            {
                self.index += 1;
                self.cluster = next;
                length += cluster_size;
            }
            let length =
                usize::try_from(length).map_or(rest.len(), |length| length.min(rest.len()));
            fs.seek(SeekFrom::Start(start))?;
            fs.read_exact(&mut rest[..length])?;
            filled += length;
            offset += length as u64;
        }
        Ok(filled)
    }
}

/// Reads the data of the chain from `first` at `offset`, and returns the number
/// of bytes. It is smaller than the buffer only if the chain ends.
///
/// `cursors` belong to this chain. A change of the chain makes them invalid.
///
/// # Errors
///
/// Returns an error if the chain is damaged, if the data cannot be read, or if
/// an allocation fails.
pub fn read_chain<C: ClusterChains, R: Read + Seek>(
    volume: &C,
    fs: &mut R,
    first: u32,
    cursors: &Spare<ChainCursor>,
    offset: u64,
    buffer: &mut [u8],
) -> Result<usize, C::Error> {
    let mut cursor = cursors.take().unwrap_or_else(|| ChainCursor {
        index: 0,
        cluster: first,
        cache: BlockCache::new(volume.table_block()),
    });
    cursor.cache.reserve()?;
    let result = cursor.read(volume, fs, first, offset, buffer);
    cursors.put(cursor);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;
    use crate::io::Cursor;

    /// Clusters of four bytes after a table with one byte for each. A link to 0
    /// ends a chain.
    struct Volume;

    impl ClusterChains for Volume {
        type Error = Error;

        fn cluster_size(&self) -> u32 {
            4
        }

        fn table_block(&self) -> usize {
            8
        }

        fn cluster_offset(&self, cluster: u32) -> Result<u64, Error> {
            Ok(8 + u64::from(cluster) * 4)
        }

        fn next_cluster<R: Read + Seek>(
            &self,
            fs: &mut R,
            cluster: u32,
            cache: &mut BlockCache,
        ) -> Result<Option<u32>, Error> {
            let mut link = [0];
            cache.read_exact_at(fs, u64::from(cluster), &mut link)?;
            Ok(Some(u32::from(link[0])).filter(|&next| next != 0))
        }

        fn check_index(&self, index: u32) -> Result<(), Error> {
            if index < 8 {
                Ok(())
            } else {
                Err(ErrorKind::InvalidData.into())
            }
        }
    }

    #[test]
    fn a_read_follows_the_chain_in_each_direction() {
        // 1, 2, 5, 3.
        let mut image = std::vec![0, 2, 5, 0, 0, 3, 0, 0];
        image.extend(0..32);
        let mut fs = Cursor::new(image);
        let content = [4, 5, 6, 7, 8, 9, 10, 11, 20, 21, 22, 23, 12, 13, 14, 15_u8];
        let cursors = Spare::new();
        for (offset, length) in [(0, 16), (9, 3), (2, 12), (15, 1), (0, 1)] {
            let mut buffer = std::vec![0; length];
            let start = u64::try_from(offset).expect("small");
            let count = read_chain(&Volume, &mut fs, 1, &cursors, start, &mut buffer);
            assert_eq!(count.expect("a valid chain"), length);
            assert_eq!(buffer, content[offset..offset + length]);
        }
        let mut buffer = [0; 8];
        let count = read_chain(&Volume, &mut fs, 1, &cursors, 14, &mut buffer);
        assert_eq!(count.expect("the end of the chain"), 2);
    }

    #[test]
    fn a_loop_ends() {
        let mut image = std::vec![0, 2, 1, 0, 0, 0, 0, 0];
        image.extend(0..32);
        let mut buffer = [0; 64];
        let result = read_chain(
            &Volume,
            &mut Cursor::new(image),
            1,
            &Spare::new(),
            0,
            &mut buffer,
        );
        assert!(result.is_err());
    }
}
