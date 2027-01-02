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

/// The start of a chain.
#[derive(Clone, Copy, Debug)]
pub struct ChainStart {
    /// The first cluster.
    pub first: u32,
    /// A number that changes with each change of a link of the chain. A request
    /// does not use a cursor of another version, whose links can be old.
    pub version: u64,
}

/// The place of the last access in a chain, so that the next one does not start at
/// the front.
#[derive(Debug)]
pub struct ChainCursor {
    version: u64,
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

    fn visit<C: ClusterChains, R: Read + Seek>(
        &mut self,
        volume: &C,
        fs: &mut R,
        first: u32,
        offset: u64,
        length: u64,
        mut access: impl FnMut(&mut R, u64, u64) -> Result<(), C::Error>,
    ) -> Result<u64, C::Error> {
        let cluster_size = u64::from(volume.cluster_size());
        let mut done = 0;
        while done < length {
            let position = offset.saturating_add(done);
            let index = u32::try_from(position / cluster_size).unwrap_or(u32::MAX);
            if !self.move_to(volume, fs, first, index)? {
                break;
            }
            let within = position % cluster_size;
            let start = volume.cluster_offset(self.cluster)? + within;
            // One request has all clusters that follow each other.
            let mut piece = cluster_size - within;
            while piece < length - done
                && let Some(next) = volume.next_cluster(fs, self.cluster, &mut self.cache)?
                && Some(next) == self.cluster.checked_add(1)
            {
                self.index += 1;
                self.cluster = next;
                piece += cluster_size;
            }
            let piece = piece.min(length - done);
            access(fs, start, piece)?;
            done += piece;
        }
        Ok(done)
    }
}

/// Calls `access` for each piece of `length` bytes at `offset` of a chain that is
/// together in the volume, with the offset in the volume and the length. Returns the
/// number of bytes, which is smaller than `length` only if the chain ends.
///
/// `cursors` belong to this chain.
///
/// # Errors
///
/// Returns the first error of `access`, or an error if the chain is damaged or
/// cannot be read, or if an allocation fails.
pub fn visit_chain<C: ClusterChains, R: Read + Seek>(
    volume: &C,
    fs: &mut R,
    chain: ChainStart,
    cursors: &Spare<ChainCursor>,
    (offset, length): (u64, u64),
    access: impl FnMut(&mut R, u64, u64) -> Result<(), C::Error>,
) -> Result<u64, C::Error> {
    let ChainStart { first, version } = chain;
    let mut cursor = cursors.take().unwrap_or_else(|| ChainCursor {
        version,
        index: 0,
        cluster: first,
        cache: BlockCache::new(volume.table_block()),
    });
    if cursor.version != version {
        (cursor.version, cursor.index, cursor.cluster) = (version, 0, first);
        cursor.cache.clear();
    }
    cursor.cache.reserve()?;
    let result = cursor.visit(volume, fs, first, offset, length, access);
    cursors.put(cursor);
    result
}

/// Reads the data of a chain at `offset`, and returns the number of bytes. It is
/// smaller than the buffer only if the chain ends.
///
/// # Errors
///
/// Returns an error if the chain is damaged, if the data cannot be read, or if
/// an allocation fails.
pub fn read_chain<C: ClusterChains, R: Read + Seek>(
    volume: &C,
    fs: &mut R,
    chain: ChainStart,
    cursors: &Spare<ChainCursor>,
    offset: u64,
    buffer: &mut [u8],
) -> Result<usize, C::Error> {
    let length = buffer.len() as u64;
    let mut filled = 0;
    visit_chain(
        volume,
        fs,
        chain,
        cursors,
        (offset, length),
        |fs, start, piece| {
            let rest = &mut buffer[filled..];
            let piece = usize::try_from(piece).map_or(rest.len(), |piece| piece.min(rest.len()));
            fs.seek(SeekFrom::Start(start))?;
            fs.read_exact(&mut rest[..piece])?;
            filled += piece;
            Ok(())
        },
    )?;
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ErrorKind;
    use crate::io::Cursor;

    /// Clusters of four bytes after a table with one byte for each. A link to 0
    /// ends a chain.
    struct Volume;

    const CHAIN: ChainStart = ChainStart {
        first: 1,
        version: 0,
    };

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
            let count = read_chain(&Volume, &mut fs, CHAIN, &cursors, start, &mut buffer);
            assert_eq!(count.expect("a valid chain"), length);
            assert_eq!(buffer, content[offset..offset + length]);
        }
        let mut buffer = [0; 8];
        let count = read_chain(&Volume, &mut fs, CHAIN, &cursors, 14, &mut buffer);
        assert_eq!(count.expect("the end of the chain"), 2);
    }

    #[test]
    fn a_new_version_sees_a_longer_chain() {
        let mut image = std::vec![0, 2, 0, 0, 0, 0, 0, 0];
        image.extend(0..32);
        let mut fs = Cursor::new(image);
        let cursors = Spare::new();
        let mut buffer = [0; 12];
        let count = read_chain(&Volume, &mut fs, CHAIN, &cursors, 0, &mut buffer);
        assert_eq!(count.expect("two clusters"), 8);

        fs.get_mut()[2] = 3;
        let longer = ChainStart {
            version: 1,
            ..CHAIN
        };
        let count = read_chain(&Volume, &mut fs, longer, &cursors, 0, &mut buffer);
        assert_eq!(count.expect("three clusters"), 12);
    }

    #[test]
    fn a_loop_ends() {
        let mut image = std::vec![0, 2, 1, 0, 0, 0, 0, 0];
        image.extend(0..32);
        let mut buffer = [0; 64];
        let result = read_chain(
            &Volume,
            &mut Cursor::new(image),
            CHAIN,
            &Spare::new(),
            0,
            &mut buffer,
        );
        assert!(result.is_err());
    }
}
