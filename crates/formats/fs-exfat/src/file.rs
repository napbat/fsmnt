//! File data reader for exFAT.
//!
//! [`ExFatFile`] provides seekable, read-only access to a file's data
//! stream. It supports both FAT-chained and contiguous (`NoFatChain`)
//! cluster layouts.

use alloc::vec::Vec;

use crate::entry_set::ExFatEntrySet;
use crate::error::{ExFatError, Result};
use crate::exfat::ExFat;
use crate::io::{Read, Seek, SeekFrom, seek_target};
use fsmnt_parser_core::memory::{OutOfMemory, try_push};
use fsmnt_parser_core::{ErrorKind, FsReadSeek};

#[derive(Debug, Clone, Copy)]
struct ClusterRun {
    /// Exclusive logical cluster index at the end of this run.
    logical_end: u32,
    /// First physical cluster in this run.
    physical_start: u32,
}

#[derive(Debug, Clone)]
enum ClusterChain {
    /// One physical cluster number per logical cluster.
    Dense(Vec<u32>),
    /// Physically consecutive clusters grouped into runs.
    Runs(Vec<ClusterRun>),
}

#[derive(Debug, Clone, Copy)]
struct FileGeometry {
    size: u32,
    count: u32,
    heap_offset: u64,
}

impl FileGeometry {
    fn from_exfat(exfat: &ExFat) -> Self {
        Self {
            size: exfat.cluster_size(),
            count: exfat.cluster_count(),
            heap_offset: exfat.cluster_heap_offset(),
        }
    }

    fn cluster_offset(self, cluster: u32) -> Result<u64> {
        if cluster < 2 || cluster > self.count.saturating_add(1) {
            return Err(ExFatError::InvalidCluster { cluster });
        }
        Ok(self.heap_offset + u64::from(cluster - 2) * u64::from(self.size))
    }
}

impl ClusterChain {
    fn from_dense(clusters: Vec<u32>) -> Result<Self> {
        let Some((&first, rest)) = clusters.split_first() else {
            return Ok(Self::Dense(clusters));
        };

        let dense_bytes = clusters.len().saturating_mul(core::mem::size_of::<u32>());
        let max_compact_runs = dense_bytes
            .saturating_sub(1)
            .checked_div(core::mem::size_of::<ClusterRun>())
            .unwrap_or(0);
        if max_compact_runs == 0 {
            return Ok(Self::Dense(clusters));
        }

        let mut runs = Vec::new();
        let mut physical_start = first;
        let mut previous = first;
        for (index, &cluster) in rest.iter().enumerate() {
            if previous.checked_add(1) != Some(cluster) {
                if runs.len() == max_compact_runs {
                    return Ok(Self::Dense(clusters));
                }
                let run = ClusterRun {
                    logical_end: u32::try_from(index + 1)
                        .expect("an exFAT cluster chain contains at most u32::MAX clusters"),
                    physical_start,
                };
                try_push(&mut runs, run)?;
                physical_start = cluster;
            }
            previous = cluster;
        }
        if runs.len() == max_compact_runs {
            return Ok(Self::Dense(clusters));
        }
        let last = ClusterRun {
            logical_end: u32::try_from(clusters.len())
                .expect("an exFAT cluster chain contains at most u32::MAX clusters"),
            physical_start,
        };
        try_push(&mut runs, last)?;
        Ok(Self::Runs(runs))
    }

    /// Returns the cluster at `index`, and how many clusters follow each other
    /// from there. This is at most `limit`.
    fn run_at(&self, index: u32, limit: u32) -> Option<(u32, u32)> {
        match self {
            Self::Dense(clusters) => {
                let rest = clusters.get(usize::try_from(index).ok()?..)?;
                let first = *rest.first()?;
                let run = (0..limit).zip(rest);
                let follows = |&(distance, &cluster): &(u32, &u32)| {
                    first.checked_add(distance) == Some(cluster)
                };
                let count = run.take_while(follows).count();
                Some((first, u32::try_from(count).ok()?))
            }
            Self::Runs(runs) => {
                let run_index = runs.partition_point(|run| run.logical_end <= index);
                let run = runs.get(run_index)?;
                let start = run_index
                    .checked_sub(1)
                    .map_or(0, |previous| runs[previous].logical_end);
                let first = run.physical_start.checked_add(index - start)?;
                Some((first, (run.logical_end - index).min(limit)))
            }
        }
    }
}

/// Read-only handle to an exFAT file's data stream.
///
/// Created via [`ExFat::open_file`] or from an [`ExFatEntrySet`](crate::ExFatEntrySet).
/// [`read_at`](Self::read_at) reads at any offset, from many threads at the same
/// time. [`FsReadSeek`] adds a position for one reader.
///
/// # Cluster layout modes
///
/// - **FAT-chained** (default): clusters are linked via the FAT.
///   The full chain is resolved at construction time for O(1) seek.
/// - **Contiguous** (`NoFatChain` flag): clusters are laid out
///   sequentially from `first_cluster`. No FAT lookups needed.
#[derive(Debug, Clone)]
pub struct ExFatFile {
    geometry: FileGeometry,
    first_cluster: u32,
    data_length: u64,
    /// The bytes that were written. The rest of the file reads as zeros.
    valid_length: u64,
    position: u64,
    contiguous: bool,
    /// Pre-resolved cluster chain (FAT-chained mode only).
    /// Empty when `contiguous` is true.
    cluster_chain: ClusterChain,
}

impl ExFatFile {
    /// Creates a file handle from the entry set of a file.
    ///
    /// # Errors
    ///
    /// See [`new`](Self::new).
    pub fn from_entry<T>(exfat: &ExFat, fs: &mut T, entry: &ExFatEntrySet) -> Result<Self>
    where
        T: Read + Seek,
    {
        let mut file = Self::new(
            exfat,
            fs,
            entry.first_cluster(),
            entry.data_length(),
            entry.no_fat_chain(),
        )?;
        file.valid_length = entry.valid_data_length();
        Ok(file)
    }

    /// Creates a file handle for a deleted file. Its clusters follow each other, or the FAT
    /// still has all of them.
    pub(crate) fn of_deleted<T: Read + Seek>(
        exfat: &ExFat,
        fs: &mut T,
        entry: &ExFatEntrySet,
        is_contiguous: bool,
    ) -> Result<Self> {
        let (first, length) = (entry.first_cluster(), entry.data_length());
        let mut file = Self::new(exfat, fs, first, length, is_contiguous)?;
        file.valid_length = entry.valid_data_length();
        Ok(file)
    }

    /// Creates a file handle from its stream metadata.
    ///
    /// For FAT-chained files, resolves the full cluster chain
    /// upfront by walking the FAT. For contiguous files, no FAT
    /// access is needed.
    ///
    /// # Errors
    ///
    /// Returns an error if the FAT chain cannot be read, contains an
    /// invalid cluster, or is shorter than `data_length` requires.
    pub fn new<T>(
        exfat: &ExFat,
        fs: &mut T,
        first_cluster: u32,
        data_length: u64,
        contiguous: bool,
    ) -> Result<Self>
    where
        T: Read + Seek,
    {
        let cluster_chain = if contiguous || data_length == 0 {
            ClusterChain::Dense(Vec::new())
        } else {
            let cluster_size = u64::from(exfat.cluster_size());
            let clusters_needed = data_length.saturating_add(cluster_size - 1) / cluster_size;
            if clusters_needed > u64::from(exfat.cluster_count()) {
                return Err(ExFatError::InvalidEntrySet {
                    reason: "declared data length exceeds the volume's cluster count",
                    byte_offset: 0,
                });
            }
            let capacity =
                usize::try_from(clusters_needed).map_err(|_| ExFatError::InvalidEntrySet {
                    reason: "cluster chain exceeds addressable memory",
                    byte_offset: 0,
                })?;
            let mut chain = Vec::new();
            chain
                .try_reserve_exact(capacity)
                .map_err(OutOfMemory::from)?;
            if first_cluster < 2 || first_cluster > exfat.cluster_count().saturating_add(1) {
                return Err(ExFatError::InvalidCluster {
                    cluster: first_cluster,
                });
            }

            if clusters_needed == 1 {
                // The stream metadata already identifies its sole cluster;
                // reading the FAT entry would only confirm an EOC marker that
                // is irrelevant to the declared file length.
                chain.push(first_cluster);
            } else {
                let mut iter = exfat.cluster_iter(first_cluster);
                while chain.len() < capacity {
                    let cluster = iter.next(fs).ok_or(ExFatError::InvalidEntrySet {
                        reason: "FAT chain too short for declared data length",
                        byte_offset: 0,
                    })??;
                    chain.push(cluster);
                }
            }

            ClusterChain::from_dense(chain)?
        };

        Ok(Self {
            geometry: FileGeometry::from_exfat(exfat),
            first_cluster,
            data_length,
            valid_length: data_length,
            position: 0,
            contiguous,
            cluster_chain,
        })
    }

    /// Returns where the byte at `offset` is in the volume, and how many bytes
    /// follow it there. This is at most `length`, which is not 0.
    fn place_of(&self, offset: u64, length: u64) -> Result<(u64, u64)> {
        let too_large = ExFatError::InvalidEntrySet {
            reason: "file offset exceeds addressable memory",
            byte_offset: offset,
        };
        let cluster_size = u64::from(self.geometry.size);
        let within = offset % cluster_size;
        let index = u32::try_from(offset / cluster_size);
        let limit = u32::try_from((within + length).div_ceil(cluster_size));
        let (Ok(index), Ok(limit)) = (index, limit) else {
            return Err(too_large);
        };
        let run = if self.contiguous {
            let first = self.first_cluster.checked_add(index);
            first.map(|first| (first, limit))
        } else {
            self.cluster_chain.run_at(index, limit)
        };
        let (first, count) = run.ok_or(ExFatError::InvalidCluster {
            cluster: self.first_cluster,
        })?;
        // The volume must also have the last cluster.
        self.geometry
            .cluster_offset(first.saturating_add(count - 1))?;
        let start = self.geometry.cluster_offset(first)? + within;
        let available = u64::from(count) * cluster_size - within;
        Ok((start, available.min(length)))
    }

    /// Reads at `offset`, and returns the number of bytes. It is smaller than
    /// the buffer only at the end of the file.
    ///
    /// # Errors
    ///
    /// Returns an error if the data cannot be read or its place is invalid.
    pub fn read_at<T: Read + Seek>(
        &self,
        fs: &mut T,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let fits = |end: u64| {
            let left = end.saturating_sub(offset);
            usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()))
        };
        let (stored, count) = (
            fits(self.valid_length.min(self.data_length)),
            fits(self.data_length),
        );
        let mut filled = 0;
        while filled < stored {
            let position = offset + filled as u64;
            let (start, length) = self.place_of(position, (stored - filled) as u64)?;
            let length = usize::try_from(length).map_err(|_| ErrorKind::InvalidInput)?;
            fs.seek(SeekFrom::Start(start))?;
            fs.read_exact(&mut buffer[filled..filled + length])?;
            filled += length;
        }
        buffer[stored..count].fill(0);
        Ok(count)
    }

    /// Logical position within this file's data stream.
    #[must_use]
    pub fn stream_position(&self) -> u64 {
        self.position
    }

    /// Total length of the file data in bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.data_length
    }

    /// Returns `true` if the file has zero data length.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.data_length == 0
    }
}

impl<R: Read + Seek> FsReadSeek<R> for ExFatFile {
    type Error = ExFatError;

    fn read(&mut self, fs: &mut R, buf: &mut [u8]) -> core::result::Result<usize, ExFatError> {
        let count = self.read_at(fs, self.position, buf)?;
        self.position += count as u64;
        Ok(count)
    }

    fn seek(&mut self, _fs: &mut R, pos: SeekFrom) -> core::result::Result<u64, ExFatError> {
        self.position =
            seek_target(pos, self.position, self.data_length).ok_or(ErrorKind::InvalidInput)?;
        Ok(self.position)
    }

    fn stream_position(&self) -> u64 {
        self.position
    }

    fn len(&self) -> u64 {
        self.data_length
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_helpers::*;
    use alloc::vec;
    use fsmnt_testkit::Cursor;

    #[test]
    fn read_contiguous_file() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);

        // Write file data in clusters 5 and 6 (contiguous)
        let data_off = cluster_heap_offset(5);
        for i in 0..1024 {
            image[data_off + i] = u8::try_from(i % 256).expect("the remainder fits in one byte");
        }

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();

        let mut file = ExFatFile::new(&exfat, &mut cursor, 5, 1024, true).unwrap();

        assert_eq!(file.len(), 1024);
        assert_eq!(file.stream_position(), 0);

        let mut buf = vec![0u8; 1024];
        let n = file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(n, 1024);

        for (i, &byte) in buf.iter().enumerate() {
            assert_eq!(
                byte,
                u8::try_from(i % 256).expect("the remainder fits in one byte"),
                "mismatch at byte {i}"
            );
        }

        assert_eq!(file.stream_position(), 1024);
        // Reading past end returns 0
        let n = file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn read_fat_chained_file() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        // Cluster chain: 5 -> 8 -> 3 -> EOC (non-contiguous)
        set_fat_entry(&mut image, 5, 8);
        set_fat_entry(&mut image, 8, 3);
        set_fat_entry(&mut image, 3, 0xFFFF_FFFF);

        // Write data: cluster 5 = 0xAA, cluster 8 = 0xBB, cluster 3 = 0xCC
        let off5 = cluster_heap_offset(5);
        for b in &mut image[off5..off5 + BPS] {
            *b = 0xAA;
        }
        let off8 = cluster_heap_offset(8);
        for b in &mut image[off8..off8 + BPS] {
            *b = 0xBB;
        }
        let off3 = cluster_heap_offset(3);
        for b in &mut image[off3..off3 + BPS] {
            *b = 0xCC;
        }

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();

        // File is 1200 bytes across 3 clusters (512 each)
        let mut file = ExFatFile::new(&exfat, &mut cursor, 5, 1200, false).unwrap();

        let mut buf = vec![0u8; 1200];
        let n = file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(n, 1200);

        // First 512 bytes from cluster 5
        assert!(buf[..512].iter().all(|&b| b == 0xAA));
        // Next 512 from cluster 8
        assert!(buf[512..1024].iter().all(|&b| b == 0xBB));
        // Last 176 from cluster 3
        assert!(buf[1024..1200].iter().all(|&b| b == 0xCC));
        assert!(matches!(file.cluster_chain, ClusterChain::Dense(_)));
    }

    #[test]
    fn consecutive_fat_clusters_use_compact_run_storage() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        for cluster in 5..10 {
            set_fat_entry(&mut image, cluster, cluster + 1);
        }
        set_fat_entry(&mut image, 10, 0xFFFF_FFFF);

        for cluster in 5..=10 {
            let offset = cluster_heap_offset(cluster);
            image[offset..offset + BPS]
                .fill(u8::try_from(cluster).expect("the test cluster number fits in one byte"));
        }

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();
        let mut file = ExFatFile::new(
            &exfat,
            &mut cursor,
            5,
            u64::try_from(6 * BPS).expect("the test length fits u64"),
            false,
        )
        .unwrap();

        assert!(matches!(
            &file.cluster_chain,
            ClusterChain::Runs(runs) if runs.len() == 1
        ));
        file.seek(&mut cursor, SeekFrom::Start(4 * 512 + 7))
            .unwrap();
        let mut output = [0u8; 4];
        file.read(&mut cursor, &mut output).unwrap();
        assert_eq!(output, [9; 4]);
    }

    #[test]
    fn seek_and_read() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);

        // Write recognizable data in cluster 5
        let off = cluster_heap_offset(5);
        for i in 0..BPS {
            image[off + i] = u8::try_from(i % 256).expect("the remainder fits in one byte");
        }

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();

        let mut file = ExFatFile::new(
            &exfat,
            &mut cursor,
            5,
            u64::try_from(BPS).expect("BPS fits u64"),
            true,
        )
        .unwrap();

        // Seek to offset 100
        let pos = file.seek(&mut cursor, SeekFrom::Start(100)).unwrap();
        assert_eq!(pos, 100);
        assert_eq!(file.stream_position(), 100);

        let mut buf = [0u8; 4];
        file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(buf, [100, 101, 102, 103]);

        // Seek relative
        file.seek(&mut cursor, SeekFrom::Current(-4)).unwrap();
        assert_eq!(file.stream_position(), 100);

        // Seek from end
        file.seek(&mut cursor, SeekFrom::End(-10)).unwrap();
        assert_eq!(
            file.stream_position(),
            u64::try_from(BPS).expect("BPS fits u64") - 10
        );
    }

    #[test]
    fn seek_negative_returns_error() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();

        let mut file = ExFatFile::new(&exfat, &mut cursor, 5, 100, true).unwrap();

        let result = file.seek(&mut cursor, SeekFrom::Current(-1));
        assert!(result.is_err());
    }

    #[test]
    fn read_empty_file() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();

        let mut file = ExFatFile::new(&exfat, &mut cursor, 0, 0, true).unwrap();

        assert_eq!(file.len(), 0);
        assert!(file.is_empty());

        let mut buf = [0u8; 10];
        let n = file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn read_crosses_cluster_boundary() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        // Contiguous clusters 5, 6
        let off5 = cluster_heap_offset(5);
        for b in &mut image[off5..off5 + BPS] {
            *b = 0x11;
        }
        let off6 = cluster_heap_offset(6);
        for b in &mut image[off6..off6 + BPS] {
            *b = 0x22;
        }

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();

        let mut file = ExFatFile::new(
            &exfat,
            &mut cursor,
            5,
            u64::try_from(2 * BPS).expect("test length fits u64"),
            true,
        )
        .unwrap();

        // Seek to 500 (12 bytes before cluster boundary at 512)
        file.seek(&mut cursor, SeekFrom::Start(500)).unwrap();

        let mut buf = [0u8; 24];
        let n = file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(n, 24);

        // First 12 bytes from cluster 5 (0x11)
        assert!(buf[..12].iter().all(|&b| b == 0x11));
        // Next 12 bytes from cluster 6 (0x22)
        assert!(buf[12..24].iter().all(|&b| b == 0x22));
    }

    #[test]
    fn partial_read_at_end_of_file() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);

        let off = cluster_heap_offset(5);
        for i in 0..BPS {
            image[off + i] = 0xFF;
        }

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();

        // File is 100 bytes, not a full cluster
        let mut file = ExFatFile::new(&exfat, &mut cursor, 5, 100, true).unwrap();

        // Try to read 200 bytes — should only get 100
        let mut buf = vec![0u8; 200];
        let n = file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(n, 100);
        assert!(buf[..100].iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn seek_past_eof_then_read_returns_zero() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();

        let mut file = ExFatFile::new(&exfat, &mut cursor, 5, 100, true).unwrap();

        // Seek past end
        let pos = file.seek(&mut cursor, SeekFrom::Start(200)).unwrap();
        assert_eq!(pos, 200);

        // Read should return 0 bytes (past EOF)
        let mut buf = [0u8; 10];
        let n = file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(n, 0);
    }

    /// A non-empty file must report `is_empty() == false`. Default
    /// `read_empty_file` only covers the 0-length case, leaving
    /// the `→ true` accessor mutation alive.
    #[test]
    fn is_empty_returns_false_for_non_zero_length() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();
        let file = ExFatFile::new(&exfat, &mut cursor, 5, 1, true).unwrap();
        assert!(!file.is_empty());
        assert_eq!(file.len(), 1);
    }

    /// After seeking partway in, a `read` larger than the remaining
    /// bytes must cap at `data_length - position`. Mutating `-` to
    /// `+` would inflate the cap to `data_length + position`,
    /// returning more bytes than the file holds.
    #[test]
    fn read_with_seek_caps_at_remaining_data_length() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        let off = cluster_heap_offset(5);
        for b in &mut image[off..off + BPS] {
            *b = 0xAA;
        }

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();
        let mut file = ExFatFile::new(&exfat, &mut cursor, 5, 100, true).unwrap();

        file.seek(&mut cursor, SeekFrom::Start(60)).unwrap();
        let mut buf = vec![0u8; 200];
        let n = file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(n, 40, "100 - 60 = 40 remaining bytes");
    }

    /// Within a single iteration of the inner read loop,
    /// `cluster_remaining = cluster_size - offset_in_cluster` caps
    /// the per-cluster chunk. Mutating `-` to `+` (line 143) or `%`
    /// to `+` (line 142) inflates the cap so the read pulls bytes
    /// from physically-adjacent disk space instead of following the
    /// FAT chain. A non-contiguous chain (5 -> 8) plus a seek to a
    /// non-zero offset within cluster 5 exposes the divergence.
    #[test]
    fn read_chained_seek_into_cluster_follows_chain() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        // Chain: 5 -> 8 -> EOC; cluster 6 is physically between 5
        // and 8 on disk but is *not* in the chain.
        set_fat_entry(&mut image, 5, 8);
        set_fat_entry(&mut image, 8, 0xFFFF_FFFF);

        let off5 = cluster_heap_offset(5);
        for b in &mut image[off5..off5 + BPS] {
            *b = 0xAA;
        }
        // Cluster 6 holds a different byte to expose disk reads
        // that follow physical layout instead of the FAT chain.
        let off6 = cluster_heap_offset(6);
        for b in &mut image[off6..off6 + BPS] {
            *b = 0x55;
        }
        let off8 = cluster_heap_offset(8);
        for b in &mut image[off8..off8 + BPS] {
            *b = 0xBB;
        }

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();
        let mut file = ExFatFile::new(
            &exfat,
            &mut cursor,
            5,
            u64::try_from(2 * BPS).expect("test length fits u64"),
            false,
        )
        .unwrap();

        // Seek to within cluster 5 (offset 500); read across the
        // 5 -> 8 boundary. Correct chain-following read yields
        // 12 bytes of 0xAA then 38 bytes of 0xBB.
        file.seek(&mut cursor, SeekFrom::Start(500)).unwrap();
        let mut buf = [0u8; 50];
        let n = file.read(&mut cursor, &mut buf).unwrap();
        assert_eq!(n, 50);
        assert!(
            buf[..12].iter().all(|&b| b == 0xAA),
            "first 12 from cluster 5"
        );
        assert!(
            buf[12..].iter().all(|&b| b == 0xBB),
            "last 38 from cluster 8"
        );
    }

    /// When a file's `data_length` is an exact multiple of
    /// `cluster_size` and the chain is the minimum length, the
    /// read loop must terminate at `bytes_read == to_read` without
    /// stepping past the last cluster in `cluster_chain`. Mutating
    /// `< → <=` reruns the loop once with `bytes_read == to_read`,
    /// which calls `cluster_at_offset(data_length)` — beyond the
    /// chain — and errors with `InvalidCluster`.
    #[test]
    fn read_exact_cluster_size_terminates_without_extra_chain_step() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        set_fat_entry(&mut image, 5, 0xFFFF_FFFF);
        let off = cluster_heap_offset(5);
        for i in 0..BPS {
            image[off + i] = u8::try_from(i % 256).expect("the remainder fits in one byte");
        }
        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();
        let mut file = ExFatFile::new(
            &exfat,
            &mut cursor,
            5,
            u64::try_from(BPS).expect("BPS fits u64"),
            false,
        )
        .unwrap();

        let mut buf = vec![0u8; BPS];
        let n = file
            .read(&mut cursor, &mut buf)
            .expect("read should succeed");
        assert_eq!(n, BPS);
    }

    /// `FsReadSeek::stream_position` is a *separate* method from the
    /// inherent `stream_position`; tests that call `file.stream_position()`
    /// resolve to the inherent impl. Dispatching through the trait
    /// keeps both surfaces covered and kills `→ 0` / `→ 1` mutations
    /// on the trait impl.
    #[test]
    fn fsreadseek_trait_stream_position_returns_actual_position() {
        fn pos<R: Read + Seek, F: FsReadSeek<R>>(f: &F) -> u64 {
            f.stream_position()
        }

        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();
        let mut file = ExFatFile::new(&exfat, &mut cursor, 5, 100, true).unwrap();
        file.seek(&mut cursor, SeekFrom::Start(42)).unwrap();
        assert_eq!(pos::<Cursor<Vec<u8>>, _>(&file), 42);
    }

    /// Same as the `stream_position` trait test but for
    /// `FsReadSeek::len`. Pins the trait impl to the actual file
    /// length so `→ 0` / `→ 1` mutations are caught.
    #[test]
    fn fsreadseek_trait_len_returns_actual_length() {
        fn len<R: Read + Seek, F: FsReadSeek<R>>(f: &F) -> u64 {
            f.len()
        }

        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();
        let file = ExFatFile::new(&exfat, &mut cursor, 5, 123, true).unwrap();
        assert_eq!(len::<Cursor<Vec<u8>>, _>(&file), 123);
    }

    #[test]
    fn truncated_fat_chain_rejected() {
        let mut image = make_image();
        set_fat_entry(&mut image, 2, 0xFFFF_FFFF);
        // Chain: 5 -> EOC (only 1 cluster = 512 bytes)
        set_fat_entry(&mut image, 5, 0xFFFF_FFFF);

        let mut cursor = Cursor::new(image);
        let exfat = ExFat::new(&mut cursor).unwrap();

        // Declare data_length = 1024 but chain only has 1 cluster (512)
        let result = ExFatFile::new(&exfat, &mut cursor, 5, 1024, false);
        assert!(result.is_err());
    }
}
