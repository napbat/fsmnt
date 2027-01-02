use fsmnt_parser_core::io::{ChainCursor, ChainStart, FsReadSeek, read_chain};
use fsmnt_parser_core::memory::Spare;

use crate::error::{FatError, Result};
use crate::fat::{Fat, FatFileGeometry};
use crate::io::{Read, Seek, SeekFrom};

/// The data of a FAT file.
///
/// [`read_at`](Self::read_at) reads at any offset, from many threads at the same
/// time. [`FsReadSeek`] adds a position for one reader.
#[derive(Debug)]
pub struct FatFileValue {
    content: Content,
    /// Where the last reads were in the cluster chain.
    cursors: Spare<ChainCursor>,
    position: u64,
}

/// Where the data of a file is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Content {
    pub(crate) geometry: FatFileGeometry,
    /// `None` for a file without data.
    pub(crate) first_cluster: Option<u32>,
    /// See [`ChainStart::version`].
    pub(crate) version: u64,
    pub(crate) size: u64,
}

impl Content {
    /// Reads at `offset`, and returns the number of bytes. It is smaller than
    /// the buffer only at the end of the file, or if the chain is too short.
    pub(crate) fn read_at<T: Read + Seek>(
        &self,
        fs: &mut T,
        cursors: &Spare<ChainCursor>,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let left = self.size.saturating_sub(offset);
        let count = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        match self.first_cluster {
            Some(first) if count > 0 => {
                let buffer = &mut buffer[..count];
                let version = self.version;
                let chain = ChainStart { first, version };
                read_chain(&self.geometry, fs, chain, cursors, offset, buffer)
            }
            _ => Ok(0),
        }
    }
}

/// The clone starts at the same position.
impl Clone for FatFileValue {
    fn clone(&self) -> Self {
        Self {
            content: self.content,
            cursors: Spare::new(),
            position: self.position,
        }
    }
}

impl FatFileValue {
    /// Creates a new `FatFileValue` for reading file data.
    ///
    /// If `first_cluster` is `None`, the file is empty and has no data to read.
    #[must_use]
    pub fn new(fat: &Fat, first_cluster: Option<u32>, data_size: u64) -> Self {
        Self {
            content: Content {
                geometry: fat.file_geometry(),
                first_cluster,
                version: 0,
                size: data_size,
            },
            cursors: Spare::new(),
            position: 0,
        }
    }

    /// Creates the content of a deleted file, whose clusters are not in the table.
    pub(crate) fn contiguous(fat: &Fat, first_cluster: u32, data_size: u32) -> Self {
        let mut value = Self::new(fat, Some(first_cluster), u64::from(data_size));
        value.content.geometry.is_contiguous = true;
        value
    }

    /// Reads at `offset`, and returns the number of bytes. It is smaller than
    /// the buffer only at the end of the file, or if the cluster chain is too
    /// short for the size.
    ///
    /// # Errors
    ///
    /// Returns an error if the data cannot be read, if the chain is damaged, or
    /// if an allocation fails.
    pub fn read_at<T: Read + Seek>(
        &self,
        fs: &mut T,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        self.content.read_at(fs, &self.cursors, offset, buffer)
    }

    /// Rewinds the stream to the beginning of the file.
    pub fn rewind(&mut self) {
        self.position = 0;
    }

    /// Returns a wrapper that implements `Read + Seek` by borrowing the filesystem reader.
    pub fn attach<T>(self, fs: &mut T) -> fsmnt_parser_core::io::Attached<'_, Self, T>
    where
        T: Read + Seek,
    {
        fsmnt_parser_core::io::Attached::new(self, fs)
    }
}

impl<R: Read + Seek> FsReadSeek<R> for FatFileValue {
    type Error = FatError;

    fn read(&mut self, fs: &mut R, buf: &mut [u8]) -> Result<usize> {
        let count = self.read_at(fs, self.position, buf)?;
        self.position += u64::try_from(count).map_err(|_| FatError::BpbOverflow)?;
        Ok(count)
    }

    /// The position is never after the end of the file.
    fn seek(&mut self, _fs: &mut R, pos: SeekFrom) -> Result<u64> {
        let target = match pos {
            SeekFrom::Start(offset) => offset,
            SeekFrom::End(offset) => self.content.size.saturating_add_signed(offset),
            SeekFrom::Current(offset) => self.position.saturating_add_signed(offset),
        };
        self.position = target.min(self.content.size);
        Ok(self.position)
    }

    fn stream_position(&self) -> u64 {
        self.position
    }

    fn len(&self) -> u64 {
        self.content.size
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fat::Fat;
    use crate::file::FatFile;
    use alloc::vec;
    use alloc::vec::Vec;
    use fsmnt_testkit::{CountingReader, Cursor};

    fn build_fat16_image_with_three_cluster_file() -> (Vec<u8>, Vec<u8>) {
        fsmnt_testkit::fat::three_cluster_fat16_image()
    }

    #[test]
    fn read_walks_cluster_chain_and_returns_full_payload() {
        // Catches the wholesale `read -> Ok(0)/Ok(1)` mutants plus the
        // `read_pos += bytes_read` accumulator mutants on lines 175-176.
        // Reading the file all the way through must reassemble the
        // exact bytes that were planted across three clusters.
        let (img, expected) = build_fat16_image_with_three_cluster_file();
        let mut cur = Cursor::new(img);
        let fat = Fat::new(&mut cur).expect("valid image");
        let file = FatFile::new(&fat, Some(2), false, 1200);
        let mut data = file.data().expect("data");

        let mut got = Vec::new();
        let mut buf = [0u8; 128];
        loop {
            let n = data.read(&mut cur, &mut buf).expect("read");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, expected);
    }

    #[test]
    fn adjacent_chain_entries_share_one_fat_sector_read() {
        let (image, expected) = build_fat16_image_with_three_cluster_file();
        let mut reader = CountingReader::new(Cursor::new(image));
        let fat = Fat::new(&mut reader).expect("valid image");
        let file = FatFile::new(&fat, Some(2), false, 1200);
        let mut data = file.data().expect("data");
        reader.reset_stats();

        let mut output = vec![0_u8; expected.len()];
        data.read_exact(&mut reader, &mut output)
            .expect("full file");
        assert_eq!(output, expected);
        let stats = reader.stats();
        assert_eq!(stats.read_calls(), 2, "one data read and one FAT sector");
        assert_eq!(stats.seek_calls(), 2);
        assert_eq!(stats.bytes_read(), 1200 + 512);
    }

    #[test]
    fn read_zero_bytes_yields_zero() {
        // Catches `read -> Ok(0)` would survive without an empty-buf test:
        // an empty buf must produce 0 bytes without crossing any cluster
        // boundary or panicking.
        let (img, _) = build_fat16_image_with_three_cluster_file();
        let mut cur = Cursor::new(img);
        let fat = Fat::new(&mut cur).expect("valid image");
        let file = FatFile::new(&fat, Some(2), false, 1200);
        let mut data = file.data().expect("data");
        let n = data.read(&mut cur, &mut []).expect("read");
        assert_eq!(n, 0);
        assert_eq!(data.position, 0);
    }

    #[test]
    fn seek_from_start_then_read_returns_payload_at_offset() {
        let (img, expected) = build_fat16_image_with_three_cluster_file();
        let mut cur = Cursor::new(img);
        let fat = Fat::new(&mut cur).expect("valid image");
        let file = FatFile::new(&fat, Some(2), false, 1200);
        let mut data = file.data().expect("data");

        // Seek into cluster 2 (mid-cluster).
        let pos = data.seek(&mut cur, SeekFrom::Start(100)).expect("seek");
        assert_eq!(pos, 100);
        let mut buf = [0u8; 20];
        let n = data.read(&mut cur, &mut buf).expect("read");
        assert_eq!(n, 20);
        assert_eq!(&buf[..], &expected[100..120]);

        // Seek into cluster 3 (crosses cluster boundary).
        let pos = data.seek(&mut cur, SeekFrom::Start(700)).expect("seek");
        assert_eq!(pos, 700);
        let n = data.read(&mut cur, &mut buf).expect("read");
        assert_eq!(n, 20);
        assert_eq!(&buf[..], &expected[700..720]);
    }

    #[test]
    fn seek_from_end_clamps_to_data_size() {
        let (img, expected) = build_fat16_image_with_three_cluster_file();
        let mut cur = Cursor::new(img);
        let fat = Fat::new(&mut cur).expect("valid image");
        let file = FatFile::new(&fat, Some(2), false, 1200);
        let mut data = file.data().expect("data");

        // Seek to End(-50) = 1150.
        let pos = data
            .seek(&mut cur, SeekFrom::End(-50))
            .expect("seek end-50");
        assert_eq!(pos, 1150);
        let mut buf = [0u8; 10];
        let n = data.read(&mut cur, &mut buf).expect("read");
        assert_eq!(n, 10);
        assert_eq!(&buf[..], &expected[1150..1160]);

        // Seek past End is clamped to data_size.
        let pos = data
            .seek(&mut cur, SeekFrom::End(100))
            .expect("seek past end");
        assert_eq!(pos, 1200);
        let n = data.read(&mut cur, &mut buf).expect("read past end");
        assert_eq!(n, 0);
    }

    #[test]
    fn seek_backward_triggers_rewind_then_replays_chain() {
        // Catches the `rewind` no-op mutant: after reading past cluster 2,
        // seeking back to byte 50 must replay the cluster chain from the
        // start and return cluster-2 bytes.
        let (img, expected) = build_fat16_image_with_three_cluster_file();
        let mut cur = Cursor::new(img);
        let fat = Fat::new(&mut cur).expect("valid image");
        let file = FatFile::new(&fat, Some(2), false, 1200);
        let mut data = file.data().expect("data");

        // Move into cluster 3.
        data.seek(&mut cur, SeekFrom::Start(800)).expect("seek 800");
        let mut buf = [0u8; 16];
        data.read(&mut cur, &mut buf).expect("read at 800");

        // Now seek backwards to cluster 2.
        data.seek(&mut cur, SeekFrom::Start(50)).expect("seek 50");
        assert_eq!(data.position, 50);
        data.read(&mut cur, &mut buf).expect("read at 50");
        assert_eq!(&buf[..], &expected[50..66]);
    }

    #[test]
    fn seek_current_advances_relative_to_stream_position() {
        let (img, expected) = build_fat16_image_with_three_cluster_file();
        let mut cur = Cursor::new(img);
        let fat = Fat::new(&mut cur).expect("valid image");
        let file = FatFile::new(&fat, Some(2), false, 1200);
        let mut data = file.data().expect("data");

        data.seek(&mut cur, SeekFrom::Start(100)).expect("seek 100");
        // Seek +50 from current → 150.
        let pos = data.seek(&mut cur, SeekFrom::Current(50)).expect("cur+50");
        assert_eq!(pos, 150);
        let mut buf = [0u8; 5];
        data.read(&mut cur, &mut buf).expect("read");
        assert_eq!(&buf[..], &expected[150..155]);

        // Seek -20 from current → 135.
        let pos = data.seek(&mut cur, SeekFrom::Current(-20)).expect("cur-20");
        assert_eq!(pos, 135);
        // stream_position must agree with the latest seek.
        assert_eq!(data.position, 135);
    }

    #[test]
    fn stream_position_and_len_reflect_state() {
        // Catches `stream_position -> 0/1` and `len -> 0/1` mutants.
        let (img, _expected) = build_fat16_image_with_three_cluster_file();
        let mut cur = Cursor::new(img);
        let fat = Fat::new(&mut cur).expect("valid image");
        let file = FatFile::new(&fat, Some(2), false, 1200);
        let mut data = file.data().expect("data");

        assert_eq!(
            <FatFileValue as FsReadSeek<Cursor<Vec<u8>>>>::stream_position(&data),
            0
        );
        assert_eq!(
            <FatFileValue as FsReadSeek<Cursor<Vec<u8>>>>::len(&data),
            1200
        );
        assert!(!<FatFileValue as FsReadSeek<Cursor<Vec<u8>>>>::is_empty(
            &data
        ));

        data.seek(&mut cur, SeekFrom::Start(700)).expect("seek");
        assert_eq!(
            <FatFileValue as FsReadSeek<Cursor<Vec<u8>>>>::stream_position(&data),
            700
        );
    }

    #[test]
    fn empty_file_reports_zero_len_and_reads_nothing() {
        // An empty file has first_cluster=None and data_size=0. read()
        // returns 0 immediately.
        let (img, _expected) = build_fat16_image_with_three_cluster_file();
        let mut cur = Cursor::new(img);
        let fat = Fat::new(&mut cur).expect("valid image");
        let file = FatFile::new(&fat, None, false, 0);
        let mut data = file.data().expect("data");

        assert_eq!(<FatFileValue as FsReadSeek<Cursor<Vec<u8>>>>::len(&data), 0);
        assert!(<FatFileValue as FsReadSeek<Cursor<Vec<u8>>>>::is_empty(
            &data
        ));
        let mut buf = [0u8; 8];
        let n = data.read(&mut cur, &mut buf).expect("read empty");
        assert_eq!(n, 0);
    }

    #[test]
    fn rewind_resets_position_and_cluster_state() {
        // Catches `rewind with ()` and the `clusters_traversed` reset.
        let (img, expected) = build_fat16_image_with_three_cluster_file();
        let mut cur = Cursor::new(img);
        let fat = Fat::new(&mut cur).expect("valid image");
        let file = FatFile::new(&fat, Some(2), false, 1200);
        let mut data = file.data().expect("data");

        data.seek(&mut cur, SeekFrom::Start(900)).expect("seek 900");
        let mut buf = [0u8; 8];
        data.read(&mut cur, &mut buf).expect("read");

        // Rewind manually via the inherent method.
        data.rewind();
        assert_eq!(data.position, 0);
        // After rewind, the first bytes from cluster 2 must be returned.
        data.read(&mut cur, &mut buf).expect("read after rewind");
        assert_eq!(&buf[..], &expected[0..8]);
    }
}
