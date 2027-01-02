//! Compressed non-resident attribute value reader with LZNT1 decompression.

use alloc::vec::Vec;

use fsmnt_parser_core::io::FsReadSeek;
use fsmnt_parser_core::memory::try_zeroed;

use super::non_resident::NtfsNonResidentAttributeValue;
use super::non_resident::attribute_list::NtfsAttributeListNonResidentAttributeValue;
use super::owned::NtfsAttributeValueOwned;
use super::seek_contiguous;
use crate::data_run_map::DataRunMap;
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek, SeekFrom};
use crate::ntfs::Ntfs;

/// Controls how compression errors are handled during decompression.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CompressionRecoveryMode {
    /// Stop on first decompression error (default behavior).
    #[default]
    Strict,
    /// Attempt to recover partial data from damaged compression units.
    /// Decompresses as much as possible, zero-fills the remainder.
    BestEffort,
}

/// The facts about a compressed value that do not change while it is read.
#[derive(Clone, Debug)]
pub(super) struct CompressedData {
    /// Decoded mapping of logical compression-unit bytes to disk extents.
    map: DataRunMap,
    /// Size of a compression unit in bytes (typically 64 KiB). It is not zero.
    unit_size: usize,
    /// Size of the initialized portion of the decompressed data. The bytes
    /// after it read as zero.
    initialized_size: u64,
    /// How to handle decompression errors.
    recovery_mode: CompressionRecoveryMode,
}

/// The memory that the reads of a compressed value use again.
#[derive(Clone, Debug, Default)]
pub(super) struct UnitBuffers {
    /// The bytes of one unit as the disk has them.
    compressed: Vec<u8>,
    /// The content of `unit`.
    decompressed: Vec<u8>,
    /// The index of the unit in `decompressed`.
    unit: Option<u64>,
}

/// Gives `buffer` the length `size`. Its content is not relevant.
fn prepare(buffer: &mut Vec<u8>, size: usize) -> Result<()> {
    if buffer.len() != size {
        *buffer = try_zeroed(size)?;
    }
    Ok(())
}

pub(super) fn slice_length(bytes: usize) -> u64 {
    u64::try_from(bytes).expect("a slice length fits u64")
}

impl CompressedData {
    pub(super) fn new(
        map: DataRunMap,
        size: u64,
        initialized_size: u64,
        unit_size: u64,
    ) -> Result<Self> {
        let unit_size = usize::try_from(unit_size)
            .ok()
            .filter(|&size| size != 0)
            .ok_or(NtfsError::InvalidCompressionUnit)?;
        Ok(Self {
            map,
            unit_size,
            initialized_size: initialized_size.min(size),
            recovery_mode: CompressionRecoveryMode::default(),
        })
    }

    #[cfg(test)]
    pub(super) fn for_test(map: DataRunMap, unit_size: usize, initialized_size: u64) -> Self {
        Self {
            map,
            unit_size,
            initialized_size,
            recovery_mode: CompressionRecoveryMode::Strict,
        }
    }

    /// Fills `destination` with the content from `offset`. The caller checks
    /// that the value has these bytes.
    pub(super) fn read_at<T: Read + Seek>(
        &self,
        fs: &mut T,
        buffers: &mut UnitBuffers,
        offset: u64,
        mut destination: &mut [u8],
    ) -> Result<()> {
        let unit_size = slice_length(self.unit_size);
        let mut position = offset;
        while !destination.is_empty() {
            let unit = position / unit_size;
            let start = usize::try_from(position % unit_size)
                .expect("the offset in a unit is less than its usize length");
            let count = destination.len().min(self.unit_size - start);
            let (part, rest) = destination.split_at_mut(count);
            if count == self.unit_size && buffers.unit != Some(unit) {
                self.decode_unit(fs, &mut buffers.compressed, unit, part)?;
            } else {
                self.fill_buffers(fs, buffers, unit)?;
                part.copy_from_slice(&buffers.decompressed[start..start + count]);
            }
            position += slice_length(count);
            destination = rest;
        }
        Ok(())
    }

    /// Makes sure that `buffers` has the content of `unit`.
    fn fill_buffers<T: Read + Seek>(
        &self,
        fs: &mut T,
        buffers: &mut UnitBuffers,
        unit: u64,
    ) -> Result<()> {
        if buffers.unit == Some(unit) {
            return Ok(());
        }
        // An error leaves a part of the new unit in the buffer.
        buffers.unit = None;
        prepare(&mut buffers.decompressed, self.unit_size)?;
        self.decode_unit(fs, &mut buffers.compressed, unit, &mut buffers.decompressed)?;
        buffers.unit = Some(unit);
        Ok(())
    }

    /// Writes the content of `unit` to `output`, which has the size of a unit.
    fn decode_unit<T: Read + Seek>(
        &self,
        fs: &mut T,
        compressed: &mut Vec<u8>,
        unit: u64,
        output: &mut [u8],
    ) -> Result<()> {
        prepare(compressed, self.unit_size)?;
        let unit_start = unit * slice_length(self.unit_size);
        let allocated = match self
            .map
            .read_allocated_prefix_at(fs, unit_start, compressed)
        {
            Ok(allocated) => allocated,
            Err(_) if self.recovery_mode == CompressionRecoveryMode::BestEffort => 0,
            Err(error) => return Err(error),
        };

        if allocated == output.len() {
            // A unit without a hole is not compressed.
            output.copy_from_slice(compressed);
        } else {
            let input = &compressed[..allocated];
            let written = if input.is_empty() {
                0
            } else {
                match self.recovery_mode {
                    CompressionRecoveryMode::Strict => {
                        nt_compression::lznt1::decompress(input, output)?
                    }
                    CompressionRecoveryMode::BestEffort => {
                        nt_compression::lznt1::decompress_lenient(input, output).bytes_written
                    }
                }
            };
            output[written..].fill(0);
        }

        let initialized = self.initialized_size.saturating_sub(unit_start);
        if let Some(rest) = usize::try_from(initialized)
            .ok()
            .and_then(|initialized| output.get_mut(initialized..))
        {
            rest.fill(0);
        }
        Ok(())
    }
}

/// Reader for compressed non-resident attribute values.
///
/// This type wraps a non-resident attribute value and transparently
/// decompresses data using the LZNT1 algorithm as it is read.
#[derive(Clone, Debug)]
pub struct NtfsCompressedNonResidentAttributeValue<'n> {
    /// Filesystem geometry and collation state associated with the value.
    ntfs: &'n Ntfs,
    data: CompressedData,
    /// Decompressed data size (from attribute header)
    decompressed_size: u64,
    /// Current position in the decompressed stream
    stream_position: u64,
    buffers: UnitBuffers,
}

impl<'n> NtfsCompressedNonResidentAttributeValue<'n> {
    /// Creates a new compressed value reader.
    ///
    /// # Errors
    ///
    /// Returns an error when the attribute's data-run stream is malformed, or
    /// when the compression-unit size is zero or exceeds the addressable memory.
    pub fn new(
        inner: &NtfsNonResidentAttributeValue<'n, '_>,
        compression_unit_size: u64,
        decompressed_size: u64,
        initialized_size: u64,
    ) -> Result<Self> {
        let map = DataRunMap::from_data_runs(inner.data_runs())?;
        Self::from_map(
            inner.ntfs(),
            map,
            compression_unit_size,
            decompressed_size,
            initialized_size,
        )
    }

    fn from_map(
        ntfs: &'n Ntfs,
        map: DataRunMap,
        compression_unit_size: u64,
        decompressed_size: u64,
        initialized_size: u64,
    ) -> Result<Self> {
        Ok(Self {
            ntfs,
            data: CompressedData::new(
                map,
                decompressed_size,
                initialized_size,
                compression_unit_size,
            )?,
            decompressed_size,
            stream_position: 0,
            buffers: UnitBuffers::default(),
        })
    }

    pub(crate) fn from_attribute_list<T: Read + Seek>(
        inner: &NtfsAttributeListNonResidentAttributeValue<'n, '_>,
        fs: &mut T,
        compression_unit_size: u64,
        decompressed_size: u64,
        initialized_size: u64,
    ) -> Result<Self> {
        let map = inner.data_run_map(fs)?;
        Self::from_map(
            inner.ntfs(),
            map,
            compression_unit_size,
            decompressed_size,
            initialized_size,
        )
    }

    /// Returns `true` if the attribute value contains no data.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.decompressed_size == 0
    }

    /// Returns the total length of the decompressed attribute value, in bytes.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.decompressed_size
    }

    /// Returns the current stream position within this value, in bytes.
    #[must_use]
    pub fn stream_position(&self) -> u64 {
        self.stream_position
    }

    /// Returns the [`Ntfs`] object reference associated to this value.
    ///
    /// [`Ntfs`]: crate::Ntfs
    #[must_use]
    pub fn ntfs(&self) -> &'n crate::ntfs::Ntfs {
        self.ntfs
    }

    /// Sets the compression error recovery mode.
    ///
    /// In [`CompressionRecoveryMode::BestEffort`] mode, decompression errors
    /// are recovered by zero-filling damaged compression units instead of
    /// returning an error.
    pub fn set_recovery_mode(&mut self, mode: CompressionRecoveryMode) {
        self.data.recovery_mode = mode;
    }

    /// Detaches this compressed value from its file record.
    pub(super) fn into_owned(self) -> NtfsAttributeValueOwned {
        NtfsAttributeValueOwned::compressed(self.data, self.decompressed_size)
    }
}

impl<R: Read + Seek> FsReadSeek<R> for NtfsCompressedNonResidentAttributeValue<'_> {
    type Error = NtfsError;

    fn read(&mut self, fs: &mut R, buf: &mut [u8]) -> Result<usize> {
        let remaining = self.decompressed_size.saturating_sub(self.stream_position);
        let count = buf
            .len()
            .min(usize::try_from(remaining).unwrap_or(usize::MAX));
        self.data.read_at(
            fs,
            &mut self.buffers,
            self.stream_position,
            &mut buf[..count],
        )?;
        self.stream_position += slice_length(count);
        Ok(count)
    }

    fn seek(&mut self, _fs: &mut R, pos: SeekFrom) -> Result<u64> {
        seek_contiguous(&mut self.stream_position, self.decompressed_size, pos)
    }

    fn stream_position(&self) -> u64 {
        self.stream_position
    }

    fn len(&self) -> u64 {
        self.decompressed_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::synthetic::Geometry;
    use crate::ntfs::Ntfs;

    /// A reader that serves the boot sector and any offset below the data
    /// run, but returns an I/O error for reads at or beyond the data run.
    /// Used to exercise the I/O-error recovery branch in `ensure_unit_buffered`.
    struct FailingReader {
        inner: fsmnt_testkit::Cursor<std::vec::Vec<u8>>,
    }

    impl crate::io::Read for FailingReader {
        fn read(&mut self, buf: &mut [u8]) -> crate::io::Result<usize> {
            if self.inner.position() >= DATA_RUN_LCN * CLUSTER_SIZE {
                return Err(crate::io::ErrorKind::Other.into());
            }
            self.inner.read(buf)
        }
    }

    impl crate::io::Seek for FailingReader {
        fn seek(&mut self, pos: SeekFrom) -> crate::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    const CLUSTER_SIZE: u64 = 512;
    /// Byte offset of the data-run's first cluster in the backing image
    /// (LCN 4 * 512). The synthetic attribute data lives here.
    const DATA_RUN_LCN: u64 = 4;
    const DATA_RUN_CLUSTERS: u64 = 8;

    /// Builds a 512-byte NTFS boot sector with 512-byte clusters, then fills
    /// the backing image so the single data run at LCN 4 holds `payload`.
    ///
    /// Returns the in-memory reader and a constructed [`Ntfs`].
    fn build_image(payload: &[u8]) -> fsmnt_testkit::Cursor<std::vec::Vec<u8>> {
        let image_len = usize::try_from(DATA_RUN_LCN + DATA_RUN_CLUSTERS)
            .expect("test value fits usize")
            * usize::try_from(CLUSTER_SIZE).expect("test value fits usize");
        let mut buf = std::vec![0u8; image_len];
        buf[..512].copy_from_slice(&Geometry::default().boot_sector());

        // Place the attribute payload at LCN 4.
        let start = usize::try_from(DATA_RUN_LCN * CLUSTER_SIZE).expect("test value fits usize");
        buf[start..start + payload.len()].copy_from_slice(payload);
        fsmnt_testkit::Cursor::new(buf)
    }

    /// A single data run: 1-byte cluster count, 1-byte VCN (the LCN).
    fn data_run_bytes() -> std::vec::Vec<u8> {
        // header 0x11: upper nibble 1 (vcn bytes), lower nibble 1 (count bytes).
        std::vec![
            0x11,
            u8::try_from(DATA_RUN_CLUSTERS).expect("test value fits u8"),
            u8::try_from(DATA_RUN_LCN).expect("test value fits u8"),
            0x00
        ]
    }

    /// One allocated cluster followed by a seven-cluster sparse tail.
    fn compressed_data_run_bytes() -> std::vec::Vec<u8> {
        std::vec![
            0x11,
            1,
            u8::try_from(DATA_RUN_LCN).expect("test value fits u8"),
            0x01,
            u8::try_from(DATA_RUN_CLUSTERS - 1).expect("test value fits u8"),
            0x00,
        ]
    }

    /// Builds a compressed value reader over the synthetic data run.
    ///
    /// `compression_unit_size` equals one cluster (512) so each unit reads as
    /// a full, "incompressible" cluster — the raw bytes are copied verbatim
    /// into the decompressed buffer, exercising the read/seek/position
    /// arithmetic without needing real LZNT1 input.
    fn make_value<'n>(
        ntfs: &'n Ntfs,
        run: &[u8],
        decompressed_size: u64,
        initialized_size: u64,
    ) -> NtfsCompressedNonResidentAttributeValue<'n> {
        make_value_sized(ntfs, run, CLUSTER_SIZE, decompressed_size, initialized_size)
    }

    /// Like [`make_value`] but with an explicit compression-unit size.
    fn make_value_sized<'n>(
        ntfs: &'n Ntfs,
        run: &[u8],
        compression_unit_size: u64,
        decompressed_size: u64,
        initialized_size: u64,
    ) -> NtfsCompressedNonResidentAttributeValue<'n> {
        let inner = NtfsNonResidentAttributeValue::new(
            ntfs,
            run,
            crate::types::NtfsPosition::new(0x1000),
            decompressed_size,
            initialized_size,
        )
        .expect("data run parses");
        NtfsCompressedNonResidentAttributeValue::new(
            &inner,
            compression_unit_size,
            decompressed_size,
            initialized_size,
        )
        .expect("data-run map parses")
    }

    #[test]
    fn accessors_report_genuine_geometry() {
        let mut fs = build_image(&[]);
        let ntfs = Ntfs::new(&mut fs).unwrap();
        let run = data_run_bytes();
        let value = make_value(&ntfs, &run, 1500, 1000);

        // len / is_empty come from decompressed_size (1500, not 0/1).
        assert_eq!(value.len(), 1500);
        assert!(!value.is_empty());
        assert_eq!(
            FsReadSeek::<fsmnt_testkit::Cursor<std::vec::Vec<u8>>>::len(&value),
            1500
        );

        // stream_position starts at 0 and is reported by both accessors.
        assert_eq!(value.stream_position(), 0);
        assert_eq!(
            FsReadSeek::<fsmnt_testkit::Cursor<std::vec::Vec<u8>>>::stream_position(&value),
            0
        );

        let empty = make_value(&ntfs, &run, 0, 0);
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
    }

    #[test]
    fn read_returns_initialized_bytes_then_zeros() {
        // 1500-byte value, initialized to 1000. Units are 512 bytes each:
        //   unit 0 [0..512)   fully initialized
        //   unit 1 [512..1024) initialized through 1000, zero after
        //   unit 2 [1024..1500) entirely beyond initialized_size -> zeros
        let mut payload = std::vec![0u8; 1500];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = u8::try_from(i % 251).expect("test value fits u8"); // deterministic, distinct-ish pattern
        }
        let mut fs = build_image(&payload);
        let ntfs = Ntfs::new(&mut fs).unwrap();
        let run = data_run_bytes();
        let mut value = make_value(&ntfs, &run, 1500, 1000);

        let mut out = std::vec![0xEEu8; 1500];
        let n = value.read(&mut fs, &mut out).unwrap();
        assert_eq!(n, 1500);
        assert_eq!(value.stream_position(), 1500);

        // Initialized region matches the raw payload.
        assert_eq!(&out[..1000], &payload[..1000]);
        // Bytes from initialized_size to decompressed_size read as zero.
        assert!(out[1000..1500].iter().all(|&b| b == 0));

        // The trait stream_position accessor reports the advanced offset
        // (1500), not the 0 a return-value replacement would yield.
        assert_eq!(
            FsReadSeek::<fsmnt_testkit::Cursor<std::vec::Vec<u8>>>::stream_position(&value),
            1500
        );
    }

    #[test]
    fn enforce_initialized_size_zeros_within_first_unit() {
        // decompressed_size 512 (one full unit), initialized_size 300. The
        // first unit holds real data only through offset 300; bytes 300..512
        // must read as zero. This exercises enforce_initialized_size where
        // `unit_start + cu_size` (the unit end) genuinely matters: with
        // unit_start 0, the `+` cannot be a `*` (0 * cu = 0 would skip the
        // zero-fill and leak real data).
        let payload: std::vec::Vec<u8> = (0..512u32)
            .map(|i| u8::try_from(i % 250 + 1).expect("test value fits u8"))
            .collect();
        let mut fs = build_image(&payload);
        let ntfs = Ntfs::new(&mut fs).unwrap();
        let run = data_run_bytes();
        let mut value = make_value(&ntfs, &run, 512, 300);

        let mut out = std::vec![0u8; 512];
        assert_eq!(value.read(&mut fs, &mut out).unwrap(), 512);
        assert_eq!(&out[..300], &payload[..300]);
        assert!(
            out[300..512].iter().all(|&b| b == 0),
            "bytes beyond initialized_size must be zero",
        );
    }

    #[test]
    fn read_stops_at_decompressed_size() {
        let payload = std::vec![0x5Au8; 600];
        let mut fs = build_image(&payload);
        let ntfs = Ntfs::new(&mut fs).unwrap();
        let run = data_run_bytes();
        // decompressed_size 600 sits inside the second unit.
        let mut value = make_value(&ntfs, &run, 600, 600);

        let mut out = std::vec![0u8; 1024];
        let n = value.read(&mut fs, &mut out).unwrap();
        assert_eq!(n, 600);
        assert_eq!(&out[..600], &payload[..600]);
        // A second read at EOF returns 0.
        assert_eq!(value.read(&mut fs, &mut out).unwrap(), 0);
    }

    #[test]
    fn read_into_small_buffer_advances_position() {
        let mut payload = std::vec![0u8; 700];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = u8::try_from(i % 200).expect("test value fits u8");
        }
        let mut fs = build_image(&payload);
        let ntfs = Ntfs::new(&mut fs).unwrap();
        let run = data_run_bytes();
        let mut value = make_value(&ntfs, &run, 700, 700);

        // Read 100 bytes from offset 0.
        let mut out = std::vec![0u8; 100];
        assert_eq!(value.read(&mut fs, &mut out).unwrap(), 100);
        assert_eq!(value.stream_position(), 100);
        assert_eq!(&out[..], &payload[0..100]);

        // Seek across the unit boundary to 500 and read 50 bytes spanning
        // units 0 and 1 (offset_in_unit / remaining_in_unit math).
        let pos = value.seek(&mut fs, SeekFrom::Start(500)).unwrap();
        assert_eq!(pos, 500);
        assert_eq!(value.stream_position(), 500);
        let mut out2 = std::vec![0u8; 50];
        assert_eq!(value.read(&mut fs, &mut out2).unwrap(), 50);
        assert_eq!(&out2[..], &payload[500..550]);
        assert_eq!(value.stream_position(), 550);
    }

    #[test]
    fn seek_reports_new_position_and_clamps() {
        let payload = std::vec![1u8; 800];
        let mut fs = build_image(&payload);
        let ntfs = Ntfs::new(&mut fs).unwrap();
        let run = data_run_bytes();
        let mut value = make_value(&ntfs, &run, 800, 800);

        assert_eq!(value.seek(&mut fs, SeekFrom::Start(300)).unwrap(), 300);
        assert_eq!(value.stream_position(), 300);
        assert_eq!(value.seek(&mut fs, SeekFrom::End(0)).unwrap(), 800);
        assert_eq!(value.seek(&mut fs, SeekFrom::Current(-100)).unwrap(), 700);
    }

    /// Builds an LZNT1 stream consisting of a single *uncompressed* chunk
    /// holding `literals`. The 2-byte chunk header is
    /// `((len-1) & 0x0FFF) | (0b011 << 12)` with the 0x8000 "compressed" bit
    /// clear, so a spec-compliant decoder copies the literals verbatim.
    #[cfg(feature = "compression")]
    fn lznt1_uncompressed_chunk(literals: &[u8]) -> std::vec::Vec<u8> {
        let header: u16 = u16::try_from((literals.len() - 1) & 0x0FFF)
            .expect("test value fits u16")
            | (0b011 << 12);
        let mut out = header.to_le_bytes().to_vec();
        out.extend_from_slice(literals);
        out
    }

    #[cfg(feature = "compression")]
    #[test]
    fn strict_mode_decompresses_partial_unit() {
        // Place a hand-built LZNT1 stream in the data run. Its length is below
        // the compression unit size, so the unit reads partially and takes the
        // decompression branch. Strict mode must reproduce the original bytes.
        let original: std::vec::Vec<u8> = (0..400u32)
            .map(|i| u8::try_from(i % 17).expect("test byte fits in u8"))
            .collect();
        let compressed = lznt1_uncompressed_chunk(&original);
        assert!(
            compressed.len() < usize::try_from(CLUSTER_SIZE).expect("test value fits usize"),
            "must be partial"
        );

        let mut fs = build_image(&compressed);
        let ntfs = Ntfs::new(&mut fs).unwrap();
        let run = compressed_data_run_bytes();
        let mut value = make_value_sized(
            &ntfs,
            &run,
            DATA_RUN_CLUSTERS * CLUSTER_SIZE,
            u64::try_from(original.len()).expect("test data length fits in u64"),
            u64::try_from(original.len()).expect("test data length fits in u64"),
        );

        let mut out = std::vec![0u8; original.len()];
        let n = value.read(&mut fs, &mut out).unwrap();
        assert_eq!(n, original.len());
        assert_eq!(out, original);
    }

    #[test]
    fn recovery_mode_governs_io_error_handling() {
        // The backing reader fails every read of the data run. In Strict mode
        // the error propagates; in BestEffort mode the unit is zero-filled and
        // the read succeeds. This distinguishes the `recovery_mode ==
        // BestEffort` check in the I/O-error arm.
        let payload = std::vec![0x11u8; 512];

        let strict_fs = FailingReader {
            inner: build_image(&payload),
        };
        let mut strict_fs = strict_fs;
        let ntfs = Ntfs::new(&mut strict_fs).unwrap();
        let run = data_run_bytes();
        let mut strict = make_value(&ntfs, &run, 512, 512);
        let mut out = std::vec![0u8; 512];
        assert!(
            strict.read(&mut strict_fs, &mut out).is_err(),
            "strict mode must propagate the I/O error",
        );

        let mut lenient = make_value(&ntfs, &run, 512, 512);
        lenient.set_recovery_mode(CompressionRecoveryMode::BestEffort);
        let mut out2 = std::vec![0xABu8; 512];
        let n = lenient.read(&mut strict_fs, &mut out2).unwrap();
        assert_eq!(n, 512);
        assert!(
            out2.iter().all(|&b| b == 0),
            "best-effort recovery zero-fills the unreadable unit",
        );
    }

    #[cfg(feature = "compression")]
    #[test]
    fn best_effort_recovery_survives_corrupt_unit() {
        // A partial unit of bytes that are not valid LZNT1. Strict mode
        // errors; BestEffort mode recovers (zero-fills) and returns Ok. This
        // distinguishes the two recovery modes, so `set_recovery_mode` cannot
        // be replaced with a no-op.
        let garbage = std::vec![0xFFu8; 200];
        let mut fs = build_image(&garbage);
        let ntfs = Ntfs::new(&mut fs).unwrap();
        let run = compressed_data_run_bytes();

        // Strict mode: decompressing the garbage fails.
        let mut strict = make_value_sized(&ntfs, &run, DATA_RUN_CLUSTERS * CLUSTER_SIZE, 256, 256);
        let mut out = std::vec![0u8; 256];
        assert!(strict.read(&mut fs, &mut out).is_err());

        // BestEffort mode: the same input is recovered without error.
        let mut lenient = make_value_sized(&ntfs, &run, DATA_RUN_CLUSTERS * CLUSTER_SIZE, 256, 256);
        lenient.set_recovery_mode(CompressionRecoveryMode::BestEffort);
        let mut out2 = std::vec![0u8; 256];
        assert_eq!(lenient.read(&mut fs, &mut out2).unwrap(), 256);
    }
}
