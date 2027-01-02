//! Positioned reads of an NTFS attribute value, without its file record.

#[cfg(feature = "compression")]
use alloc::boxed::Box;
use alloc::vec::Vec;
use fsmnt_parser_core::error::ErrorKind;
use fsmnt_parser_core::memory::try_to_vec;
#[cfg(feature = "compression")]
use fsmnt_parser_core::memory::{Spare, try_box};

#[cfg(feature = "compression")]
use super::compressed::{CompressedData, UnitBuffers};
use crate::data_run_map::DataRunMap;
use crate::error::Result;
use crate::io::{Read, Seek};

/// An attribute value detached from the file record that described it.
///
/// Resident values retain only their value bytes. Non-resident values retain
/// a compact map of their data runs, allowing each positioned read to locate
/// its first run by binary search instead of replaying the run iterator from
/// the beginning. The type has no borrow from an [`NtfsFile`](crate::NtfsFile)
/// and can therefore be cached independently of the parsed MFT record.
///
/// Many threads can read one value at the same time. Each read brings its own
/// reader, for example a [`ReadCursor`](crate::io::ReadCursor) over a shared
/// source. No read waits for another one.
#[derive(Debug)]
pub struct NtfsAttributeValueOwned {
    data: OwnedValueData,
    data_size: u64,
}

#[derive(Debug)]
enum OwnedValueData {
    Resident(Vec<u8>),
    NonResident {
        map: DataRunMap,
        initialized_size: u64,
    },
    #[cfg(feature = "compression")]
    Compressed {
        data: CompressedData,
        /// Each read takes its buffers from here, and puts them back.
        buffers: Spare<Box<UnitBuffers>>,
    },
}

impl NtfsAttributeValueOwned {
    pub(super) fn resident(data: &[u8]) -> Result<Self> {
        Ok(Self {
            data: OwnedValueData::Resident(try_to_vec(data)?),
            data_size: u64::try_from(data.len()).expect("a slice length fits u64"),
        })
    }

    pub(super) fn non_resident(map: DataRunMap, data_size: u64, initialized_size: u64) -> Self {
        Self {
            data: OwnedValueData::NonResident {
                map,
                initialized_size: initialized_size.min(data_size),
            },
            data_size,
        }
    }

    #[cfg(feature = "compression")]
    pub(super) fn compressed(data: CompressedData, data_size: u64) -> Self {
        Self {
            data: OwnedValueData::Compressed {
                data,
                buffers: Spare::new(),
            },
            data_size,
        }
    }

    /// Describes a compressed stream with units of `unit_size` bytes.
    #[cfg(feature = "compression")]
    pub(crate) fn from_units(
        map: DataRunMap,
        data_size: u64,
        initialized_size: u64,
        unit_size: u64,
    ) -> Result<Self> {
        let data = CompressedData::new(map, data_size, initialized_size, unit_size)?;
        Ok(Self::compressed(data, data_size))
    }

    /// Returns the logical length of the attribute value in bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.data_size
    }

    /// Returns whether this attribute value contains no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.data_size == 0
    }

    /// Reads bytes at `offset` without rebuilding sequential stream state.
    ///
    /// Reads are capped at the logical end of the value. Sparse runs and the
    /// uninitialized tail of a non-resident value are returned as zeroes.
    ///
    /// A value that is not compressed goes directly into `buffer`, without an
    /// allocation. A compressed value keeps the buffers of a read for the next
    /// one, with the compression unit that they hold. A whole unit goes directly
    /// into `buffer`.
    ///
    /// # Errors
    ///
    /// Returns an error if a mapped disk range cannot be sought or read,
    /// if malformed data runs do not cover the requested initialized range, or if
    /// there is no memory for the buffers. The content of `buffer` is then
    /// unspecified.
    pub fn read_at<T: Read + Seek>(
        &self,
        fs: &mut T,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        if buffer.is_empty() || offset >= self.data_size {
            return Ok(0);
        }

        let available = self.data_size - offset;
        let to_read = buffer
            .len()
            .min(usize::try_from(available).unwrap_or(usize::MAX));
        let destination = &mut buffer[..to_read];

        match &self.data {
            OwnedValueData::Resident(data) => {
                let start = usize::try_from(offset).map_err(|_| ErrorKind::InvalidInput)?;
                destination.copy_from_slice(&data[start..start + to_read]);
            }
            OwnedValueData::NonResident {
                map,
                initialized_size,
            } => {
                let initialized = initialized_size.saturating_sub(offset);
                let initialized = to_read.min(usize::try_from(initialized).unwrap_or(usize::MAX));
                if initialized != 0 {
                    map.read_at(fs, offset, &mut destination[..initialized])?;
                }
                destination[initialized..].fill(0);
            }
            #[cfg(feature = "compression")]
            OwnedValueData::Compressed { data, buffers } => {
                let mut taken = match buffers.take() {
                    Some(taken) => taken,
                    None => try_box(UnitBuffers::default())?,
                };
                let result = data.read_at(fs, &mut taken, offset, destination);
                buffers.put(taken);
                result?;
            }
        }

        Ok(to_read)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "compression")]
    use fsmnt_testkit::CountingReader;
    use fsmnt_testkit::Cursor;

    #[test]
    fn resident_reads_are_bounded_without_a_backing_reader() {
        let value = NtfsAttributeValueOwned::resident(b"resident").unwrap();
        let mut reader = Cursor::new(Vec::<u8>::new());
        let mut output = [0_u8; 8];

        assert_eq!(value.read_at(&mut reader, 3, &mut output).unwrap(), 5);
        assert_eq!(&output[..5], b"ident");
        assert_eq!(value.read_at(&mut reader, 8, &mut output).unwrap(), 0);
    }

    #[test]
    fn non_resident_reads_cross_physical_and_sparse_runs() {
        let map = DataRunMap::from_segments_for_test(&[(Some(4), 3), (None, 2), (Some(12), 4)]);
        let value = NtfsAttributeValueOwned::non_resident(map, 9, 8);
        let mut disk = Cursor::new(b"xxxxABCyyyyyWXYZ".to_vec());
        let mut output = [0xFF_u8; 9];

        assert_eq!(value.read_at(&mut disk, 0, &mut output).unwrap(), 9);
        assert_eq!(&output, b"ABC\0\0WXY\0");
    }

    #[test]
    fn uninitialized_ranges_do_not_touch_the_backing_reader() {
        let map = DataRunMap::from_segments_for_test(&[(Some(100), 4)]);
        let value = NtfsAttributeValueOwned::non_resident(map, 4, 0);
        let mut empty = Cursor::new(Vec::<u8>::new());
        let mut output = [0xFF_u8; 4];

        assert_eq!(value.read_at(&mut empty, 0, &mut output).unwrap(), 4);
        assert_eq!(output, [0; 4]);
    }

    #[cfg(feature = "compression")]
    fn lznt1_uncompressed_chunk(literals: &[u8]) -> Vec<u8> {
        let header = u16::try_from((literals.len() - 1) & 0x0FFF)
            .expect("the test chunk length fits u16")
            | (0b011 << 12);
        let mut encoded = header.to_le_bytes().to_vec();
        encoded.extend_from_slice(literals);
        encoded
    }

    #[cfg(feature = "compression")]
    #[test]
    fn compressed_reads_reuse_the_buffered_unit_without_io() {
        const UNIT_SIZE: usize = 4096;
        const DISK_OFFSET: usize = 128;

        let original: Vec<u8> = (0..400_u16)
            .map(|value| u8::try_from(value % 29).expect("the test byte fits u8"))
            .collect();
        let encoded = lznt1_uncompressed_chunk(&original);
        let allocated_size = 512_u64;
        let mut disk = vec![0_u8; DISK_OFFSET + usize::try_from(allocated_size).unwrap()];
        disk[DISK_OFFSET..DISK_OFFSET + encoded.len()].copy_from_slice(&encoded);

        let map = DataRunMap::from_segments_for_test(&[
            (Some(u64::try_from(DISK_OFFSET).unwrap()), allocated_size),
            (None, u64::try_from(UNIT_SIZE).unwrap() - allocated_size),
        ]);
        let value = NtfsAttributeValueOwned::compressed(
            CompressedData::for_test(map, UNIT_SIZE, u64::try_from(original.len()).unwrap()),
            u64::try_from(original.len()).unwrap(),
        );
        let mut reader = CountingReader::new(Cursor::new(disk));

        let mut first = [0_u8; 32];
        assert_eq!(value.read_at(&mut reader, 17, &mut first).unwrap(), 32);
        assert_eq!(&first, &original[17..49]);

        reader.reset_stats();
        let mut second = [0_u8; 40];
        assert_eq!(value.read_at(&mut reader, 211, &mut second).unwrap(), 40);
        assert_eq!(&second, &original[211..251]);
        assert_eq!(reader.stats().read_calls(), 0);
        assert_eq!(reader.stats().seek_calls(), 0);
    }

    #[cfg(feature = "compression")]
    #[test]
    fn a_damaged_unit_does_not_change_the_unit_before_it() {
        let literals: Vec<u8> = (0..100).collect();
        let mut disk = vec![0xFF_u8; 1024];
        let encoded = lznt1_uncompressed_chunk(&literals);
        disk[..512].fill(0);
        disk[16..16 + encoded.len()].copy_from_slice(&encoded);
        // Each unit has 256 bytes on the disk, and a hole.
        let map = DataRunMap::from_segments_for_test(&[
            (Some(16), 256),
            (None, 3840),
            (Some(512), 256),
            (None, 3840),
        ]);
        let value =
            NtfsAttributeValueOwned::compressed(CompressedData::for_test(map, 4096, 8192), 8192);
        let mut reader = Cursor::new(disk);
        let mut output = [0_u8; 100];
        for _ in 0..2 {
            value.read_at(&mut reader, 0, &mut output).unwrap();
            assert_eq!(output[..], literals);
            assert!(value.read_at(&mut reader, 4096, &mut [0; 10]).is_err());
        }
    }

    #[cfg(feature = "compression")]
    #[test]
    fn sparse_compression_unit_reads_as_zero_without_io() {
        const UNIT_SIZE: usize = 4096;
        let unit_size = u64::try_from(UNIT_SIZE).unwrap();
        let map = DataRunMap::from_segments_for_test(&[(None, unit_size)]);
        let value =
            NtfsAttributeValueOwned::compressed(CompressedData::for_test(map, UNIT_SIZE, 128), 128);
        let mut reader = CountingReader::new(Cursor::new(Vec::<u8>::new()));
        let mut output = [0xFF_u8; 128];

        assert_eq!(value.read_at(&mut reader, 0, &mut output).unwrap(), 128);
        assert_eq!(output, [0; 128]);
        assert_eq!(reader.stats().read_calls(), 0);
        assert_eq!(reader.stats().seek_calls(), 0);
    }
}
