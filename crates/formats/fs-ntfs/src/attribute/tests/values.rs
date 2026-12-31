//! The values of non-resident and compressed attributes.

use super::support::{
    FIRST_ATTRIBUTE_OFFSET, RECORD_POSITION, RECORD_SIZE, file, make_file_record,
    non_resident_attribute, open,
};
use super::*;
use crate::file::synthetic::Geometry;
use crate::ntfs::Ntfs;
use alloc::vec::Vec;
use fsmnt_parser_core::io::FsReadSeek;
use fsmnt_testkit::Cursor;

/// As [`make_image`] but fills the cluster region targeted by a data run
/// (`fill_lcn` * `cluster_size`) with `fill_length` bytes of `fill_byte`, so
/// non-resident reads observe known initialized data.
fn open_with_cluster_data(
    attr: &[u8],
    fill_lcn: u64,
    fill_length: usize,
    fill_byte: u8,
) -> (Ntfs, Cursor<Vec<u8>>) {
    let mut data =
        vec![0u8; usize::try_from(RECORD_POSITION).expect("test value fits usize") + RECORD_SIZE];
    data[0..512].copy_from_slice(&Geometry::default().boot_sector());
    let record = make_file_record(attr);
    data[usize::try_from(RECORD_POSITION).expect("test value fits usize")
        ..usize::try_from(RECORD_POSITION).expect("test value fits usize") + RECORD_SIZE]
        .copy_from_slice(&record);
    let fill_start = usize::try_from(fill_lcn * 512).expect("test value fits usize");
    for b in &mut data[fill_start..fill_start + fill_length] {
        *b = fill_byte;
    }
    (
        Ntfs::new(&mut Cursor::new(data.clone())).unwrap(),
        Cursor::new(data),
    )
}

#[test]
fn synthetic_non_resident_initialized_size_governs_read() {
    // data_size = 1024 (2 clusters), initialized_size = 512 (1 cluster).
    // The data run maps LCN 2 (byte 1024) for 2 clusters; the first
    // cluster is filled with 0xAB. A read of all 1024 bytes returns the
    // 0xAB-initialised first half and zeros beyond initialized_size.
    // Mutating non_resident_value_initialized_size to 0/1 (or its offset
    // arithmetic) shrinks the initialised region and zeros the bytes we
    // assert as 0xAB.
    let runs = [0x21u8, 0x02, 0x02, 0x00]; // 2 clusters at LCN 2
    let data_size = 1024u64;
    let initialized_size = 512u64;
    let attr_bytes = non_resident_attribute(&runs, 0, 0, data_size, initialized_size);
    // Fill BOTH on-disk clusters (bytes 1024..2048) with 0xAB so any
    // bytes read back as zero must come from the initialized_size cap,
    // not from empty disk. An offset-arithmetic mutation of
    // non_resident_value_initialized_size (`+`->`-`) reads the field
    // from the wrong location, yielding a huge value clamped to
    // data_size (1024) and exposing the 0xAB data past offset 512.
    let (ntfs, mut fs) = open_with_cluster_data(&attr_bytes, 2, 1024, 0xAB);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();

    let mut value = attr.value(&mut fs).unwrap();
    let mut buf = [0u8; 1024];
    value.read_exact(&mut fs, &mut buf).unwrap();
    // Bytes inside the initialized region are the genuine 0xAB data.
    assert_eq!(buf[0], 0xAB);
    assert_eq!(buf[256], 0xAB);
    assert_eq!(buf[511], 0xAB);
    // Bytes beyond initialized_size (512) read back as zero even though
    // the disk holds 0xAB there.
    assert_eq!(buf[512], 0x00);
    assert_eq!(buf[1023], 0x00);
}

#[cfg(feature = "compression")]
#[test]
fn synthetic_compressed_attribute_decompresses_through_owned_value() {
    let original: Vec<u8> = (0..400_u16)
        .map(|value| u8::try_from(value % 31).expect("test byte fits u8"))
        .collect();
    let header = u16::try_from((original.len() - 1) & 0x0FFF).expect("test chunk length fits u16")
        | (0b011 << 12);
    let mut encoded = header.to_le_bytes().to_vec();
    encoded.extend_from_slice(&original);

    // One allocated cluster at LCN 2 followed by seven sparse clusters is
    // one compressed eight-cluster unit (exponent 3).
    let runs = [0x11, 0x01, 0x02, 0x01, 0x07, 0x00];
    let data_size = u64::try_from(original.len()).unwrap();
    let attribute = non_resident_attribute(
        &runs,
        NtfsAttributeFlags::COMPRESSED.bits(),
        3,
        data_size,
        data_size,
    );
    let (ntfs, mut fs) = open(&attribute);
    let data_offset = 2 * 512;
    fs.get_mut()[data_offset..data_offset + encoded.len()].copy_from_slice(&encoded);
    let file = file(&ntfs, &mut fs);
    let attribute = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();

    let value = attribute.value(&mut fs).unwrap();
    assert!(matches!(
        &value,
        NtfsAttributeValue::CompressedNonResident(_)
    ));
    let mut value = value.into_owned(&mut fs).unwrap();
    let mut output = vec![0_u8; original.len()];
    assert_eq!(
        value.read_at(&mut fs, 0, &mut output).unwrap(),
        original.len()
    );
    assert_eq!(output, original);
}

#[cfg(feature = "compression")]
#[test]
fn a_huge_compression_unit_is_rejected() {
    let runs = [0x11, 0x01, 0x02, 0x00];
    let attribute =
        non_resident_attribute(&runs, NtfsAttributeFlags::COMPRESSED.bits(), 40, 400, 400);
    let (ntfs, mut fs) = open(&attribute);
    let file = file(&ntfs, &mut fs);
    let attribute = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();

    assert!(matches!(
        attribute.value(&mut fs),
        Err(NtfsError::DecompressionError { .. })
    ));
}

#[cfg(not(feature = "compression"))]
#[test]
fn synthetic_compressed_attribute_requires_the_feature() {
    let runs = [0x11, 0x01, 0x02, 0x01, 0x07, 0x00];
    let attribute =
        non_resident_attribute(&runs, NtfsAttributeFlags::COMPRESSED.bits(), 3, 400, 400);
    let (ntfs, mut fs) = open(&attribute);
    let file = file(&ntfs, &mut fs);
    let attribute = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();

    assert!(matches!(
        attribute.value(&mut fs),
        Err(NtfsError::CompressedAttributeNotSupported)
    ));
}
