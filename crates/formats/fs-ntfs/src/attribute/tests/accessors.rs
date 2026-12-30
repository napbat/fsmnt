//! The accessors of `NtfsAttribute`.

use super::support::{
    FIRST_ATTRIBUTE_OFFSET, file, non_resident_attribute, open, resident_attribute,
};
use super::*;

#[test]
fn synthetic_resident_attribute_accessors() {
    let value = b"hello";
    let name = [u16::from(b'A'), u16::from(b'D'), u16::from(b'S')]; // "ADS"
    let attr_bytes = resident_attribute(value, NtfsAttributeFlags::COMPRESSED.bits(), &name);
    let attr_len = u32::try_from(attr_bytes.len()).expect("test value fits u32");
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();

    // attribute_length reads the on-disk length field:
    // distinct from 0/1 and from offset arithmetic mutations.
    assert_eq!(attr.attribute_length(), attr_len);
    assert!(attr_len > 1);
    // ty.
    assert_eq!(attr.ty().unwrap(), NtfsAttributeType::Data);
    // ensure_ty: matching type Ok, mismatch Err.
    assert!(attr.ensure_ty(NtfsAttributeType::Data).is_ok());
    assert!(attr.ensure_ty(NtfsAttributeType::FileName).is_err());
    // flags: COMPRESSED set.
    assert_eq!(attr.flags(), NtfsAttributeFlags::COMPRESSED);
    assert!(attr.is_compressed());
    // instance: on-disk value 7, distinct from 0/1.
    assert_eq!(attr.instance(), 7);
    // is_resident: true for resident.
    assert!(attr.is_resident());
    // name and name_offset/name_length.
    assert_eq!(attr.name_length(), 6); // 3 chars * 2 bytes
    let parsed_name = attr.name().unwrap();
    assert_eq!(parsed_name.to_string_lossy(), "ADS");
    // offset: the offset we constructed at.
    assert_eq!(attr.offset(), FIRST_ATTRIBUTE_OFFSET);
    // resident_value_length / resident_value_offset reflected by value.
    assert_eq!(
        attr.value_length(),
        u64::try_from(value.len()).expect("test value length fits u64")
    );
    let resident = attr.resident_value().unwrap();
    assert_eq!(resident.data(), value);
    // compression_unit_exponent is None for resident.
    assert_eq!(attr.compression_unit_exponent(), None);
    assert_eq!(attr.compression_unit_size(&ntfs), None);
}

#[test]
fn synthetic_resident_no_name_and_no_flags() {
    // name_offset 0 / name_length 0 => empty name.
    let attr_bytes = resident_attribute(b"xyz", 0, &[]);
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();

    assert_eq!(attr.name_length(), 0);
    assert!(attr.name().unwrap().is_empty());
    assert!(!attr.is_compressed());
    assert_eq!(attr.flags(), NtfsAttributeFlags::empty());
}

#[test]
fn synthetic_name_length_zero_with_bad_offset_short_circuits() {
    // name() returns empty when EITHER name_offset or name_length is 0
    // (the `||`). Here name_length == 0 but name_offset is set
    // OUT OF RANGE: the `||` short-circuits to Ok(empty). An `&&`
    // mutation (or `name_length == 0` -> `!= 0`) would instead fall
    // through to validate_name_sizes and surface an offset error.
    let mut attr_bytes = resident_attribute(b"v", 0, &[]);
    let attr_len = u16::try_from(attr_bytes.len()).expect("test value fits u16");
    attr_bytes[9] = 0; // name_length (chars) = 0
    attr_bytes[10..12].copy_from_slice(&(attr_len + 8).to_le_bytes()); // bad name_offset
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    assert_eq!(attr.name_length(), 0);
    assert!(
        attr.name_offset() >= u16::try_from(attr.attribute_length()).expect("test value fits u16")
    );
    assert!(attr.name().expect("empty name, no validation").is_empty());
}

#[test]
fn synthetic_name_offset_zero_short_circuits() {
    // name_offset == 0 short-circuits to empty. With a
    // non-zero name_length and name_offset 0, the genuine `== 0` returns
    // Ok(empty); flipping it to `!= 0` would read a non-empty name from
    // the attribute header bytes instead.
    let mut attr_bytes = resident_attribute(b"vv", 0, &[]);
    attr_bytes[9] = 1; // name_length (chars) = 1 (=> 2 bytes)
    attr_bytes[10..12].copy_from_slice(&0u16.to_le_bytes()); // name_offset = 0
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    assert_eq!(attr.name_offset(), 0);
    assert_eq!(attr.name_length(), 2);
    assert!(attr.name().expect("empty name").is_empty());
}

#[test]
fn synthetic_non_resident_attribute_accessors() {
    // A simple single data run: header byte 0x21 (1 length byte, 1
    // offset byte), length 0x05 clusters, LCN offset 0x02, terminator.
    let runs = [0x21u8, 0x05, 0x02, 0x00];
    let data_size = 2560u64; // 5 clusters * 512
    let initialized_size = 2048u64;
    let attr_bytes = non_resident_attribute(&runs, 0, 4, data_size, initialized_size);
    let attr_len = u32::try_from(attr_bytes.len()).expect("test value fits u32");
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();

    assert!(!attr.is_resident());
    assert_eq!(attr.attribute_length(), attr_len);
    // value_length for non-resident == data_size.
    assert_eq!(attr.value_length(), data_size);
    // compression_unit_exponent reads on-disk exponent 4.
    assert_eq!(attr.compression_unit_exponent(), Some(4));
    // compression_unit_size = (1 << 4) * cluster_size(512) = 8192.
    assert_eq!(attr.compression_unit_size(&ntfs), Some(16 * 512));
    // The non-resident value parses (exercises data_runs_offset,
    // data_size, initialized_size accessors).
    let nrv = attr.non_resident_value().unwrap();
    assert_eq!(nrv.len(), data_size);
}

#[test]
fn synthetic_compression_unit_exponent_zero_is_none() {
    // exponent 0 => None (boundary: `> 0`).
    let runs = [0x00u8];
    let attr_bytes = non_resident_attribute(&runs, 0, 0, 512, 512);
    let (ntfs, mut fs) = open(&attr_bytes);
    let file = file(&ntfs, &mut fs);
    let attr = NtfsAttribute::new(&file, FIRST_ATTRIBUTE_OFFSET, None).unwrap();
    assert_eq!(attr.compression_unit_exponent(), None);
    assert_eq!(attr.compression_unit_size(&ntfs), None);
}

#[test]
fn attribute_flags_display_renders_bits() {
    // Display::fmt forwards to the inner flags storage: a
    // non-empty flag set renders a non-empty string. The
    // `Ok(Default::default())` mutant writes nothing, producing "".
    let flags = NtfsAttributeFlags::COMPRESSED | NtfsAttributeFlags::SPARSE;
    let rendered = alloc::format!("{flags}");
    assert!(!rendered.is_empty(), "rendered: {rendered:?}");
    assert!(rendered.contains("COMPRESSED"), "rendered: {rendered:?}");
    assert!(rendered.contains("SPARSE"), "rendered: {rendered:?}");
}
