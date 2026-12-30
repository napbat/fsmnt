//! The arbitrary `NtfsAttributeType` values.

use super::*;

#[cfg(feature = "arbitrary")]
#[test]
fn synthetic_attribute_type_arbitrary_index_wraps() {
    // The arbitrary impl indexes `variants[index % len]`.
    // `% len` keeps the index in range; `+ len` or `/ len` would panic
    // or pick the wrong element. Verify the modulo selects correctly
    // for indices spanning more than one full wrap.
    let variants = [
        NtfsAttributeType::StandardInformation,
        NtfsAttributeType::AttributeList,
        NtfsAttributeType::FileName,
        NtfsAttributeType::ObjectId,
        NtfsAttributeType::SecurityDescriptor,
        NtfsAttributeType::VolumeName,
        NtfsAttributeType::VolumeInformation,
        NtfsAttributeType::Data,
        NtfsAttributeType::IndexRoot,
        NtfsAttributeType::IndexAllocation,
        NtfsAttributeType::Bitmap,
        NtfsAttributeType::ReparsePoint,
        NtfsAttributeType::EAInformation,
        NtfsAttributeType::EA,
        NtfsAttributeType::PropertySet,
        NtfsAttributeType::LoggedUtilityStream,
        NtfsAttributeType::End,
    ];
    let len = variants.len();
    // Feed several byte patterns; for each, derive the same `usize`
    // the impl decodes and assert the chosen variant matches
    // `variants[index % len]`. A `+ len` mutation would index out of
    // bounds (panic) for indices producing `index + len >= len`, and a
    // `/ len` mutation would pick a different variant. Large patterns
    // (all-0xFF) drive `index` well above `len`.
    let patterns: [&[u8]; 4] = [
        &[0x00; 16],
        &[0xFF; 16],
        &[0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        &[0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ];
    for raw in patterns {
        let index: usize = arbitrary::Unstructured::new(raw).arbitrary().unwrap();
        let mut u = arbitrary::Unstructured::new(raw);
        let ty = <NtfsAttributeType as arbitrary::Arbitrary>::arbitrary(&mut u).unwrap();
        assert_eq!(ty, variants[index % len]);
    }
    // At least one pattern must produce index >= len so the `% len`
    // versus `+ len` / `/ len` distinction is observable.
    let big: usize = arbitrary::Unstructured::new([0xFFu8; 16].as_slice())
        .arbitrary()
        .unwrap();
    assert!(big >= len);
}
