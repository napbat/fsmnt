//! The attribute iterators.

use super::support::{FIRST_ATTRIBUTE_OFFSET, file, open, resident_attribute};
use super::*;

#[test]
fn synthetic_raw_iterator_yields_attribute_then_end() {
    // NtfsAttributesRaw::next walks attributes and stops at the End
    // marker. Two resident attributes back to back
    // followed by the End marker. The iterator advances by
    // `items_range.start += attribute_length` and reads the
    // 4-byte type window via `end = start + size_of::<u32>()`.
    // The first attribute is large enough (value 250 bytes) that the
    // second begins past offset 256: an `items_range.start *=` mutation
    // or an `end = start *` mutation would compute an
    // out-of-range window for the second attribute and yield only one
    // item, so we assert exactly two attributes are returned in
    // ascending offset order.
    let big_value = [b'x'; 250];
    let attr0 = resident_attribute(&big_value, 0, &[]);
    let attr1 = resident_attribute(b"more", 0, &[]);
    let off1 = FIRST_ATTRIBUTE_OFFSET + attr0.len();
    assert!(off1 > 256, "second attribute must start past offset 256");
    let mut buf = attr0.clone();
    buf.extend_from_slice(&attr1);
    buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // End marker
    let (ntfs, mut fs) = open(&buf);
    let file = file(&ntfs, &mut fs);

    let mut iter = file.attributes_raw();
    let first = iter.next().expect("first attribute").expect("valid");
    assert_eq!(first.ty().unwrap(), NtfsAttributeType::Data);
    assert_eq!(first.offset(), FIRST_ATTRIBUTE_OFFSET);
    assert_eq!(
        usize::try_from(first.attribute_length()).expect("test attribute length fits usize"),
        attr0.len()
    );
    // The iterator advanced by exactly attribute_length to the second
    // attribute (not a multiplied offset).
    let second = iter.next().expect("second attribute").expect("valid");
    assert_eq!(second.offset(), off1);
    assert_eq!(
        usize::try_from(second.attribute_length()).expect("test attribute length fits usize"),
        attr1.len()
    );
    // After both attributes the End marker stops iteration.
    assert!(iter.next().is_none());
}

#[test]
fn synthetic_attributes_iterator_yields_item() {
    // NtfsAttributes::next and try_next yield the
    // single resident attribute. NtfsAttributesAttached::next
    // wraps it as an Iterator.
    let attr_bytes = resident_attribute(b"abc", 0, &[]);
    let mut buf = attr_bytes.clone();
    buf.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let (ntfs, mut fs) = open(&buf);
    let file = file(&ntfs, &mut fs);

    let mut attached = file.attributes().attach(&mut fs);
    let item = attached.next().expect("one item").expect("valid");
    let attribute = item.to_attribute().unwrap();
    assert_eq!(attribute.ty().unwrap(), NtfsAttributeType::Data);
    assert!(attached.next().is_none());
}
