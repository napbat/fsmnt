use fsmnt_testkit::Cursor;

use super::*;
use crate::feature_flags::RoCompatFeatures;
use crate::io::NoProgress;

fn numbers(ext: &Ext, fs: &mut Cursor<Vec<u8>>, length: u64) -> (Vec<u32>, u64) {
    let mut numbers = Vec::new();
    let unreadable = ext
        .inode_scan(length)
        .expect("memory")
        .for_each(fs, &mut NoProgress, |inode| {
            numbers.push(inode.inode_number());
        })
        .expect("a scan");
    (numbers, unreadable)
}

#[test]
fn the_scan_reads_no_more_inodes_than_the_source_holds() {
    // Damaged descriptors name one inode table for each group.
    let groups = 1024;
    let image = fsmnt_testkit::ext::shared_inode_table_image(groups);
    let length = u64::try_from(image.len()).expect("fits");
    let mut fs = Cursor::new(image);
    let ext = Ext::new(&mut fs).expect("open");
    let (found, unreadable) = numbers(&ext, &mut fs, length);
    assert!(u64::try_from(found.len()).expect("fits") <= length / 128);
    let stated = u64::from(groups * fsmnt_testkit::ext::INODES_PER_GROUP);
    assert_eq!(
        u64::try_from(found.len()).expect("fits") + unreadable,
        stated
    );
}

#[test]
fn the_scan_leaves_out_inodes_that_were_never_in_use() {
    let image = fsmnt_testkit::ext::shared_inode_table_image(2);
    let length = u64::try_from(image.len()).expect("fits");
    let mut fs = Cursor::new(image);
    let mut ext = Ext::new(&mut fs).expect("open");
    ext.group_descs[0].itable_unused = 5;
    ext.group_descs[1].flags |= INODE_UNINIT;
    // Without checksums the fields have no meaning.
    assert_eq!(numbers(&ext, &mut fs, length).0.len(), 8 + 8);
    ext.ro_compat |= RoCompatFeatures::GDT_CSUM;
    assert_eq!(numbers(&ext, &mut fs, length), (vec![1, 2, 3], 0));
    // A damaged descriptor cannot hide files.
    ext.group_descs[0].checksum = ChecksumState::Invalid;
    assert_eq!(numbers(&ext, &mut fs, length).0.len(), 8);
}

#[test]
fn inodes_after_the_end_of_the_source_are_unreadable() {
    let mut image = fsmnt_testkit::ext::shared_inode_table_image(1);
    image.truncate(image.len() - 3 * 128);
    let length = u64::try_from(image.len()).expect("fits");
    let mut fs = Cursor::new(image);
    let ext = Ext::new(&mut fs).expect("open");
    let (found, unreadable) = numbers(&ext, &mut fs, length);
    assert_eq!((found.as_slice(), unreadable), (&[1, 2, 3, 4, 5][..], 3));
}
