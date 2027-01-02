use alloc::string::String;
use alloc::vec::Vec;

use fsmnt_testkit::Cursor;

use crate::attribute::NtfsAttributeType;
use crate::error::NtfsError;
use crate::file::synthetic::{
    RECORD_SIZE, ResidentAttr, change_record, file_name_value, file_record, mft_image,
    non_resident_record,
};
use crate::io::NoProgress;
use crate::ntfs::Ntfs;

const WIN32: u8 = 1;
const DOS: u8 = 2;

type Record = [u8; RECORD_SIZE];

fn name(namespace: u8, name: &str) -> ResidentAttr {
    ResidentAttr {
        ty: NtfsAttributeType::FileName,
        instance: 0,
        name: "",
        value: file_name_value(5, 5, namespace, false, name),
    }
}

fn data(stream: &'static str, value: &[u8]) -> ResidentAttr {
    ResidentAttr {
        ty: NtfsAttributeType::Data,
        instance: 1,
        name: stream,
        value: value.to_vec(),
    }
}

/// What a test compares of a link.
#[derive(Debug, PartialEq, Eq)]
struct Found {
    record: u64,
    name: String,
    is_first: bool,
    size: u64,
}

fn found(record: u64, name: &str, is_first: bool, size: u64) -> Found {
    Found {
        record,
        name: name.into(),
        is_first,
        size,
    }
}

/// Scans a volume with `records` from number 1. Returns the links and the
/// number of unreadable records.
fn scan(records: &[Record]) -> (Vec<Found>, u64) {
    let mut fs = Cursor::new(mft_image(records));
    let ntfs = Ntfs::new(&mut fs).expect("open the volume");
    let mut links = Vec::new();
    let unreadable = ntfs
        .for_each_link(&mut fs, &mut NoProgress, |link| {
            links.push(Found {
                record: link.reference().file_record_number(),
                name: link.name().name().to_string_lossy(),
                is_first: link.is_first(),
                size: link.size(),
            });
        })
        .expect("scan the volume");
    (links, unreadable)
}

#[test]
fn each_hard_link_is_visited_and_a_duplicate_short_name_is_not() {
    let (links, unreadable) = scan(&[
        file_record(
            1,
            1,
            2,
            &[
                name(DOS, "LONGNA~1"),
                name(WIN32, "long name"),
                name(WIN32, "link"),
                data("", b"12345"),
                data("stream", b"123"),
            ],
        ),
        file_record(1, 1, 1, &[name(DOS, "ONLY")]),
        // The record of a deleted file.
        file_record(0, 1, 1, &[name(WIN32, "deleted")]),
    ]);
    assert_eq!(
        links,
        [
            found(1, "long name", true, 5),
            found(1, "link", false, 5),
            found(2, "ONLY", true, 0),
        ]
    );
    assert_eq!(unreadable, 0);
}

#[test]
fn a_damaged_record_is_counted_and_an_empty_one_is_not() {
    let good = file_record(1, 1, 1, &[name(WIN32, "good")]);
    let mut damaged = good;
    // The update sequence number of the first sector.
    damaged[510] ^= 0xFF;
    let (links, unreadable) = scan(&[damaged, [0; RECORD_SIZE], good]);
    assert_eq!(links, [found(3, "good", true, 0)]);
    assert_eq!(unreadable, 1);
}

#[test]
fn an_overflow_record_is_not_a_file() {
    let mut overflow = file_record(1, 1, 1, &[name(WIN32, "name")]);
    belongs_to(&mut overflow, 1, 1);
    let (links, _) = scan(&[file_record(1, 1, 1, &[]), overflow]);
    assert_eq!(links, []);
}

/// Makes `record` an overflow record of record `base`.
fn belongs_to(record: &mut Record, base: u64, sequence: u64) {
    change_record(record, |record| {
        record[0x20..0x28].copy_from_slice(&(base | (sequence << 48)).to_le_bytes());
    });
}

#[test]
fn the_records_of_one_file_are_put_together() {
    let list = || ResidentAttr {
        ty: NtfsAttributeType::AttributeList,
        instance: 9,
        name: "",
        value: Vec::new(),
    };
    // One overflow record before the first record of the file, and one after.
    let mut before = file_record(1, 1, 1, &[data("", b"1234567")]);
    belongs_to(&mut before, 2, 1);
    let base = file_record(1, 1, 2, &[list(), name(WIN32, "first")]);
    let mut after = file_record(1, 1, 1, &[name(WIN32, "second")]);
    belongs_to(&mut after, 2, 1);
    // NTFS used the record 2 before for another file.
    let mut old = file_record(1, 1, 1, &[name(WIN32, "old")]);
    belongs_to(&mut old, 2, 7);

    let (links, unreadable) = scan(&[before, base, after, old]);
    assert_eq!(
        links,
        [found(2, "first", true, 7), found(2, "second", false, 7)]
    );
    assert_eq!(unreadable, 0);
}

/// The allocated size of the attribute of `record`, after `change`.
fn allocated(change: impl FnOnce(&mut Record)) -> u64 {
    let mut record = non_resident_record(NtfsAttributeType::Data, 100, 8, 4000);
    change_record(&mut record, change);
    let mut fs = Cursor::new(mft_image(&[record]));
    let ntfs = Ntfs::new(&mut fs).expect("open the volume");
    let file = ntfs.file(&mut fs, 1).expect("the file");
    let attribute = file.attributes_raw().next().expect("one").expect("valid");
    attribute.allocated_size()
}

#[test]
fn the_allocated_size_is_what_the_attribute_uses_on_the_disk() {
    const ATTRIBUTE: usize = 0x38;
    let put = |record: &mut Record, offset: usize, value: &[u8]| {
        record[ATTRIBUTE + offset..][..value.len()].copy_from_slice(value);
    };
    assert_eq!(allocated(|_| {}), 8 * 512);
    // The first record of the attribute has the size of all its extents.
    assert_eq!(allocated(|record| put(record, 16, &8_u64.to_le_bytes())), 0);
    // A sparse or compressed attribute has the real size in one more field. The
    // test puts it over the data runs, which have to move.
    for flag in [0x8000_u16, 0x0001] {
        let real = allocated(|record| {
            put(record, 12, &flag.to_le_bytes());
            put(record, 32, &72_u16.to_le_bytes());
            put(record, 64, &1536_u64.to_le_bytes());
        });
        assert_eq!(real, 1536, "flag {flag:#x}");
        // Without the field, the other size is the best answer.
        let old = allocated(|record| put(record, 12, &flag.to_le_bytes()));
        assert_eq!(old, 8 * 512, "flag {flag:#x}");
    }
}

#[test]
fn the_caller_can_cancel_the_scan() {
    let records = [file_record(1, 1, 1, &[name(WIN32, "file")]); 3];
    let mut fs = Cursor::new(mft_image(&records));
    let ntfs = Ntfs::new(&mut fs).expect("open the volume");
    let mut reports = Vec::new();
    let mut cancel = |done: u64, total: u64| {
        reports.push((done <= total, total > 0));
        false
    };
    let result = ntfs.for_each_link(&mut fs, &mut cancel, |_| panic!("no link after a cancel"));
    assert!(matches!(result, Err(NtfsError::Cancelled)), "{result:?}");
    assert_eq!(reports, [(true, true)]);
}
