//! Forms of a volume that only the reader has to know, made from a volume of the writer.

use fs_ntfs::indexes::NtfsFileNameIndex;
use fs_ntfs::io::NoProgress;
use fs_ntfs::{Ntfs, NtfsError, NtfsWriter};
use fsmnt_parser_core::io::ReadCursor;
use fsmnt_testkit::{SharedImage, checked_locks};

use crate::support::{Open, contents, time};

const RECORD: usize = 1024;
const CLUSTER: usize = 4096;
/// The clusters of the table that its first record still tells. They have the records with
/// the numbers 0 to 31.
const FIRST_PART: usize = 8;
/// A record that Windows reserves for the table itself.
const EXTENSION: usize = 16;

fn number(bytes: &[u8], at: usize, length: usize) -> usize {
    let mut value = [0; 8];
    value[..length].copy_from_slice(&bytes[at..at + length]);
    usize::try_from(u64::from_le_bytes(value)).expect("a small number")
}

fn put(bytes: &mut [u8], at: usize, value: usize, length: usize) {
    bytes[at..at + length].copy_from_slice(&(value as u64).to_le_bytes()[..length]);
}

/// Makes a file record with its update sequence.
fn record(header: &[u8], index: usize, base: usize, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut record = header[..56].to_vec();
    put(&mut record, 32, base, 8);
    put(&mut record, 44, index, 4);
    record.extend(attributes.iter().flatten());
    record.extend([0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
    let length = record.len();
    put(&mut record, 24, length, 4);
    record.resize(RECORD, 0);
    let sequence = number(&record, 4, 2);
    for sector in 0..2 {
        let end = 512 * sector + 510;
        let (old, mark) = (number(&record, end, 2), number(&record, sequence, 2));
        put(&mut record, sequence + 2 + 2 * sector, old, 2);
        put(&mut record, end, mark, 2);
    }
    record
}

/// Returns the first cluster and the length of each data run.
fn runs(attribute: &[u8]) -> Vec<(usize, usize)> {
    let mut at = number(attribute, 32, 2);
    let (mut runs, mut place) = (Vec::new(), 0_i64);
    while attribute[at] != 0 {
        let (length, offset) = (
            usize::from(attribute[at] & 15),
            usize::from(attribute[at] >> 4),
        );
        let count = number(attribute, at + 1, length);
        let raw = number(attribute, at + 1 + length, offset);
        let raw = i64::try_from(raw).expect("small");
        let sign = 1_i64 << (8 * offset - 1);
        place += (raw ^ sign) - sign;
        runs.push((usize::try_from(place).expect("a cluster"), count));
        at += 1 + length + offset;
    }
    runs
}

/// Makes the data attribute of the table with the clusters from `first`.
fn part(header: &[u8], first: usize, runs: &[(usize, usize)]) -> Vec<u8> {
    let mut part = header[..64].to_vec();
    let count: usize = runs.iter().map(|(_, count)| count).sum();
    put(&mut part, 16, first, 8);
    put(&mut part, 24, first + count - 1, 8);
    put(&mut part, 32, 64, 2);
    let mut place = 0;
    for (start, count) in runs {
        part.push(0x44);
        part.extend(u32::try_from(*count).expect("small").to_le_bytes());
        let start = i32::try_from(*start).expect("small");
        let offset = start - place;
        part.extend(offset.to_le_bytes());
        place = start;
    }
    part.resize((part.len() + 1).next_multiple_of(8), 0);
    let length = part.len();
    put(&mut part, 4, length, 4);
    part
}

/// Gives `$MFT` an attribute list, as Windows does for a table in many parts. Returns the
/// place of the record with the second part.
fn split_table(image: &mut [u8]) -> usize {
    let table = number(image, 0x30, 8) * CLUSTER;
    let mut first = image[table..table + RECORD].to_vec();
    let sequence = number(&first, 4, 2);
    for sector in 0..2 {
        let old = number(&first, sequence + 2 + 2 * sector, 2);
        put(&mut first, 512 * sector + 510, old, 2);
    }
    let mut attributes = Vec::new();
    let mut at = number(&first, 20, 2);
    while number(&first, at, 4) != 0xFFFF_FFFF {
        let length = number(&first, at + 4, 4);
        attributes.push(first[at..at + length].to_vec());
        at += length;
    }
    let data = attributes.iter().position(|attribute| attribute[0] == 0x80);
    let data = data.expect("the data of the table");
    let all = runs(&attributes[data]);
    let (mut left, mut before, mut after) = (FIRST_PART, Vec::new(), Vec::new());
    for (start, count) in all {
        let taken = left.min(count);
        left -= taken;
        before.extend((taken > 0).then_some((start, taken)));
        after.extend((count > taken).then_some((start + taken, count - taken)));
    }
    assert!(
        before[0].1 * CLUSTER > EXTENSION * RECORD,
        "the first run is short"
    );
    let second = part(&attributes[data], FIRST_PART, &after);
    attributes[data] = part(&attributes[data], 0, &before);

    let mut list = Vec::new();
    let mut add = |attribute: &[u8], lowest: usize, holder: usize| {
        let start = list.len();
        list.resize(start + 32, 0);
        let entry = &mut list[start..];
        entry[..4].copy_from_slice(&attribute[..4]);
        put(entry, 4, 32, 2);
        entry[7] = 26;
        put(entry, 8, lowest, 8);
        put(entry, 16, 1 << 48 | holder, 8);
        put(entry, 24, number(attribute, 14, 2), 2);
    };
    for (index, attribute) in attributes.iter().enumerate() {
        add(attribute, 0, 0);
        if index == data {
            add(&second, FIRST_PART, EXTENSION);
        }
    }
    let mut value = vec![0; 24];
    put(&mut value, 0, 0x20, 4);
    put(&mut value, 4, 24 + list.len(), 4);
    put(&mut value, 14, 77, 2);
    put(&mut value, 16, list.len(), 4);
    put(&mut value, 20, 24, 2);
    value.extend(list);
    attributes.insert(1, value);

    let mut header = first.clone();
    put(&mut header, 20, 56, 2);
    let base = record(&header, 0, 0, &attributes);
    image[table..table + RECORD].copy_from_slice(&base);
    put(&mut header, 16, 1, 2);
    let extension = record(&header, EXTENSION, 1 << 48, &[second]);
    let place = table + EXTENSION * RECORD;
    image[place..place + RECORD].copy_from_slice(&extension);
    place
}

#[test]
fn the_table_can_have_an_attribute_list() {
    let open = Open::empty(CLUSTER);
    for index in 0..100 {
        open.create(&format!("file {index}"), &[7; 2000]);
    }
    let mut image = open.close();
    let count = |image: &[u8]| {
        let fs = &mut ReadCursor::new(image);
        let ntfs = Ntfs::new(fs).expect("open");
        let mut links = 0;
        let unreadable = ntfs
            .for_each_link(fs, &mut NoProgress, |_| links += 1)
            .expect("read the table");
        let records = ntfs.mft_entries(fs).expect("the table").total_records();
        (links, unreadable, records)
    };
    let (expected, before) = (contents(&image), count(&image));
    let place = split_table(&mut image);
    let is_same = contents(&image) == expected;
    assert!(is_same);
    assert_eq!(count(&image), before);

    let source = SharedImage::new(image.clone());
    let writer = NtfsWriter::new(&mut ReadCursor::new(&source), checked_locks());
    assert!(
        matches!(writer, Err(NtfsError::NotWritable { .. })),
        "{writer:?}"
    );

    // The records of the first part stay, and the others are one error.
    image[place] = 0;
    let fs = &mut ReadCursor::new(&image[..]);
    let ntfs = Ntfs::new(fs).expect("open");
    assert!(ntfs.file(fs, 5).is_ok());
    assert!(matches!(
        ntfs.file(fs, 40),
        Err(NtfsError::InvalidFileRecordNumber { .. })
    ));
    let after = count(&image);
    assert!(after.0 < before.0 && after.1 > before.1, "{after:?}");
}

#[test]
fn a_listing_continues_after_a_name() {
    let open = Open::empty(CLUSTER);
    let fs = &mut open.fs();
    let ntfs = open.writer.ntfs();
    let names = |after: Option<&str>, limit: usize| -> Vec<String> {
        let fs = &mut open.fs();
        open.writer
            .inspect(fs, "", |root, fs| {
                let index = root.directory_index(fs)?;
                let units: Vec<u8> = after
                    .unwrap_or_default()
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect();
                let name = nt_string::u16strle::U16StrLe(&units);
                let mut entries = match after {
                    Some(_) => NtfsFileNameIndex::entries_after(&index, fs, &name)?,
                    None => index.entries(),
                };
                let mut names = Vec::new();
                while names.len() < limit
                    && let Some(entry) = entries.next(fs)
                {
                    names.push(entry?.key_ref().expect("a name")?.try_name()?);
                }
                Ok(names)
            })
            .expect("list")
    };
    for index in 0..700 {
        let name = format!("{} {index}", if index % 2 == 0 { "File" } else { "file" });
        open.create(&name, b"");
    }
    let all = names(None, usize::MAX);
    assert!(all.len() > 700);
    for (index, name) in all.iter().enumerate() {
        assert_eq!(
            names(Some(name), 2),
            all[index + 1..].iter().take(2).cloned().collect::<Vec<_>>()
        );
    }
    // Names that the directory does not have.
    assert_eq!(names(Some(""), 1), all[..1]);
    assert_eq!(names(Some("zzz"), 1), [""; 0]);
    let next = names(Some("file 100a"), 1);
    open.writer
        .remove_file(fs, "File 100", time(3))
        .expect("remove");
    assert_eq!(names(Some("File 100"), 1), next);
    assert!(ntfs.size() > 0);
    open.close();
}
