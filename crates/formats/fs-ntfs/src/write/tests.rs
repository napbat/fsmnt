//! Structures that no Linux program makes: the change journal, and the lists of
//! Windows.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use std::io::Read as _;

use fsmnt_parser_core::io::{ReadAt as _, ReadCursor};
use fsmnt_testkit::{SharedImage, checked_locks};

#[cfg(feature = "compression")]
use super::attribute::Attribute;
use super::attribute::{ENCRYPTED, kind};
use super::inode::record_number;
use super::open::Place;
use super::security::inherit;
use super::{NtfsHandle, NtfsWriter};
use crate::types::NtfsPosition;
use crate::{NtfsError, NtfsTime, UsnReason, UsnRecord};

fn hex(text: &str) -> Vec<u8> {
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    let digits = pairs
        .iter()
        .map(|pair| str::from_utf8(pair).expect("digits"));
    digits
        .map(|pair| u8::from_str_radix(pair, 16).expect("a number"))
        .collect()
}

/// The flags, the owner, the group and the list of a descriptor. Their order in the
/// bytes is free.
fn parts(descriptor: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let start = |at: usize| usize::from(descriptor[at]) + 256 * usize::from(descriptor[at + 1]);
    let sid = |at: usize| &descriptor[at..at + 8 + 4 * usize::from(descriptor[at + 1])];
    let list = start(16);
    let list = &descriptor[list..list + start(list + 2)];
    let parts = [sid(start(4)), sid(start(8)), list];
    (descriptor[..4].to_vec(), parts.map(<[u8]>::to_vec).to_vec())
}

/// Windows made the three descriptors. The one of the directory is
/// `PAI(D;OICINP;WD;;;BG)(A;OICIIO;GA;;;CO)(A;;FR;;;AU)(A;OIIO;GR;;;AU)`
/// `(A;OICI;FA;;;SY)(A;CI;LC;;;BU)(A;CIIO;DC;;;BU)(A;OICI;0x1200a9;;;BU)(A;;FA;;;x)`.
#[test]
fn new_files_inherit_the_descriptor_of_windows() {
    let parent = hex(PARENT);
    for (is_directory, expected) in [(true, CHILD_DIRECTORY), (false, CHILD_FILE)] {
        let child = inherit(&parent, is_directory)
            .expect("memory")
            .expect("a new one");
        let (child, expected) = (parts(&child), parts(&hex(expected)));
        assert_eq!(child, expected, "{is_directory}");
    }
    // Nothing goes on from a file.
    assert!(inherit(&hex(CHILD_FILE), false).expect("memory").is_none());
}

fn time(seconds: u64) -> NtfsTime {
    NtfsTime::from(133_594_672_900_000_000 + seconds * 10_000_000)
}

struct Open {
    writer: NtfsWriter,
    image: SharedImage,
}

impl Open {
    fn empty() -> Self {
        let packed = include_bytes!("../../testdata/empty-4096.gz");
        let mut image = Vec::new();
        flate2::read::GzDecoder::new(&packed[..])
            .read_to_end(&mut image)
            .expect("a gzip file");
        Self::new(SharedImage::new(image))
    }

    fn new(image: SharedImage) -> Self {
        let writer = NtfsWriter::new(&mut ReadCursor::new(&image), checked_locks());
        Self {
            writer: writer.expect("open"),
            image,
        }
    }

    fn fs(&self) -> ReadCursor<'_, SharedImage> {
        ReadCursor::new(&self.image)
    }

    fn close(self) -> SharedImage {
        self.writer.finish(&mut self.fs()).expect("finish");
        let mut image = vec![0; usize::try_from(self.image.size().expect("size")).expect("small")];
        self.image.read_exact_at(0, &mut image).expect("read");
        fsmnt_testkit::ntfs::check(&image);
        self.image
    }
}

/// Makes a file that serves as the journal, with a limit of `size` bytes.
fn journal(open: &Open, size: u64) -> NtfsHandle {
    let fs = &mut open.fs();
    let writer = &open.writer;
    let file = writer.create_file(fs, "$UsnJrnl", time(0)).expect("create");
    let settings = writer
        .create_stream(fs, "$UsnJrnl", "$Max", time(0))
        .expect("create");
    let mut value = [0_u8; 32];
    value[..8].copy_from_slice(&size.to_le_bytes());
    value[8..16].copy_from_slice(&65536_u64.to_le_bytes());
    writer
        .write(fs, &settings, 0, &value, time(0))
        .expect("write");
    let records = writer
        .create_stream(fs, "$UsnJrnl", "$J", time(0))
        .expect("create");
    let place = writer.files.get(&file).expect("a handle").place();
    let Place::Linked(reference) = place else {
        panic!("the file has a record");
    };
    // A journal has no record about itself.
    drop((file, settings));
    writer
        .create_directory(fs, "other", time(0))
        .expect("create");
    let mut metadata = writer.metadata.lock();
    metadata
        .volume
        .check_journal(fs, record_number(reference))
        .expect("a known form");
    metadata.volume.services.journal = Some(record_number(reference));
    records
}

fn records(open: &Open) -> Vec<(String, UsnReason)> {
    let fs = &mut open.fs();
    let file = open.writer.open_stream(fs, "$UsnJrnl", "$J").expect("open");
    let size = usize::try_from(open.writer.size(&file).expect("size")).expect("small");
    let mut stream = vec![0; size];
    open.writer.read(fs, &file, 0, &mut stream).expect("read");
    let mut result = Vec::new();
    let mut at = 0;
    while at < size {
        let length = u32::from_le_bytes(*stream[at..].first_chunk().expect("a length"));
        if length == 0 {
            at = (at + 1).next_multiple_of(4096);
            continue;
        }
        let end = at + usize::try_from(length).expect("small");
        assert!(at / 4096 == (end - 1) / 4096, "a record is in two pages");
        let record = UsnRecord::from_bytes(&stream[at..end], NtfsPosition::none());
        let record = record.expect("a record");
        assert_eq!(record.usn(), u64::try_from(at).expect("small"));
        result.push((record.file_name().to_string_lossy(), record.reason()));
        at = end;
    }
    result
}

#[test]
fn the_journal_gets_a_record_for_each_change() {
    let open = Open::empty();
    journal(&open, 1 << 20);
    let fs = &mut open.fs();
    let writer = &open.writer;
    let file = writer.create_file(fs, "f", time(1)).expect("create");
    writer
        .write(fs, &file, 0, &[1; 9000], time(2))
        .expect("write");
    writer
        .write(fs, &file, 9000, &[1; 9000], time(2))
        .expect("write");
    writer
        .write(fs, &file, 0, &[2; 10], time(3))
        .expect("write");
    writer.set_size(fs, &file, 100, time(3)).expect("cut");
    drop(file);
    writer.rename(fs, "f", "g", false, time(4)).expect("rename");
    writer.remove_file(fs, "g", time(5)).expect("remove");
    let open_reasons = UsnReason::FILE_CREATE | UsnReason::DATA_EXTEND;
    let changed = open_reasons | UsnReason::DATA_OVERWRITE | UsnReason::DATA_TRUNCATION;
    let expected = [
        ("f", UsnReason::FILE_CREATE),
        ("f", open_reasons),
        ("f", changed),
        ("f", changed | UsnReason::CLOSE),
        ("f", UsnReason::RENAME_OLD_NAME),
        ("g", UsnReason::RENAME_NEW_NAME | UsnReason::CLOSE),
        ("g", UsnReason::FILE_DELETE | UsnReason::CLOSE),
    ];
    let expected = expected.map(|(name, reason)| (name.to_string(), reason));
    assert_eq!(records(&open), expected);
    open.close();
}

#[test]
fn a_long_journal_loses_its_oldest_records() {
    let open = Open::empty();
    drop(journal(&open, 128 * 1024));
    let fs = &mut open.fs();
    let writer = &open.writer;
    let before = writer.free_clusters();
    for index in 0..2500 {
        let name = alloc::format!("a long name {index}");
        drop(writer.create_file(fs, &name, time(index)).expect("create"));
        writer.remove_file(fs, &name, time(index)).expect("remove");
    }
    let mut first = [1; 100];
    let handle = writer.open_stream(fs, "$UsnJrnl", "$J").expect("open");
    writer.read(fs, &handle, 0, &mut first).expect("read");
    assert_eq!(first, [0; 100]);
    assert!(writer.size(&handle).expect("size") > 500_000);
    assert!(before - writer.free_clusters() < 70);
    assert!(records(&open).len() > 500);
    drop(handle);
    open.close();
}

#[test]
fn a_volume_with_short_names_gets_more_of_them() {
    let open = Open::empty();
    open.writer.metadata.lock().volume.makes_short_names = true;
    let fs = &mut open.fs();
    let names = [
        ("a long name.text", "ALONGN~1.TEX"),
        ("a long name 2.text", "ALONGN~2.TEX"),
        (".profile", "PROFIL~1"),
        ("\u{e4}\u{e4}+.x.y", "___X~1.Y"),
    ];
    for (name, _) in names {
        drop(open.writer.create_file(fs, name, time(1)).expect("create"));
    }
    drop(
        open.writer
            .create_file(fs, "short.txt", time(1))
            .expect("create"),
    );
    for (_, short) in names {
        open.writer.open(fs, short).expect("the short name");
    }
    for index in 0..30 {
        let name = alloc::format!("a long name with {index}.text");
        drop(open.writer.create_file(fs, &name, time(1)).expect("create"));
    }
    open.writer
        .rename(fs, "ALONGN~1.TEX", "b long name", false, time(2))
        .expect("rename");
    assert!(open.writer.open(fs, "ALONGN~1.TEX").is_err());
    open.writer
        .open(fs, "BLONGN~1")
        .expect("the new short name");
    open.writer
        .remove_file(fs, "b long name", time(2))
        .expect("remove");
    assert!(open.writer.open(fs, "BLONGN~1").is_err());
    // The next writer sees that the volume has short names.
    let open = Open::new(open.close());
    assert!(open.writer.metadata.share().volume.makes_short_names);
}

/// Changes the file of a handle with the functions of the writer.
fn edit(
    open: &Open,
    file: &NtfsHandle,
    change: impl FnOnce(&mut super::Volume, &mut super::Inode),
) {
    let fs = &mut open.fs();
    let Place::Linked(reference) = open.writer.files.get(file).expect("a handle").place() else {
        panic!("the file has a record");
    };
    let mut metadata = open.writer.metadata.lock();
    metadata
        .transact(fs, |metadata, fs| {
            let volume = &mut metadata.volume;
            let mut inode = volume.load_reference(fs, reference)?;
            change(volume, &mut inode);
            volume.store_inode(fs, &mut inode)?;
            volume.update_entries(fs, &inode)
        })
        .expect("change the file");
}

#[test]
fn an_encrypted_file_can_be_read_but_not_changed() {
    let open = Open::empty();
    let fs = &mut open.fs();
    let file = open.writer.create_file(fs, "f", time(1)).expect("create");
    open.writer
        .write(fs, &file, 0, b"secret", time(1))
        .expect("write");
    edit(&open, &file, |_, inode| {
        inode.find_mut(kind::DATA, &[]).expect("data").flags = ENCRYPTED;
    });
    drop(file);
    // The writer reads the flag when it opens the file again.
    open.writer
        .create_directory(fs, "d", time(1))
        .expect("create");
    let file = open.writer.open(fs, "f").expect("open");
    let mut buffer = [0; 6];
    open.writer.read(fs, &file, 0, &mut buffer).expect("read");
    assert_eq!(&buffer, b"secret");
    for error in [
        open.writer.write(fs, &file, 0, b"x", time(2)).map(drop),
        open.writer.set_size(fs, &file, 0, time(2)),
    ] {
        assert!(matches!(error, Err(NtfsError::EncryptedFile)), "{error:?}");
    }
    drop(file);
    open.writer.remove_file(fs, "f", time(2)).expect("remove");
    open.close();
}

#[cfg(feature = "compression")]
#[test]
fn a_file_of_the_overlay_filter_can_be_read_but_not_changed() {
    /// The filter with its version, then the provider for files with its version, its
    /// algorithm (XPRESS with chunks of 4 KiB) and its flags.
    const VALUE: [u32; 4] = [1, 2, 1, 0];

    let open = Open::empty();
    let fs = &mut open.fs();
    let file = open.writer.create_file(fs, "f", time(1)).expect("create");
    open.writer.set_sparse(fs, &file, time(1)).expect("sparse");
    open.writer
        .set_size(fs, &file, 1000, time(1))
        .expect("resize");
    let stream = open
        .writer
        .create_stream(fs, "f", "WofCompressedData", time(1));
    let stream = stream.expect("create");
    // A chunk that does not get smaller is not compressed.
    open.writer
        .write(fs, &stream, 0, &[7; 1000], time(1))
        .expect("write");
    edit(&open, &file, |volume, inode| {
        let mut value = 0x8000_0017_u32.to_le_bytes().to_vec();
        value.extend([16, 0, 0, 0]);
        value.extend(VALUE.iter().flat_map(|field| field.to_le_bytes()));
        let point = Attribute::resident(kind::REPARSE_POINT, Vec::new(), value);
        volume.add_attribute(inode, point).expect("memory");
    });
    drop((file, stream));
    open.writer
        .create_directory(fs, "d", time(1))
        .expect("create");
    let file = open.writer.open(fs, "f").expect("open");
    let mut buffer = [0; 1001];
    assert_eq!(
        open.writer.read(fs, &file, 0, &mut buffer).expect("read"),
        1000
    );
    assert_eq!(buffer[..1000], [7; 1000]);
    let error = open.writer.write(fs, &file, 0, b"x", time(2));
    assert!(matches!(error, Err(NtfsError::WofFile)), "{error:?}");
    drop(file);
    open.writer.remove_file(fs, "f", time(2)).expect("remove");
    open.close();
}

const PARENT: &str = "\
010004941400000030000000000000004c000000010500000000000515000000010000000200000003000000\
     e8030000010500000000000515000000010000000200000003000000010200000200dc000900000001071800\
     0000040001020000000000052000000022020000000b14000000001001010000000000030000000000001400\
     8900120001010000000000050b000000000914000000008001010000000000050b00000000031400ff011f00\
     010100000000000512000000000218000400000001020000000000052000000021020000000a180002000000\
     0102000000000005200000002102000000031800a90012000102000000000005200000002102000000002400\
     ff011f00010500000000000515000000010000000200000003000000e8030000";
const CHILD_DIRECTORY: &str = "\
010004841400000030000000000000004c000000010500000000000515000000010000000200000003000000\
     e8030000010500000000000515000000010000000200000003000000010200000200c8000800000001101800\
     000004000102000000000005200000002202000000102400ff011f0001050000000000051500000001000000\
     0200000003000000e8030000001b140000000010010100000000000300000000001914000000008001010000\
     000000050b00000000131400ff011f0001010000000000051200000000121800040000000102000000000005\
     200000002102000000121800020000000102000000000005200000002102000000131800a900120001020000\
     000000052000000021020000";
const CHILD_FILE: &str = "\
010004841400000030000000000000004c000000010500000000000515000000010000000200000003000000\
     e803000001050000000000051500000001000000020000000300000001020000020084000500000001101800\
     000004000102000000000005200000002202000000102400ff011f0001050000000000051500000001000000\
     0200000003000000e8030000001014008900120001010000000000050b00000000101400ff011f0001010000\
     000000051200000000101800a900120001020000000000052000000021020000";
