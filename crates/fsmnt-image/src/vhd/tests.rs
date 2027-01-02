//! Unit tests for VHD layers in memory, without a file.

use alloc::vec;
use alloc::vec::Vec;
use std::sync::{Arc, Mutex};
use std::thread;

use fsmnt_parser_core::io::{self, ReadAt, WriteAt};

use super::format::{checksum, decode_utf16};
use super::*;
use crate::util::put;
use crate::{ImageReader, ParentPathKind, VirtualDisk};

const SECTOR: usize = 512;
const BLOCK: usize = 4096;
/// The disk of the sparse images: two blocks.
const DISK: usize = 2 * BLOCK;
const PARENT_ID: [u8; 16] = [7; 16];

/// Bytes that grow with a write.
#[derive(Clone)]
struct Memory(Arc<Mutex<Vec<u8>>>);

impl Memory {
    fn new(bytes: Vec<u8>) -> Self {
        Self(Arc::new(Mutex::new(bytes)))
    }

    fn bytes(&self) -> Vec<u8> {
        self.0.lock().expect("memory").clone()
    }
}

impl ReadAt for Memory {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.0.lock().expect("memory").read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.0.lock().expect("memory").size()
    }
}

impl WriteAt for Memory {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        let mut bytes = self.0.lock().expect("memory");
        let start = usize::try_from(offset).expect("offset");
        let end = start + data.len();
        if bytes.len() < end {
            bytes.resize(end, 0);
        }
        bytes[start..end].copy_from_slice(data);
        Ok(data.len())
    }

    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
}

fn identity(unique_id: [u8; 16]) -> VhdIdentity {
    VhdIdentity {
        created: 0,
        unique_id,
    }
}

fn fixed(media: &[u8]) -> Vec<u8> {
    let target = Memory::new(media.to_vec());
    VhdLayer::create_fixed(
        target.clone(),
        fsmnt_testkit::checked_locks(),
        to_u64(media.len()),
        identity(PARENT_ID),
    )
    .expect("make a VHD");
    target.bytes()
}

fn finish(bytes: &mut [u8], offset: usize) {
    let sum = checksum(bytes, offset);
    put(bytes, offset, &sum.to_be_bytes());
}

/// A differencing disk that holds only the sectors 1 and 2 of its first block.
/// The bytes of both are 0xAA.
fn differencing() -> Vec<u8> {
    let length = to_u64(DISK);
    let footer = footer::new_footer(
        length,
        identity([8; 16]),
        DiskType::Differencing,
        to_u64(SECTOR),
    )
    .expect("footer");

    let mut header = [0; 1024];
    put(&mut header, 0, b"cxsparse");
    put(&mut header, 8, &u64::MAX.to_be_bytes());
    put(&mut header, 16, &to_u64(3 * SECTOR).to_be_bytes());
    put(&mut header, 24, &0x0001_0000_u32.to_be_bytes());
    put(&mut header, 28, &2_u32.to_be_bytes());
    put(&mut header, 32, &4096_u32.to_be_bytes());
    put(&mut header, 40, &PARENT_ID);
    for (index, unit) in "base.vhd".encode_utf16().enumerate() {
        put(&mut header, 64 + 2 * index, &unit.to_be_bytes());
    }
    finish(&mut header, 36);

    // Footer copy, header, table, bitmap, data and footer.
    let mut image = vec![0; 5 * SECTOR + BLOCK + SECTOR];
    put(&mut image, 0, &footer);
    put(&mut image, SECTOR, &header);
    put(&mut image, 3 * SECTOR, &4_u32.to_be_bytes());
    put(&mut image, 3 * SECTOR + 4, &u32::MAX.to_be_bytes());
    image[4 * SECTOR] = 0b0110_0000;
    image[6 * SECTOR..8 * SECTOR].fill(0xaa);
    put(&mut image, 5 * SECTOR + BLOCK, &footer);
    image
}

fn media(length: usize) -> Vec<u8> {
    (0..length)
        .map(|index| (index % 251).to_le_bytes()[0])
        .collect()
}

#[test]
fn a_fixed_disk_reads_and_writes_inside_its_length() {
    let media = media(DISK);
    let file = Memory::new(fixed(&media));
    let layer =
        VhdLayer::open_for_changes(file.clone(), fsmnt_testkit::checked_locks()).expect("open");
    let image = VirtualDisk::new(layer).expect("a whole disk");
    let result = image.write_all_at(to_u64(DISK) - 2, b"end");
    assert!(result.is_err(), "the footer stays");

    let reader = ImageReader::from_reader(file).expect("open again");
    assert_eq!(reader.format(), ImageFormat::Vhd);
    assert_eq!(reader.len(), to_u64(DISK));
    let mut read = vec![0; DISK];
    reader.read_exact_at(0, &mut read).expect("read");
    assert_eq!(read[..DISK - 2], media[..DISK - 2]);
    assert_eq!(read[DISK - 2..], *b"en");
}

#[test]
fn a_differencing_disk_takes_the_other_sectors_from_its_parent() {
    let parent = media(DISK);
    let child = || VhdLayer::open(differencing()).expect("child");
    let paths = child();
    let [path] = paths.parent_paths().expect("it needs a parent") else {
        panic!("one path");
    };
    assert_eq!(
        (path.kind, path.value.as_str()),
        (ParentPathKind::Relative, "base.vhd")
    );

    let base = VhdLayer::open(fixed(&parent)).expect("base");
    let base = VirtualDisk::new(base).expect("a whole disk");
    let disk = VirtualDisk::with_parent(child(), base).expect("chain");
    let mut expected = parent;
    expected[SECTOR..3 * SECTOR].fill(0xaa);
    let mut read = vec![0; DISK];
    disk.read_exact_at(0, &mut read).expect("read");
    assert!(read == expected);
    // Ranges that start and end inside a sector, from many threads.
    thread::scope(|scope| {
        for start in (0..DISK - 1_000).step_by(700) {
            let (disk, expected) = (&disk, &expected);
            scope.spawn(move || {
                let mut read = [0; 1_000];
                disk.read_exact_at(to_u64(start), &mut read).expect("read");
                assert!(read == expected[start..start + 1_000], "{start}");
            });
        }
    });
}

#[test]
fn a_missing_or_a_wrong_parent_is_an_error() {
    let image = ImageReader::from_reader(differencing());
    assert!(
        matches!(image, Err(ImageError::ParentRequired)),
        "{image:?}"
    );

    let child = VhdLayer::open(differencing()).expect("child");
    let short = VhdLayer::open(fixed(&media(BLOCK))).expect("short disk");
    let short = VirtualDisk::new(short).expect("a whole disk");
    let disk = VirtualDisk::with_parent(child, short);
    assert!(matches!(disk, Err(ImageError::ParentMismatch)), "{disk:?}");
}

#[test]
fn a_damaged_footer_is_an_error() {
    let mut image = fixed(&media(DISK));
    image[DISK + 100] ^= 1;
    let error = VhdLayer::open(image).expect_err("the checksum is wrong");
    assert!(
        matches!(
            error,
            ImageError::Vhd(VhdError::InvalidChecksum {
                structure: "footer"
            })
        ),
        "{error:?}"
    );
}

#[test]
fn a_block_outside_of_the_file_is_an_error() {
    let mut image = differencing();
    put(&mut image, 3 * SECTOR + 4, &0xffff_fffe_u32.to_be_bytes());
    let error = VhdLayer::open(image).expect_err("no such block");
    assert!(
        matches!(error, ImageError::Vhd(VhdError::OutOfBounds)),
        "{error:?}"
    );
}

#[test]
fn a_parent_path_has_two_byte_orders() {
    let little: Vec<u8> = "a.vhd".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let big: Vec<u8> = "a.vhd".encode_utf16().flat_map(u16::to_be_bytes).collect();
    let little = decode_utf16(&little, u16::from_le_bytes).expect("little-endian");
    let big = decode_utf16(&big, u16::from_be_bytes).expect("big-endian");
    assert_eq!((little.as_str(), big.as_str()), ("a.vhd", "a.vhd"));
}

#[cfg(feature = "std")]
#[test]
fn the_parent_file_is_found_by_its_name() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let write = |name: &str, bytes: &[u8]| {
        let path = directory.path().join(name);
        std::fs::write(&path, bytes).expect("write an image");
        path
    };
    let child = write("child.vhd", &differencing());
    let error = ImageReader::open(&child).expect_err("no parent is there");
    let ImageError::ParentNotFound(search) = error.reason() else {
        panic!("{error:?}");
    };
    assert!(matches!(search.tried()[0].reason(), ImageError::Io(_)));

    // The child names itself.
    let base = write("base.vhd", &differencing());
    let error = ImageReader::open(&base).expect_err("a cycle");
    let ImageError::ParentNotFound(search) = error.reason() else {
        panic!("{error:?}");
    };
    assert!(
        matches!(search.tried()[0].reason(), ImageError::ParentCycle(_)),
        "{search:?}"
    );

    write("base.vhd", &fixed(&media(DISK)));
    let disk = ImageReader::open(&child).expect("the chain");
    let mut sectors = [0; 2 * SECTOR];
    disk.read_exact_at(0, &mut sectors).expect("read");
    assert!(sectors[..SECTOR] == media(SECTOR) && sectors[SECTOR..] == [0xaa; SECTOR]);
}
