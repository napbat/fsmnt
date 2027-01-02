//! Volumes that the writer must refuse, and damaged ones.

use fs_qnx6::{Qnx6Error, Qnx6Writer, SuperblockCopy};
use fsmnt_testkit::qnx6::{FixtureByteOrder, image, refresh_superblock_checksum};
use fsmnt_testkit::{Random, SharedImage, checked_locks};

use crate::support::{LAYOUTS, NEW, SMALL, TIME, check, newest, pattern};
use crate::volume::bytes;

fn open(image: Vec<u8>) -> Result<Qnx6Writer<SharedImage>, Qnx6Error> {
    Qnx6Writer::new(SharedImage::new(image), checked_locks())
}

/// Changes both superblocks in the same way.
fn with_superblocks(change: impl Fn(&mut [u8])) -> Vec<u8> {
    let mut image = SMALL.build();
    for offset in [0x2000, image.len() - 0x1000] {
        change(&mut image[offset..offset + 512]);
        refresh_superblock_checksum(&mut image, offset, FixtureByteOrder::Little);
    }
    image
}

#[test]
fn an_unknown_volume_is_not_writable() {
    type Change = fn(&mut [u8]);
    let changes: [Change; 9] = [
        |block| block[28] = 3,   // the version
        |block| block[25] = 3,   // a flag of QNX for read-only volumes
        |block| block[26] = 1,   // a flag for volumes that QNX must not open
        |block| block[24] = 2,   // an unknown flag
        |block| block[30] = 101, // the reserve
        |block| block[68] = 65,  // the allocation groups
        |block| block[312] = 1,  // the fourth tree
        |block| block[500] = 1,  // the part without a meaning
        |block| block[80] ^= 4,  // a pointer of the inode table
    ];
    for (index, change) in changes.into_iter().enumerate() {
        let result = open(with_superblocks(change));
        assert!(
            matches!(
                result,
                Err(Qnx6Error::NotWritable { .. } | Qnx6Error::RootNotDirectory)
            ),
            "{index}: {result:?}"
        );
    }
    // The flag of a mount is no reason.
    let image = with_superblocks(|block| block[24] = 1);
    let volume = open(image).expect("open");
    volume.create_file(b"file", &NEW).expect("create");
    volume.flush().expect("flush");
    let image = bytes(volume.source());
    assert_eq!(image[newest(&image).0 + 24], 0);

    // This one has no bitmap.
    let result = open(image_without_bitmap());
    assert!(matches!(result, Err(Qnx6Error::NotWritable { .. })));
    // The second superblock is not at the end.
    let mut image = SMALL.build();
    image.resize(image.len() + 4096, 0);
    assert!(matches!(open(image), Err(Qnx6Error::NotWritable { .. })));
}

fn image_without_bitmap() -> Vec<u8> {
    image(FixtureByteOrder::Little, 1, 2)
}

#[test]
fn a_damaged_superblock_needs_a_repair() {
    for layout in LAYOUTS {
        let volume = open(layout.build()).expect("open");
        volume.create_file(b"file", &NEW).expect("create");
        volume.flush().expect("flush");
        let clean = bytes(volume.source());
        let end = clean.len() - 0x1000;
        for (place, copy, count) in [
            (0x2000, SuperblockCopy::Primary, 2),
            // The newest snapshot is lost.
            (end, SuperblockCopy::Secondary, 1),
        ] {
            let mut image = clean.clone();
            image[place + 100] ^= 1;
            let image = SharedImage::new(image);
            let result = Qnx6Writer::new(image.clone(), checked_locks());
            assert!(matches!(result, Err(Qnx6Error::DamagedSuperblock(found)) if found == copy));
            for expected in [Some(copy), None] {
                let repaired = Qnx6Writer::repair_superblock(&image).expect("repair");
                assert_eq!(repaired, expected);
            }
            let volume = Qnx6Writer::new(image.clone(), checked_locks()).expect("open");
            volume.create_file(b"new", &NEW).expect("create");
            volume.flush().expect("flush");
            assert_eq!(check(&bytes(&image)).len(), count + 1);
        }
        let mut image = clean.clone();
        image[0x2000] ^= 1;
        image[end] ^= 1;
        assert!(matches!(
            open(image.clone()),
            Err(Qnx6Error::NoValidSuperblock)
        ));
        let result = Qnx6Writer::repair_superblock(&SharedImage::new(image));
        assert!(matches!(result, Err(Qnx6Error::NoValidSuperblock)));
    }
}

#[test]
fn a_block_that_the_bitmap_has_as_free_is_an_error() {
    let volume = open(SMALL.build()).expect("open");
    let file = volume.create_file(b"file", &NEW).expect("create");
    volume
        .write(&file, 0, &pattern(1, 3000), TIME)
        .expect("write");
    volume.flush().expect("flush");
    let mut image = bytes(volume.source());
    let reader = fs_qnx6::Qnx6::new(image.clone()).expect("open");
    let inode = reader.resolve_path(b"file").expect("find");
    assert_eq!(inode.size(), 3000);
    // Find the block of the file through its content.
    let place = image
        .windows(512)
        .position(|bytes| *bytes == pattern(1, 3000)[..512]);
    let block = (place.expect("the first block") - 0x3000) / 512;
    let (superblock, _) = newest(&image);
    let bitmap: [u8; 4] = image[superblock + 160..superblock + 164]
        .try_into()
        .expect("4 bytes");
    let bitmap = 0x3000 + u32::from_le_bytes(bitmap) as usize * 512;
    image[bitmap + block / 8] &= !(1 << (block % 8));
    let volume = open(image).expect("open");
    let result = volume.remove_file(b"file", TIME);
    assert!(
        matches!(result, Err(Qnx6Error::DamagedBitmap(_))),
        "{result:?}"
    );
    assert!(volume.open(b"file").is_ok(), "nothing changed");
}

#[test]
fn a_damaged_volume_gives_errors_and_no_panic() {
    let mut random = Random::new(5);
    for layout in LAYOUTS {
        let volume = open(layout.build()).expect("open");
        volume.create_directory(b"d", &NEW).expect("create");
        for path in [&b"d/f"[..], b"g", b"d/a name with more than 27 bytes"] {
            let file = volume.create_file(path, &NEW).expect("create");
            let length = layout.block_size as usize * 20;
            volume
                .write(&file, 0, &pattern(0, length), TIME)
                .expect("write");
        }
        volume.flush().expect("flush");
        let clean = bytes(volume.source());
        // The blocks with numbers: no content of files.
        let size = layout.block_size as usize;
        let blocks: Vec<_> = (0..layout.blocks as usize)
            .map(|block| 0x3000 + block * size)
            .filter(|&start| clean[start..start + size].iter().any(|&byte| byte != 0))
            .filter(|&start| clean[start..start + 8] != pattern(0, 300)[start % 251..][..8])
            .collect();
        for _ in 0..300 {
            let mut image = clean.clone();
            for _ in 0..8 {
                let place = blocks[random.below(blocks.len())] + random.below(size);
                image[place] = [0, 1, 2, 3, 0x10, 0x7F, 0xFE, 0xFF][random.below(8)];
            }
            let Ok(volume) = open(image) else {
                continue;
            };
            // Each result can be an error, because the volume is damaged.
            let _ = volume.read_directory(b"d");
            let _ = volume.rename(b"d", b"g", true, TIME);
            let _ = volume.rename(b"d", b"e", false, TIME);
            let _ = volume.create_file(b"e/a new name with more than 27 bytes", &NEW);
            if let Ok(file) = volume.open(b"g") {
                let _ = volume.write(&file, 5000, &pattern(1, 9000), TIME);
                let _ = volume.read(&file, 0, &mut [0; 9000]);
                let _ = volume.set_size(&file, 700, TIME);
            }
            let _ = volume.remove_file(b"d/f", TIME);
            let _ = volume.remove_file(b"d/a name with more than 27 bytes", TIME);
            volume.flush().expect("the source works");
        }
    }
}
