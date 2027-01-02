//! Containers that the writer must refuse, and damaged ones.

use fs_apfs::checksum::{fletcher64, verify_block};
use fs_apfs::{ApfsError, ApfsNewKind, ApfsWriter, Result};
use fsmnt_testkit::{Random, SharedImage, checked_locks};

use crate::check::{check, contents};
use crate::support::{FILLED, NEW, SMALL, TIME, bytes, empty, pattern};

const BLOCK: usize = 4096;

fn open(image: Vec<u8>, accepts_unclosed: bool) -> Result<ApfsWriter<SharedImage>> {
    ApfsWriter::new(
        SharedImage::new(image),
        0,
        accepts_unclosed,
        checked_locks(),
    )
}

fn seal(block: &mut [u8]) {
    let sum = fletcher64(&block[8..]);
    block[..8].copy_from_slice(&sum.to_le_bytes());
}

/// Changes all blocks that start with `magic` at byte 32.
fn with_blocks(magic: [u8; 4], change: impl Fn(&mut [u8])) -> Vec<u8> {
    let mut image = empty(SMALL);
    let mut count = 0;
    for block in image.chunks_mut(BLOCK) {
        if block[32..36] == magic && verify_block(block) {
            change(block);
            seal(block);
            count += 1;
        }
    }
    assert!(count > 0);
    image
}

#[test]
fn an_unknown_container_is_not_writable() {
    type Change = fn(&mut [u8]);
    let changes: [(&[u8; 4], Change); 10] = [
        (b"NXSB", |block| block[48] |= 4),    // an unknown feature
        (b"NXSB", |block| block[57] |= 1),    // the same, read-only compatible
        (b"NXSB", |block| block[65] |= 1),    // Fusion
        (b"NXSB", |block| block[66] |= 1),    // an unknown incompatible feature
        (b"APSB", |block| block[42] |= 1),    // an unknown feature
        (b"APSB", |block| block[48] |= 4),    // the same, read-only compatible
        (b"APSB", |block| block[56] |= 0x20), // sealed
        (b"APSB", |block| block[57] |= 1),    // an unknown incompatible feature
        (b"APSB", |block| block[264] &= !1),  // encrypted
        (b"APSB", |block| block[160] = 9),    // a snapshot to return to
    ];
    for (index, (magic, change)) in changes.into_iter().enumerate() {
        let result = open(with_blocks(*magic, change), true);
        assert!(
            matches!(result, Err(ApfsError::Unsupported(_))),
            "{index}: {result:?}"
        );
    }
    let result = ApfsWriter::new(SharedImage::new(empty(SMALL)), 1, false, checked_locks());
    assert!(matches!(result, Err(ApfsError::NotFound { .. })));
}

#[test]
fn a_container_that_was_not_closed_needs_an_option() {
    let volume = open(empty(SMALL), false).expect("open");
    volume.create_file("file", &NEW).expect("create");
    volume.flush().expect("flush");
    let image = bytes(volume.source());
    let result = open(image.clone(), false);
    assert!(matches!(result, Err(ApfsError::NotClosed)), "{result:?}");

    // An open without a change closes it too.
    let mut volume = open(image.clone(), true).expect("open");
    volume.finish().expect("finish");
    open(bytes(volume.source()), false).expect("a closed container");

    let mut volume = open(image, true).expect("open");
    volume.create_file("more", &NEW).expect("create");
    volume.finish().expect("finish");
    let image = bytes(volume.source());
    assert_eq!(check(&image).len(), 2);
    open(image, false).expect("a closed container");
}

#[test]
fn a_damaged_container_gives_errors_and_no_panic() {
    let mut random = Random::new(5);
    for name in [FILLED[1], FILLED[2]] {
        let clean = empty(name);
        // The blocks with numbers: no content of files.
        let blocks: Vec<_> = (1..clean.len() / BLOCK)
            .map(|block| block * BLOCK)
            .filter(|&start| verify_block(&clean[start..start + BLOCK]))
            .collect();
        for _ in 0..400 {
            let mut image = clean.clone();
            for _ in 0..3 {
                let start = blocks[random.below(blocks.len())];
                let block = &mut image[start..start + BLOCK];
                // The head of a block has the most numbers.
                let limit = [100, 1200, BLOCK][random.below(3)];
                let place = 8 + random.below(limit - 8);
                block[place] = [0, 1, 2, 3, 0x10, 0x7F, 0xFE, 0xFF][random.below(8)];
                seal(block);
            }
            let Ok(mut volume) = open(image, true) else {
                continue;
            };
            // Each result can be an error, because the container is damaged.
            let _ = volume.visit_directory("names", |_, _| Ok(()));
            let _ = volume.rename("adopt", "names", true, TIME);
            let _ = volume.rename("adopt", "other", false, TIME);
            let _ = volume.create_file("other/new", &NEW);
            let _ = volume.create("names/new", ApfsNewKind::Directory, &NEW);
            for path in ["other/clone", "other/holes", "text"] {
                if let Ok(file) = volume.open(path) {
                    let _ = volume.write(&file, 5000, &pattern(1, 9000), TIME);
                    let _ = volume.read(&file, 0, &mut [0; 9000]);
                    let _ = volume.set_size(&file, 700, TIME);
                }
                let _ = volume.attributes(path);
                let _ = volume.create_link(path, "names/link", TIME);
                let _ = volume.remove_file(path, TIME);
            }
            let _ = volume.flush();
            let _ = volume.finish();
        }
        assert!(!contents(&clean).is_empty());
    }
}
