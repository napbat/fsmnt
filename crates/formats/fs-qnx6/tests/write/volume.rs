//! File data, free space and snapshots.

use fs_qnx6::io::ReadAt;
use fs_qnx6::{Qnx6Error, Qnx6Writer};
use fsmnt_testkit::qnx6::EmptyQnx6;
use fsmnt_testkit::{Random, SharedImage, checked_locks};

use crate::support::{LAYOUTS, NEW, SMALL, TIME, check, newest, pattern};

/// A copy of the image.
pub(crate) fn bytes(image: &SharedImage) -> Vec<u8> {
    let size = image.size().expect("size");
    let mut bytes = vec![0; usize::try_from(size).expect("a small image")];
    image.read_exact_at(0, &mut bytes).expect("read the image");
    bytes
}

fn open(image: &SharedImage) -> Qnx6Writer<SharedImage> {
    Qnx6Writer::new(image.clone(), checked_locks()).expect("open for writes")
}

#[test]
fn a_random_file_is_like_a_vector() {
    for (seed, layout) in (0..).zip(LAYOUTS) {
        let mut random = Random::new(seed);
        let image = SharedImage::new(layout.build());
        let volume = open(&image);
        let file = volume.create_file(b"file", &NEW).expect("create");
        let mut expected = Vec::new();
        let limit = layout.block_size as usize * 300;
        for round in (0..=u8::MAX).chain(0..150) {
            let offset = random.below(limit);
            match random.below(6) {
                0 => {
                    let size = offset.min(random.below(limit));
                    volume
                        .set_size(&file, size as u64, TIME)
                        .expect("set the size");
                    expected.resize(size, 0);
                }
                1 => volume.flush().expect("flush"),
                2 => {
                    let mut buffer = vec![1; random.below(limit)];
                    let count = volume
                        .read(&file, offset as u64, &mut buffer)
                        .expect("read");
                    let wanted = expected.get(offset..).unwrap_or_default();
                    let wanted = &wanted[..wanted.len().min(buffer.len())];
                    assert!(buffer[..count] == *wanted, "{layout:?} {round}");
                }
                _ => {
                    // Mostly short, and close to the end.
                    let offset = offset.min(expected.len() + random.below(2000));
                    let longest = [10, 2000, 40_000][random.below(3)];
                    let length = 1 + random.below(longest);
                    let data = pattern(round, length);
                    let count = volume
                        .write(&file, offset as u64, &data, TIME)
                        .expect("write");
                    assert_eq!(count, length);
                    expected.resize(expected.len().max(offset + length), 0);
                    expected[offset..offset + length].copy_from_slice(&data);
                }
            }
            assert_eq!(volume.size(&file).expect("size"), expected.len() as u64);
        }
        volume.flush().expect("flush");
        let found = check(&bytes(&image));
        assert!(found["/file"].as_ref() == Some(&expected), "{layout:?}");
    }
}

#[test]
fn old_data_does_not_appear_in_a_gap() {
    for layout in LAYOUTS {
        let image = SharedImage::new(layout.build());
        let volume = open(&image);
        let old = volume.create_file(b"old", &NEW).expect("create");
        let space = volume.free_blocks() as usize * layout.block_size as usize;
        volume
            .write(&old, 0, &vec![0xAA; space / 2], TIME)
            .expect("write");
        volume.remove_file(b"old", TIME).expect("remove");
        drop(old);
        volume.flush().expect("flush");
        let file = volume.create_file(b"file", &NEW).expect("create");
        volume.write(&file, 3, b"start", TIME).expect("write");
        volume.set_size(&file, 5, TIME).expect("cut");
        let end = space as u64 * 3 / 4;
        volume.write(&file, end, b"end", TIME).expect("write");
        volume.flush().expect("flush");
        let found = check(&bytes(&image));
        let content = found["/file"].as_ref().expect("a file");
        assert_eq!(content[..6], *b"\0\0\0st\0");
        let end = content.len() - 3;
        assert!(content[5..end].iter().all(|&byte| byte == 0));
        assert_eq!(content[end..], *b"end");
    }
}

#[test]
fn a_full_volume_keeps_what_fits() {
    for layout in LAYOUTS {
        let image = SharedImage::new(layout.build());
        let volume = open(&image);
        let free = volume.free_blocks();
        let space = free as usize * layout.block_size as usize;
        let data = pattern(3, space + 1);
        let big = volume.create_file(b"big", &NEW).expect("create");
        let result = volume.set_size(&big, data.len() as u64, TIME);
        assert!(matches!(result, Err(Qnx6Error::DiskFull)));
        assert_eq!(volume.free_blocks(), free);

        let count = volume.write(&big, 0, &data, TIME).expect("write what fits");
        // Some blocks of the last snapshot are still in use.
        assert!(
            count <= space && count + 20 * layout.block_size as usize > space,
            "{count} {space}"
        );
        while volume
            .write(&big, 0, &data, TIME)
            .is_ok_and(|again| again > count)
        {}
        let result = volume.create_directory(b"directory", &NEW);
        assert!(matches!(result, Err(Qnx6Error::DiskFull)), "{result:?}");
        volume.flush().expect("flush");
        let found = check(&bytes(&image));
        assert!(data.starts_with(found["/big"].as_ref().expect("a file")));

        // An overwrite, a move and a removal still work.
        for round in 0..50 {
            volume
                .write(&big, 1000 * round, b"here", TIME)
                .expect("overwrite");
        }
        volume
            .rename(b"big", b"a name with more than 27 bytes", false, TIME)
            .expect("rename");
        drop(big);
        volume
            .remove_file(b"a name with more than 27 bytes", TIME)
            .expect("remove");
        volume.flush().expect("flush");
        assert_eq!(check(&bytes(&image)).len(), 1);
        volume.flush().expect("flush");
        assert_eq!(volume.free_blocks(), free);
    }
}

#[test]
fn a_volume_without_free_inodes_is_an_error() {
    let image = SharedImage::new(SMALL.build());
    let volume = open(&image);
    let count = volume.free_inodes();
    for number in 0..count {
        volume
            .create_file(number.to_string().as_bytes(), &NEW)
            .expect("create");
    }
    assert_eq!(volume.free_inodes(), 0);
    assert!(matches!(
        volume.create_file(b"x", &NEW),
        Err(Qnx6Error::NoFreeInode)
    ));
    volume.remove_file(b"50", TIME).expect("remove");
    volume.create_file(b"x", &NEW).expect("create");
    volume.flush().expect("flush");
    assert_eq!(check(&bytes(&image)).len(), 1 + count as usize);
}

#[test]
fn a_handle_outlives_the_name() {
    let image = SharedImage::new(SMALL.build());
    let mut volume = open(&image);
    let free = volume.free_blocks();
    let file = volume.create_file(b"file", &NEW).expect("create");
    let second = volume.open(b"file").expect("open again");
    volume
        .write(&file, 0, &pattern(1, 50_000), TIME)
        .expect("write");
    assert_eq!(volume.size(&second).expect("size"), 50_000);
    volume.flush().expect("flush");
    volume.remove_file(b"file", TIME).expect("remove");
    let new = volume.create_file(b"file", &NEW).expect("create again");
    volume
        .write(&new, 0, &pattern(2, 3000), TIME)
        .expect("write");
    volume
        .write(&file, 49_000, &pattern(3, 2000), TIME)
        .expect("write");
    for _ in 0..3 {
        volume.flush().expect("flush");
        // The snapshot does not have the removed file.
        let found = check(&bytes(&image));
        assert_eq!(found["/file"], Some(pattern(2, 3000)));
        // Its blocks are not free, although the bitmap says so.
        let other = volume.create_file(b"other", &NEW).expect("create");
        volume
            .write(&other, 0, &vec![0xAA; 300_000], TIME)
            .expect("write");
        drop(other);
        volume.remove_file(b"other", TIME).expect("remove");
        let mut content = vec![0; 60_000];
        let count = volume.read(&second, 0, &mut content).expect("read");
        assert_eq!(count, 51_000);
        assert!(content[..49_000] == pattern(1, 50_000)[..49_000]);
        assert!(content[49_000..count] == pattern(3, 2000));
    }
    volume.set_size(&second, 10, TIME).expect("cut");
    drop((file, second, new));
    volume.remove_file(b"file", TIME).expect("remove");
    volume.finish().expect("finish");
    volume.create_file(b"x", &NEW).expect("create");
    volume.remove_file(b"x", TIME).expect("remove");
    volume.finish().expect("finish");
    assert_eq!(volume.free_blocks(), free);
    assert_eq!(check(&bytes(&image)).len(), 1);
}

#[test]
fn a_snapshot_changes_the_other_superblock() {
    let image = SharedImage::new(SMALL.build());
    let volume = open(&image);
    let end = bytes(&image).len() - 0x1000;
    volume.flush().expect("flush without a change");
    assert_eq!(newest(&bytes(&image)), (0x2000, 1));
    for (serial, place) in [(2, end), (3, 0x2000), (4, end)] {
        let before = bytes(&image);
        volume
            .create_file(format!("{serial}").as_bytes(), &NEW)
            .expect("create");
        assert_eq!(
            check(&bytes(&image)),
            check(&before),
            "not before the flush"
        );
        volume.flush().expect("flush");
        assert_eq!(newest(&bytes(&image)), (place, serial));
    }
    // The next writer goes on from there.
    drop(volume);
    let volume = open(&image);
    volume.remove_file(b"3", TIME).expect("remove");
    volume.flush().expect("flush");
    assert_eq!(newest(&bytes(&image)), (0x2000, 5));
    assert_eq!(check(&bytes(&image)).len(), 3);
}

#[test]
fn many_changes_make_a_snapshot() {
    let layout = EmptyQnx6 {
        blocks: 20_000,
        inodes: 2000,
        ..SMALL
    };
    let image = SharedImage::new(layout.build());
    let volume = open(&image);
    for number in 0..1100 {
        let path = format!("directory {number}");
        volume
            .create_directory(path.as_bytes(), &NEW)
            .expect("create");
    }
    assert_eq!(newest(&bytes(&image)).1, 2);
    let found = check(&bytes(&image)).len();
    assert!((900..1100).contains(&found), "{found}");
}

#[test]
fn a_file_has_a_limit() {
    let volume = open(&SharedImage::new(SMALL.build()));
    let file = volume.create_file(b"file", &NEW).expect("create");
    let result = volume.write(&file, u64::MAX, b"x", TIME);
    assert!(matches!(result, Err(Qnx6Error::FileTooLarge)));
    let result = volume.set_size(&file, 1 << 60, TIME);
    assert!(matches!(result, Err(Qnx6Error::FileTooLarge)));
    let result = volume.write(&file, 1 << 40, b"x", TIME);
    assert!(matches!(result, Err(Qnx6Error::DiskFull)));
    assert_eq!(volume.size(&file).expect("size"), 0);
}

#[test]
fn a_handle_of_another_volume_is_an_error() {
    let image = SharedImage::new(SMALL.build());
    let (first, second) = (open(&image), open(&image));
    let file = first.create_file(b"file", &NEW).expect("create");
    assert!(matches!(second.size(&file), Err(Qnx6Error::UnknownHandle)));
    let directory = first.open(b"/").expect("open");
    assert!(matches!(
        first.read(&directory, 0, &mut [0]),
        Err(Qnx6Error::NotAFile(1))
    ));
}
