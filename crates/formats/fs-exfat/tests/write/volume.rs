//! File data, the allocation and the marks of the volume.

use fs_exfat::{ExFat, ExFatError, ExFatWriter};
use fsmnt_testkit::{Cursor, checked_locks};

use crate::support::{
    FLAGS, LAYOUTS, MEDIUM, SMALL, TIME, check, entry, pattern, seal_boot_region,
};

#[test]
fn bytes_that_nobody_wrote_are_zeros() {
    for layout in LAYOUTS {
        let mut fs = Cursor::new(layout.build());
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        // Old data in the free clusters must not appear.
        let free = volume.free_clusters();
        let space = usize::try_from(free * layout.cluster_size()).expect("small");
        let old = volume.create_file(&mut fs, "old", TIME).expect("create");
        volume
            .write(&mut fs, &old, 0, &pattern(1, space), TIME)
            .expect("write");
        volume.remove_file(&mut fs, "old").expect("remove");
        drop(old);

        let file = volume.create_file(&mut fs, "file", TIME).expect("create");
        volume
            .write(&mut fs, &file, 0, &pattern(2, 6000), TIME)
            .expect("write");
        volume.set_size(&mut fs, &file, 5000, TIME).expect("cut");
        volume
            .set_size(&mut fs, &file, 20_000, TIME)
            .expect("extend");
        volume.flush(&mut fs).expect("flush");
        let stored = entry(&mut fs, "file");
        assert_eq!(stored.valid_data_length(), 5000, "the zeros need no writes");

        let mut expected = pattern(2, 5000);
        expected.resize(20_000, 0);
        let mut content = vec![1; 20_100];
        let count = volume
            .read(&mut fs, &file, 0, &mut content)
            .expect("read the file");
        assert!(content[..count] == expected, "{layout:?}");
        volume.flush(&mut fs).expect("flush");
        assert!(check(fs.get_ref()).files["/file"] == expected);

        // A write after the valid bytes stores the zeros before it.
        volume
            .write(&mut fs, &file, 9000, b"end", TIME)
            .expect("write");
        expected[9000..9003].copy_from_slice(b"end");
        volume.finish(&mut fs).expect("finish");
        volume.flush(&mut fs).expect("flush");
        assert_eq!(entry(&mut fs, "file").valid_data_length(), 9003);
        volume.flush(&mut fs).expect("flush");
        assert!(check(fs.get_ref()).files["/file"] == expected);
    }
}

#[test]
fn a_file_gets_a_chain_when_it_is_no_longer_contiguous() {
    for layout in LAYOUTS {
        let size = usize::try_from(layout.cluster_size()).expect("small");
        let mut fs = Cursor::new(layout.build());
        let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let free = volume.free_clusters();
        let one = volume.create_file(&mut fs, "one", TIME).expect("create");
        let two = volume.create_file(&mut fs, "two", TIME).expect("create");
        let data = pattern(1, 9 * size);
        volume
            .write(&mut fs, &one, 0, &data[..3 * size], TIME)
            .expect("write");
        volume.flush(&mut fs).expect("flush");
        assert!(entry(&mut fs, "one").no_fat_chain());
        volume
            .write(&mut fs, &two, 0, &pattern(2, 2 * size), TIME)
            .expect("write");
        for start in [3 * size, 6 * size] {
            let offset = u64::try_from(start).expect("small");
            volume
                .write(&mut fs, &one, offset, &data[start..start + 3 * size], TIME)
                .expect("append");
        }
        volume.flush(&mut fs).expect("flush");
        assert!(!entry(&mut fs, "one").no_fat_chain());
        volume.flush(&mut fs).expect("flush");
        assert!(entry(&mut fs, "two").no_fat_chain());
        volume.flush(&mut fs).expect("flush");
        let found = check(fs.get_ref());
        assert!(found.files["/one"] == data);
        assert_eq!(found.lost, 0);

        let keep = u64::try_from(4 * size).expect("small");
        volume.set_size(&mut fs, &one, keep, TIME).expect("cut");
        volume.flush(&mut fs).expect("flush");
        assert!(check(fs.get_ref()).files["/one"] == data[..4 * size]);
        volume.set_size(&mut fs, &one, 0, TIME).expect("cut");
        volume.flush(&mut fs).expect("flush");
        assert_eq!(entry(&mut fs, "one").first_cluster(), 0);
        volume.remove_file(&mut fs, "two").expect("remove");
        drop(two);
        assert_eq!(volume.free_clusters(), free);
    }
}

#[test]
fn a_full_volume_keeps_what_fits() {
    for layout in LAYOUTS {
        let mut fs = Cursor::new(layout.build());
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let free = volume.free_clusters();
        let space = usize::try_from(free * layout.cluster_size()).expect("small");
        let data = pattern(3, space + 1);

        let big = volume.create_file(&mut fs, "big", TIME).expect("create");
        let result = volume.set_size(&mut fs, &big, data.len() as u64, TIME);
        assert!(matches!(result, Err(ExFatError::DiskFull)));
        let result = volume.set_size(&mut fs, &big, u64::MAX, TIME);
        assert!(matches!(result, Err(ExFatError::DiskFull)));
        assert_eq!(volume.free_clusters(), free);

        let count = volume
            .write(&mut fs, &big, 0, &data, TIME)
            .expect("write what fits");
        assert_eq!(count, space);
        let other = volume.create_file(&mut fs, "other", TIME).expect("create");
        let result = volume.write(&mut fs, &other, 0, b"x", TIME);
        assert!(matches!(result, Err(ExFatError::DiskFull)));
        let result = volume.create_directory(&mut fs, "directory", TIME);
        assert!(matches!(result, Err(ExFatError::DiskFull)));
        // An overwrite needs no cluster.
        volume
            .write(&mut fs, &big, 10, b"here", TIME)
            .expect("overwrite");
        let result = volume.write(&mut fs, &big, u64::MAX, b"x", TIME);
        assert!(matches!(result, Err(ExFatError::FileTooLarge)));

        volume.finish(&mut fs).expect("finish");
        assert_eq!(fs.get_ref()[112], 100, "percent in use");
        volume.flush(&mut fs).expect("flush");
        let found = check(fs.get_ref());
        assert_eq!(found.lost, 0);
        assert_eq!(found.files["/big"].len(), space);
        assert_eq!(found.files["/other"], b"");
    }
}

#[test]
fn a_handle_outlives_the_name() {
    let mut fs = Cursor::new(SMALL.build());
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let free = volume.free_clusters();
    let file = volume.create_file(&mut fs, "file", TIME).expect("create");
    volume
        .create_directory(&mut fs, "sub", TIME)
        .expect("create");
    let directory = volume.open(&mut fs, "sub").expect("open a directory");
    let second = volume.open(&mut fs, "FILE").expect("open again");
    volume
        .write(&mut fs, &file, 0, &pattern(1, 1500), TIME)
        .expect("write");
    assert_eq!(volume.size(&second).expect("size"), 1500);

    let name = format!("sub/a long {}name", "new ".repeat(50));
    volume
        .rename(&mut fs, "file", &name, false)
        .expect("rename");
    volume
        .write(&mut fs, &second, 1500, b"more", TIME)
        .expect("write after the move");
    volume.flush(&mut fs).expect("flush");
    assert_eq!(check(fs.get_ref()).files[&format!("/{name}")].len(), 1504);

    volume.remove_file(&mut fs, &name).expect("remove");
    let new = volume
        .create_file(&mut fs, &name, TIME)
        .expect("create with the same name");
    volume
        .write(&mut fs, &new, 0, &pattern(2, 3000), TIME)
        .expect("write the new file");
    volume
        .write(&mut fs, &file, 2000, b"hidden", TIME)
        .expect("write the removed file");
    let mut content = vec![0; 3000];
    let count = volume
        .read(&mut fs, &second, 0, &mut content)
        .expect("read the removed file");
    assert_eq!(count, 2006);
    assert_eq!(content[..1500], pattern(1, 1500));

    // The directory grew while its handle was open.
    volume
        .create_file(&mut fs, &name.replace("name", "other"), TIME)
        .expect("create");
    let count = volume.list(&mut fs, &directory, |mut entries, fs| {
        let mut count = 0;
        while let Some(item) = entries.next(fs) {
            item.expect("read an entry set");
            count += 1;
        }
        count
    });
    assert_eq!(count.expect("list"), 2);

    drop((file, second, new));
    volume.flush(&mut fs).expect("flush");
    let found = check(fs.get_ref());
    assert_eq!(found.files[&format!("/{name}")], pattern(2, 3000));
    assert_eq!(found.lost, 4);
    volume.remove_file(&mut fs, &name).expect("remove");
    volume
        .remove_file(&mut fs, &name.replace("name", "other"))
        .expect("remove");
    volume.remove_directory(&mut fs, "sub").expect("remove");
    // The handle of the directory still holds its clusters.
    assert!(volume.free_clusters() < free);
    drop(directory);
    assert_eq!(volume.free_clusters(), free);
}

#[test]
fn the_marks_follow_the_changes() {
    let clean = MEDIUM.build();
    let mut fs = Cursor::new(clean.clone());
    let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    volume.finish(&mut fs).expect("finish");
    assert!(*fs.get_ref() == clean, "no change, no write");

    let file = volume.create_file(&mut fs, "file", TIME).expect("create");
    volume
        .write(&mut fs, &file, 0, &pattern(1, 400_000), TIME)
        .expect("write");
    assert_eq!(fs.get_ref()[FLAGS], 2);
    let again = ExFatWriter::new(&mut fs, checked_locks()).expect("open the dirty volume");
    assert!(again.was_dirty());

    volume.finish(&mut fs).expect("finish");
    assert_eq!(fs.get_ref()[FLAGS], 0);
    let free = volume.free_clusters();
    let percent = (MEDIUM.clusters - free) * 100 / MEDIUM.clusters;
    assert_eq!(u32::from(fs.get_ref()[112]), percent);
    let again = ExFatWriter::new(&mut fs, checked_locks()).expect("open the clean volume");
    assert!(!again.was_dirty());
}

#[test]
fn a_dirty_volume_stays_dirty() {
    let mut image = MEDIUM.build();
    image[FLAGS] = 0b1010;
    let mut fs = Cursor::new(image);
    let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    assert!(volume.was_dirty());
    volume.create_file(&mut fs, "file", TIME).expect("create");
    volume.finish(&mut fs).expect("finish");
    // Bit 3 must be 0 after the first change.
    assert_eq!(fs.get_ref()[FLAGS], 0b0010);
}

#[test]
fn a_layout_that_is_not_safe_is_not_writable() {
    type Damage = fn(&mut Vec<u8>);
    let damages: [Damage; 7] = [
        // TexFAT.
        |image| image[0x6E] = 2,
        // The FAT is too short, and then it lies in the clusters.
        |image| image[0x54] = 1,
        |image| image[0x54] = 200,
        |image| image[0x50] = 1,
        |image| image[0x5C..0x60].fill(0),
        |image| image.truncate(image.len() - 1),
        // The bitmap says that its own cluster is free.
        |image| {
            let heap = usize::try_from(MEDIUM.heap_offset()).expect("small");
            image[heap] &= !1;
        },
    ];
    for (index, damage) in damages.into_iter().enumerate() {
        let mut image = MEDIUM.build();
        damage(&mut image);
        seal_boot_region(&mut image, 512);
        let result = ExFatWriter::new(&mut Cursor::new(image), checked_locks());
        assert!(
            matches!(
                result,
                Err(ExFatError::NotWritable { .. } | ExFatError::InvalidCluster { cluster: 2 })
            ),
            "{index}: {result:?}"
        );
    }
    // The checksum of the boot region is wrong.
    let mut image = MEDIUM.build();
    image[0x64] ^= 1;
    let result = ExFatWriter::new(&mut Cursor::new(image), checked_locks());
    assert!(matches!(result, Err(ExFatError::NotWritable { .. })));
}

#[test]
fn a_damaged_chain_is_an_error_and_changes_nothing() {
    for link in [0_u32, 2, 0xFFFF_FFF7, 0xFFFF_FFFF, 5000, 390] {
        let mut fs = Cursor::new(MEDIUM.build());
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let file = volume.create_file(&mut fs, "file", TIME).expect("create");
        let other = volume.create_file(&mut fs, "other", TIME).expect("create");
        for index in 0..5 {
            for file in [&file, &other] {
                volume
                    .write(&mut fs, file, index * 2048, &pattern(1, 2048), TIME)
                    .expect("write");
            }
        }
        volume.finish(&mut fs).expect("finish");

        // Damage the link of the second cluster. 2 is the bitmap, whose chain
        // is too short, and 390 is a free cluster.
        volume.flush(&mut fs).expect("flush");
        let second = entry(&mut fs, "file").first_cluster() + 2;
        let place = usize::try_from(MEDIUM.fat_offset() + second * 4).expect("small");
        let mut image = fs.into_inner();
        image[place..place + 4].copy_from_slice(&link.to_le_bytes());
        let mut fs = Cursor::new(image.clone());
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        assert!(volume.remove_file(&mut fs, "file").is_err(), "{link}");
        let file = volume.open(&mut fs, "file").expect("open");
        for size in [0, 100, 50_000] {
            let result = volume.set_size(&mut fs, &file, size, TIME);
            assert!(result.is_err(), "{link}");
        }
        assert!(volume.write(&mut fs, &file, 0, b"x", TIME).is_err());
        volume.finish(&mut fs).expect("finish");
        assert!(*fs.get_ref() == image, "{link}");
    }
}

/// Two files that grow in turns do not take turns with the clusters.
#[test]
fn files_that_grow_together_stay_in_a_few_pieces() {
    let mut fs = Cursor::new(SMALL.build());
    let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let paths = ["one", "two"];
    let files = paths.map(|path| volume.create_file(&mut fs, path, TIME).expect("create"));
    let size = 1024;
    for index in 0..80 {
        for (file, seed) in files.iter().zip(1..) {
            let data = pattern(seed, size);
            let offset = index * size as u64;
            volume
                .write(&mut fs, file, offset, &data, TIME)
                .expect("write");
        }
    }
    drop(files);
    // What nobody used is free for the next file.
    let free = volume.free_clusters();
    volume.finish(&mut fs).expect("finish");
    assert_eq!(volume.free_clusters(), free);
    assert_eq!(check(fs.get_ref()).lost, 0);
    for path in paths {
        let set = entry(&mut fs, path);
        let exfat = ExFat::new(&mut fs).expect("open the volume");
        let mut cluster = set.first_cluster();
        let mut pieces = 1;
        if !set.no_fat_chain() {
            while let Some(next) = exfat.next_cluster(&mut fs, cluster).expect("the next one") {
                pieces += u32::from(next != cluster + 1);
                cluster = next;
            }
        }
        assert!(pieces <= 10, "{path} has {pieces} pieces");
    }
}
