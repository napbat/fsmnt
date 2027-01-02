//! File data, the allocation and the marks of the volume.

use fs_fat::{Fat, FatError, FatType, FatWriter};
use fsmnt_testkit::fat::EmptyFat;
use fsmnt_testkit::{Cursor, checked_locks};

use crate::support::{FAT12, FAT16, FAT32, TIME, check, pattern};

#[test]
fn a_write_beyond_the_end_leaves_zeros() {
    for layout in [FAT12, FAT16, FAT32] {
        let mut fs = Cursor::new(layout.build());
        let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        // Old data in the free clusters must not appear.
        let old = volume.create_file(&mut fs, "old", TIME).expect("create");
        volume
            .write(&mut fs, &old, 0, &pattern(1, 20_000), TIME)
            .expect("write");
        volume.remove_file(&mut fs, "old").expect("remove");
        drop(old);

        let file = volume.create_file(&mut fs, "file", TIME).expect("create");
        volume
            .write(&mut fs, &file, 5000, b"end", TIME)
            .expect("write");
        volume.set_size(&mut fs, &file, 5001, TIME).expect("cut");
        volume.set_size(&mut fs, &file, 9000, TIME).expect("extend");
        let mut expected = vec![0; 9000];
        expected[5000] = b'e';
        let mut content = vec![1; 9100];
        let count = volume
            .read(&mut fs, &file, 0, &mut content)
            .expect("read the file");
        assert_eq!(count, 9000);
        content.truncate(count);
        assert!(content == expected, "{layout:?}");
        volume.finish(&mut fs).expect("finish");
        volume.flush(&mut fs).expect("flush");
        assert!(check(fs.get_ref()).files["/file"] == expected);
    }
}

#[test]
fn a_full_volume_keeps_what_fits() {
    for layout in [FAT12, FAT16, FAT32] {
        let mut fs = Cursor::new(layout.build());
        let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let free = volume.free_clusters();
        let space = usize::try_from(free * volume.fat().cluster_size()).expect("small");
        let data = pattern(3, space + 1);

        let big = volume.create_file(&mut fs, "BIG", TIME).expect("create");
        let result = volume.set_size(&mut fs, &big, data.len() as u64, TIME);
        assert!(matches!(result, Err(FatError::DiskFull)));
        assert_eq!(volume.free_clusters(), free);

        let count = volume
            .write(&mut fs, &big, 0, &data, TIME)
            .expect("write what fits");
        assert_eq!(count, space);
        let other = volume.create_file(&mut fs, "OTHER", TIME).expect("create");
        let result = volume.write(&mut fs, &other, 0, b"x", TIME);
        assert!(matches!(result, Err(FatError::DiskFull)));
        let result = volume.create_directory(&mut fs, "DIR", TIME);
        assert!(matches!(result, Err(FatError::DiskFull)));
        // An overwrite needs no cluster.
        volume
            .write(&mut fs, &big, 10, b"here", TIME)
            .expect("overwrite");

        volume.finish(&mut fs).expect("finish");
        volume.flush(&mut fs).expect("flush");
        let found = check(fs.get_ref());
        assert_eq!(found.lost, 0);
        assert_eq!(found.files["/BIG"].len(), space);
        assert_eq!(found.files["/OTHER"], b"");
    }
}

#[test]
fn a_file_has_less_than_4_gib() {
    let mut fs = Cursor::new(FAT32.build());
    let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let file = volume.create_file(&mut fs, "file", TIME).expect("create");
    for offset in [u64::from(u32::MAX), u64::MAX] {
        let result = volume.write(&mut fs, &file, offset, b"x", TIME);
        assert!(matches!(result, Err(FatError::FileTooLarge)));
    }
    let result = volume.set_size(&mut fs, &file, 1 << 32, TIME);
    assert!(matches!(result, Err(FatError::FileTooLarge)));
}

#[test]
fn a_handle_outlives_the_name() {
    let mut fs = Cursor::new(FAT32.build());
    let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let free = volume.free_clusters();
    let file = volume.create_file(&mut fs, "file", TIME).expect("create");
    volume
        .create_directory(&mut fs, "sub", TIME)
        .expect("create");
    let second = volume.open(&mut fs, "FILE").expect("open again");
    volume
        .write(&mut fs, &file, 0, &pattern(1, 1500), TIME)
        .expect("write");
    assert_eq!(volume.size(&second).expect("size"), 1500);

    volume
        .rename(&mut fs, "file", "sub/a long new name", false)
        .expect("rename");
    volume
        .write(&mut fs, &second, 1500, b"more", TIME)
        .expect("write after the move");
    volume.flush(&mut fs).expect("flush");
    assert_eq!(
        check(fs.get_ref()).files["/sub/a long new name"].len(),
        1504
    );

    volume
        .remove_file(&mut fs, "sub/a long new name")
        .expect("remove");
    let new = volume
        .create_file(&mut fs, "sub/a long new name", TIME)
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

    drop((file, second, new));
    volume.flush(&mut fs).expect("flush");
    let found = check(fs.get_ref());
    assert_eq!(found.files["/sub/a long new name"], pattern(2, 3000));
    assert_eq!(found.lost, 4);
    volume
        .remove_file(&mut fs, "sub/a long new name")
        .expect("remove");
    volume.remove_directory(&mut fs, "sub").expect("remove");
    assert_eq!(volume.free_clusters(), free);
}

#[test]
fn the_marks_follow_the_changes() {
    for (layout, state) in [(FAT12, 0x25), (FAT16, 0x25), (FAT32, 0x41)] {
        let clean = layout.build();
        let mut fs = Cursor::new(clean.clone());
        let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        volume.finish(&mut fs).expect("finish");
        assert!(*fs.get_ref() == clean, "no change, no write");

        let file = volume.create_file(&mut fs, "file", TIME).expect("create");
        volume
            .write(&mut fs, &file, 0, &pattern(1, 5000), TIME)
            .expect("write");
        assert_eq!(fs.get_ref()[state], 1);
        let again = FatWriter::new(&mut fs, checked_locks()).expect("open the dirty volume");
        assert!(again.was_dirty());

        volume.finish(&mut fs).expect("finish");
        assert_eq!(fs.get_ref()[state], 0);
        let again = FatWriter::new(&mut fs, checked_locks()).expect("open the clean volume");
        assert!(!again.was_dirty());

        volume.flush(&mut fs).expect("flush");
        let fat = Fat::new(&mut fs).expect("open the volume");
        let size = usize::try_from(fat.sectors_per_fat()).expect("small") * 512;
        let start = usize::try_from(fat.fat_start_sector()).expect("small") * 512;
        let image = fs.get_ref().clone();
        assert!(image[start..][..size] == image[start + size..][..size]);
        if fat.fat_type() == FatType::Fat32 {
            let free = fat.free_clusters(&mut fs).expect("count");
            assert_eq!(image[512 + 488..][..4], free.to_le_bytes());
        }
    }
}

#[test]
fn a_dirty_volume_stays_dirty() {
    let mut image = FAT16.build();
    image[0x25] = 1;
    let mut fs = Cursor::new(image);
    let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    assert!(volume.was_dirty());
    volume.create_file(&mut fs, "file", TIME).expect("create");
    volume.finish(&mut fs).expect("finish");
    assert_eq!(fs.get_ref()[0x25], 1);
}

#[test]
fn one_active_copy_of_the_table_is_the_only_one_to_change() {
    let mut image = FAT32.build();
    // No copies, and the second one is in use. Damage the first one.
    image[0x28] = 0x81;
    let start = 32 * 512;
    image[start..start + 512].fill(0xAB);
    let mut fs = Cursor::new(image);
    let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let file = volume.create_file(&mut fs, "file", TIME).expect("create");
    volume
        .write(&mut fs, &file, 0, &pattern(1, 5000), TIME)
        .expect("write");
    volume.finish(&mut fs).expect("finish");
    assert!(
        fs.get_ref()[start..start + 512]
            .iter()
            .all(|&byte| byte == 0xAB)
    );
    volume.flush(&mut fs).expect("flush");
    let found = check(fs.get_ref());
    assert_eq!(found.files["/file"], pattern(1, 5000));
    assert_eq!(found.lost, 0);
}

#[test]
fn a_damaged_layout_is_not_writable() {
    type Damage = fn(&mut Vec<u8>);
    let damages: [Damage; 4] = [
        // The FAT is too small: its clusters would lie in the next structure.
        |image| image[0x16] = 1,
        |image| image[0x0E] = 0,
        |image| image[0x10] = 0,
        |image| image.truncate(image.len() - 1),
    ];
    for damage in damages {
        let mut image = FAT16.build();
        damage(&mut image);
        let result = FatWriter::new(&mut Cursor::new(image), checked_locks());
        assert!(matches!(result, Err(FatError::NotWritable { .. })));
    }
}

#[test]
fn a_damaged_chain_is_an_error_and_changes_nothing() {
    for link in [0_u16, 1, 2, 3, 0xFFF0] {
        let mut fs = Cursor::new(FAT16.build());
        let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let file = volume.create_file(&mut fs, "file", TIME).expect("create");
        volume
            .write(&mut fs, &file, 0, &pattern(1, 4096), TIME)
            .expect("write");
        volume.finish(&mut fs).expect("finish");

        // The clusters 2 to 5 are the file. Damage the link of cluster 3.
        let mut image = fs.into_inner();
        image[512 + 6..512 + 8].copy_from_slice(&link.to_le_bytes());
        let mut fs = Cursor::new(image);
        let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let result = volume.remove_file(&mut fs, "file");
        assert!(result.is_err(), "{link}");
        let file = volume.open(&mut fs, "file").expect("open");
        for size in [0, 100, 50_000] {
            let result = volume.set_size(&mut fs, &file, size, TIME);
            assert!(result.is_err(), "{link}");
        }
        assert!(volume.write(&mut fs, &file, 0, b"x", TIME).is_err());
        volume.flush(&mut fs).expect("flush");
        let fat = Fat::new(&mut fs).expect("open the volume");
        let file = fat.open(&mut fs, "file").expect("the file is there");
        assert_eq!(file.file_size(), 4096);
    }
}

#[test]
fn entries_of_all_widths_cross_sectors() {
    // More than 341 clusters put an entry of FAT12 into two sectors.
    let layout = EmptyFat {
        clusters: 4000,
        ..FAT12
    };
    let mut fs = Cursor::new(layout.build());
    let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let data = pattern(5, 3900 * 512);
    let file = volume.create_file(&mut fs, "file", TIME).expect("create");
    volume.write(&mut fs, &file, 0, &data, TIME).expect("write");
    volume.finish(&mut fs).expect("finish");
    volume.flush(&mut fs).expect("flush");
    let found = check(fs.get_ref());
    assert!(found.files["/file"] == data);
    assert_eq!(found.lost, 0);
}

/// Two files that grow in turns do not take turns with the clusters.
#[test]
fn files_that_grow_together_stay_in_a_few_pieces() {
    let mut fs = Cursor::new(FAT16.build());
    let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let paths = ["one", "two"];
    let files = paths.map(|path| volume.create_file(&mut fs, path, TIME).expect("create"));
    let size = 1024;
    for index in 0..150 {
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
        let fat = Fat::new(&mut fs).expect("open the volume");
        let file = fat.open(&mut fs, path).expect("open the file");
        let mut cluster = file.first_cluster().expect("a cluster");
        let mut pieces = 1;
        while let Some(next) = fat.next_cluster(&mut fs, cluster).expect("the next one") {
            pieces += u32::from(next != cluster + 1);
            cluster = next;
        }
        assert!(pieces <= 10, "{path} has {pieces} pieces");
    }
}
