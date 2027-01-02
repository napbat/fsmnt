//! The data of open files: sizes, holes, streams and handles.

use fs_ntfs::NtfsError;

use crate::support::{CLUSTER_SIZES, Open, contents, pattern, time, with_file};
use fsmnt_testkit::ntfs::{Checker, check};

#[test]
fn a_gap_reads_as_zeros_also_after_a_cut() {
    for size in CLUSTER_SIZES {
        let open = Open::empty(size);
        let fs = &mut open.fs();
        let file = open.create("f", &vec![7; 90_000]);
        open.writer.set_size(fs, &file, 10, time(3)).expect("cut");
        open.writer
            .set_size(fs, &file, 80_000, time(3))
            .expect("extend");
        open.writer
            .write(fs, &file, 70_000, b"end", time(3))
            .expect("write");
        open.writer
            .write(fs, &file, 200_000, b"far", time(3))
            .expect("write");
        let mut expected = vec![7; 10];
        expected.resize(70_000, 0);
        expected.extend_from_slice(b"end");
        expected.resize(200_000, 0);
        expected.extend_from_slice(b"far");
        assert!(open.content(&file) == expected);
        drop(file);
        assert!(contents(&open.close()).files["/f"] == expected);
    }
}

#[test]
fn a_sparse_file_gets_clusters_only_for_its_data() {
    let open = Open::empty(4096);
    let fs = &mut open.fs();
    let file = open.create("f", b"start");
    open.writer.set_sparse(fs, &file, time(2)).expect("sparse");
    let before = open.writer.free_clusters();
    open.writer
        .write(fs, &file, 1 << 40, b"end", time(3))
        .expect("write");
    open.writer
        .write(fs, &file, 1 << 30, b"middle", time(3))
        .expect("write");
    assert_eq!(open.writer.size(&file).expect("size"), (1 << 40) + 3);
    assert!(before - open.writer.free_clusters() <= 3 * 16);
    let mut buffer = [1; 8];
    open.writer
        .read(fs, &file, (1 << 30) - 1, &mut buffer)
        .expect("read");
    assert_eq!(&buffer, b"\0middle\0");
    drop(file);
    open.close();
}

#[test]
fn a_removed_file_keeps_its_data_until_the_last_handle_goes() {
    for size in CLUSTER_SIZES {
        let open = Open::empty(size);
        let fs = &mut open.fs();
        // `$MFT` can become longer for the first file.
        drop(open.create("first", b""));
        let before = open.writer.free_clusters();
        let content = pattern(3, 100_000);
        let file = open.create("f", &content);
        let other = file.clone();
        open.writer.remove_file(fs, "f", time(3)).expect("remove");
        assert!(matches!(
            open.writer.open(fs, "f"),
            Err(NtfsError::NotFound)
        ));
        drop(open.create("f", &pattern(4, 100_000)));
        assert!(open.content(&file) == content);
        open.writer
            .write(fs, &file, 200_000, b"more", time(4))
            .expect("write");
        assert_eq!(open.content(&other).len(), 200_004);
        drop((file, other));
        open.writer.remove_file(fs, "f", time(5)).expect("remove");
        assert_eq!(open.writer.free_clusters(), before);
        open.close();
    }
}

#[test]
fn the_end_makes_the_handles_of_removed_files_invalid() {
    let open = Open::empty(4096);
    let fs = &mut open.fs();
    let file = open.create("f", &pattern(3, 100_000));
    open.writer.remove_file(fs, "f", time(3)).expect("remove");
    open.writer.finish(fs).expect("finish");
    assert!(matches!(
        open.writer.size(&file),
        Err(NtfsError::UnknownHandle)
    ));
    check(&open.image());
}

#[test]
fn a_full_volume_stores_a_part_and_then_nothing() {
    for size in CLUSTER_SIZES {
        let open = Open::empty(size);
        let fs = &mut open.fs();
        let file = open.create("f", b"");
        let data = pattern(5, 60 << 20);
        let count = open
            .writer
            .write(fs, &file, 0, &data, time(2))
            .expect("a part");
        assert!(count > 0 && count < data.len());
        assert!(open.content(&file) == data[..count]);
        let mut end = count as u64;
        while let Ok(count) = open.writer.write(fs, &file, end, &data[..size], time(2)) {
            end += count as u64;
        }
        let error = open.writer.write(fs, &file, end, &data[..size], time(2));
        assert!(matches!(error, Err(NtfsError::DiskFull)), "{error:?}");
        open.writer.set_size(fs, &file, 0, time(3)).expect("cut");
        drop(file);
        assert_eq!(contents(&open.close()).files["/f"], b"");
    }
}

#[test]
fn streams_appear_in_the_list_and_go_without_the_file() {
    let open = Open::empty(4096);
    let fs = &mut open.fs();
    drop(open.create("f", b"main"));
    let stream = open
        .writer
        .create_stream(fs, "f", "zone", time(2))
        .expect("create");
    open.writer
        .write(fs, &stream, 0, &pattern(1, 20_000), time(2))
        .expect("write");
    let error = open.writer.create_stream(fs, "f", "ZONE", time(2));
    assert!(matches!(error, Err(NtfsError::AlreadyExists)));
    let streams = open.writer.streams(fs, "f").expect("streams");
    assert_eq!(
        (streams[0].name.as_str(), streams[0].size),
        ("zone", 20_000)
    );
    open.writer
        .remove_stream(fs, "f", "Zone", time(3))
        .expect("remove");
    assert!(open.content(&stream) == pattern(1, 20_000));
    drop(stream);
    let found = contents(&open.close());
    assert_eq!(
        found.files.into_iter().collect::<Vec<_>>(),
        [("/f".into(), b"main".to_vec())]
    );
}

/// Every second cluster is free, so each cluster of the file is a data run.
#[test]
fn a_file_with_many_data_runs_uses_many_records() {
    let open = Open::empty(512);
    let fs = &mut open.fs();
    let filler = open.create("filler", b"");
    let small: Vec<_> = (0..1200)
        .map(|index| open.create(&format!("s{index}"), &[1; 900]))
        .collect();
    let mut end = 0;
    while let Ok(count) = open
        .writer
        .write(fs, &filler, end, &vec![2; 65536], time(2))
    {
        end += count as u64;
    }
    drop(small);
    for index in (0..1200).step_by(2) {
        open.writer
            .remove_file(fs, &format!("s{index}"), time(3))
            .expect("remove");
    }
    let content = pattern(9, 400_000);
    let file = open.writer.create_file(fs, "f", time(4)).expect("create");
    let count = open
        .writer
        .write(fs, &file, 0, &content, time(4))
        .expect("write");
    assert!(count > 250_000, "{count}");
    assert!(open.content(&file) == content[..count]);
    open.writer.flush(fs).expect("flush");
    let image = open.image();
    let problems = Checker::run(&image).problems;
    assert!(problems.is_empty(), "{problems:#?}");
    with_file(&image, "f", |file, _| {
        let has_list = file.attributes_raw().any(|attribute| {
            attribute.expect("an attribute").ty().ok()
                == Some(fs_ntfs::NtfsAttributeType::AttributeList)
        });
        assert!(has_list);
    });
    open.writer
        .set_size(fs, &file, 150_000, time(5))
        .expect("cut");
    drop((file, filler));
    assert!(contents(&open.close()).files["/f"] == content[..150_000]);
}

#[cfg(feature = "compression")]
#[test]
fn a_compressed_file_can_be_read_moved_and_removed_but_not_changed() {
    let Some(image) =
        fsmnt_testkit::read_optional_fixture(env!("CARGO_MANIFEST_DIR"), "testdata/testfs1")
    else {
        return;
    };
    let before = contents(&image);
    let open = Open::new(fsmnt_testkit::SharedImage::new(image));
    let fs = &mut open.fs();
    let path = "compressed/repetitive-compressed.txt";
    let file = open.writer.open(fs, path).expect("open");
    let error = open.writer.write(fs, &file, 0, b"x", time(1));
    if matches!(error, Err(NtfsError::CompressedFile)) {
        assert!(open.content(&file) == before.files[&format!("/{path}")]);
    }
    open.writer
        .rename(fs, path, "moved", false, time(2))
        .expect("rename");
    open.writer.finish(fs).expect("finish");
    assert!(contents(&open.image()).files["/moved"] == before.files[&format!("/{path}")]);
    drop(file);
    open.writer
        .remove_file(fs, "moved", time(3))
        .expect("remove");
    open.close();
}

/// The directory needs more than 512 index blocks, and its name fills most of its
/// file record. So the bitmap of the blocks leaves the record.
#[test]
fn a_directory_with_a_large_bitmap_is_in_order() {
    let open = Open::empty(4096);
    let fs = &mut open.fs();
    let directory = "d".repeat(250);
    open.writer
        .create_directory(fs, &directory, time(1))
        .expect("create");
    let name = |index: usize| {
        format!(
            "{directory}/{:04}{}",
            index * 7919 % 10_000,
            "x".repeat(250)
        )
    };
    for index in 0..2900 {
        open.writer
            .create_file(fs, &name(index), time(2))
            .expect("create");
    }
    open.writer.flush(fs).expect("flush");
    let image = open.image();
    check(&image);
    with_file(&image, &directory, |file, _| {
        let bitmap = file.attributes_raw().find(|attribute| {
            let ty = attribute.as_ref().expect("an attribute").ty();
            ty.ok() == Some(fs_ntfs::NtfsAttributeType::Bitmap)
        });
        // It is in another record, or it has clusters.
        assert!(bitmap.is_none_or(|bitmap| !bitmap.expect("an attribute").is_resident()));
    });
    for index in 0..2900 {
        open.writer
            .remove_file(fs, &name(index * 3 % 2900), time(3))
            .expect("remove");
    }
    open.writer
        .remove_directory(fs, &directory, time(3))
        .expect("remove");
    open.close();
}

#[test]
fn a_file_with_many_names_uses_many_records() {
    for size in CLUSTER_SIZES {
        let open = Open::empty(size);
        let fs = &mut open.fs();
        drop(open.create("f", &pattern(1, 9000)));
        let name = |index: usize| format!("{index}{}", "y".repeat(index % 200));
        for index in 0..300 {
            open.writer
                .create_hard_link(fs, "f", &name(index), time(2))
                .expect("link");
        }
        open.writer.remove_file(fs, "f", time(3)).expect("remove");
        open.writer.flush(fs).expect("flush");
        check(&open.image());
        for index in 0..299 {
            open.writer
                .remove_file(fs, &name(index), time(3))
                .expect("remove");
        }
        let found = contents(&open.close()).files;
        assert_eq!(found.len(), 1);
        assert!(found[&format!("/{}", name(299))] == pattern(1, 9000));
    }
}

#[test]
fn a_file_has_at_most_1024_names() {
    let open = Open::empty(4096);
    let fs = &mut open.fs();
    drop(open.create("f", b"1"));
    let result = (0..1100).try_for_each(|index| {
        open.writer
            .create_hard_link(fs, "f", &format!("link{index}"), time(2))
    });
    assert!(matches!(result, Err(NtfsError::TooManyLinks)), "{result:?}");
    open.close();
}
