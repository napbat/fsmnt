//! Changes that run at the same time.

use std::collections::BTreeMap;

use fsmnt_device::DetectedBootSector;
use fsmnt_testkit::{BlockingSource, DataSource, Random, stress};
use fsmnt_vfs::{
    FsEntry, FsEntryFlags, FsError, FsResult, OpenedFile, TargetFilesystem, WritableFilesystem,
};

use crate::images::{
    File, Image, bytes_of, open_writable, pattern, snapshot_images, writable_images,
    writable_images_with,
};
use crate::threads::{open_file, read_all};

const THREADS: usize = 8;
const FIRST: &str = "first file";
const SECOND: &str = "directory/second file";

fn writer(volume: &dyn TargetFilesystem) -> &dyn WritableFilesystem {
    volume.writer().expect("the volume can change")
}

/// The place where `change` writes the start of `data` on a copy of the image.
fn place_of(image: &Image, data: &[u8], change: impl FnOnce(&dyn WritableFilesystem)) -> u64 {
    let copy = Image::new(image.name, bytes_of(image));
    let volume = open_writable(copy.kind(), copy.source.clone()).expect("open for writes");
    change(writer(&*volume));
    drop(volume);
    let written = File {
        path: String::new(),
        content: data.to_vec(),
    };
    copy.place(&written).expect("the data is in one place")
}

/// Counts the entries of a directory without the files of the filesystem itself.
fn count_files(volume: &dyn TargetFilesystem, path: &str) -> usize {
    let entries = volume.read_dir(path).expect("list");
    let is_system = |entry: &FsEntry| entry.flags.contains(FsEntryFlags::SYSTEM_FILE);
    entries.iter().filter(|entry| !is_system(entry)).count()
}

/// Uses each operation, but no data of the first file.
fn use_other_files(volume: &dyn TargetFilesystem) {
    let writer = writer(volume);
    let second = writer.open_writable(SECOND).expect("open");
    for offset in [0, 20_000] {
        let count = writer.write_open_file(&second, offset, &pattern(8, 3000));
        assert_eq!(count.expect("write"), 3000);
    }
    writer.set_open_file_size(&second, 12_000).expect("cut");
    let new = writer.create_file("new").expect("create");
    let count = writer.write_open_file(&new, 5000, &pattern(9, 2000));
    assert_eq!(count.expect("write"), 2000);
    writer.create_directory("below").expect("create");
    writer.rename("new", "below/moved", false).expect("rename");
    writer.sync_open_file(&new).expect("flush");
    writer.remove_file("below/moved").expect("remove");
    writer.remove_directory("below").expect("remove");
    assert_eq!(count_files(volume, ""), 2);
    assert_eq!(volume.read(SECOND).expect("read").len(), 12_000);
}

#[test]
fn a_write_of_data_stops_no_other_request() {
    for image in writable_images() {
        let name = image.name;
        let (source, gate) = BlockingSource::new(image.source.clone());
        let data = pattern(7, 2048);
        let in_place = place_of(&image, &data, |writer| {
            let file = writer.open_writable(FIRST).expect("open");
            writer.write_open_file(&file, 4096, &data).expect("write");
        });
        let volume = open_writable(image.kind(), source).expect("open for writes");
        let volume = &*volume;
        let first = open_file(volume, FIRST);
        let (count, ()) = gate.finishes_during_write(
            in_place..in_place + 1,
            || writer(volume).write_open_file(&first, 4096, &data),
            || {
                use_other_files(volume);
                // Other bytes of the same file, and its new size.
                let count = writer(volume).write_open_file(&first, 10_000, b"here");
                assert_eq!(count.expect("write"), 4);
                let count = writer(volume).write_open_file(&first, 20_000, b"and here");
                assert_eq!(count.expect("write"), 8);
                assert_eq!(read_all(volume, &first, 999).len(), 20_008);
            },
        );
        assert_eq!(count.expect("write"), data.len(), "{name}");
        let mut expected = pattern(1, 20_000);
        expected.extend(b"and here");
        expected[4096..4096 + data.len()].copy_from_slice(&data);
        expected[10_000..10_004].copy_from_slice(b"here");
        assert!(read_all(volume, &first, 999) == expected, "{name}");
    }
}

#[test]
fn a_file_that_grows_stops_no_other_request() {
    for image in writable_images() {
        let name = image.name;
        let (source, gate) = BlockingSource::new(image.source.clone());
        // The write fills the last cluster first.
        let data = pattern(7, 4096 + 480);
        let in_place = place_of(&image, &data[480..992], |writer| {
            let file = writer.open_writable(FIRST).expect("open");
            writer.write_open_file(&file, 20_000, &data).expect("write");
        });
        let volume = open_writable(image.kind(), source).expect("open for writes");
        let volume = &*volume;
        let first = open_file(volume, FIRST);
        let (count, ()) = gate.finishes_during_write(
            in_place..in_place + 1,
            || writer(volume).write_open_file(&first, 20_000, &data),
            || {
                use_other_files(volume);
                // The new bytes are not there yet.
                let count = writer(volume).write_open_file(&first, 0, b"start");
                assert_eq!(count.expect("write"), 5);
                assert_eq!(read_all(volume, &first, 999).len(), 20_000);
                writer(volume).rename(FIRST, "moved", false).expect("move");
                writer(volume).remove_file("moved").expect("remove");
            },
        );
        assert_eq!(count.expect("write"), data.len(), "{name}");
        let mut expected = pattern(1, 20_000);
        expected[..5].copy_from_slice(b"start");
        expected.extend(&data);
        assert!(read_all(volume, &first, 999) == expected, "{name}");
    }
}

#[test]
fn a_sync_writes_what_waits() {
    for image in writable_images().into_iter().chain(snapshot_images()) {
        let volume = open_writable(image.kind(), image.source.clone()).expect("open for writes");
        let writer = writer(&*volume);
        let content = pattern(4, 9000);
        let file = writer.create_file("new").expect("create");
        for (index, part) in content.chunks(700).enumerate() {
            let offset = index as u64 * 700;
            writer.write_open_file(&file, offset, part).expect("write");
        }
        // The path shows the changes before they are in the image.
        assert!(
            volume.read("new").expect("read") == content,
            "{}",
            image.name
        );
        writer.sync().expect("sync");
        let other = image.open();
        assert!(
            other.read("new").expect("read") == content,
            "{}",
            image.name
        );
    }
}

#[test]
fn a_new_file_has_the_metadata_of_its_entry() {
    for image in writable_images().into_iter().chain(snapshot_images()) {
        let volume = open_writable(image.kind(), image.source.clone()).expect("open for writes");
        let file = writer(&*volume).create_file("new").expect("create");
        let found = volume.metadata("new").expect("read the metadata");
        assert_eq!(format!("{:?}", file.metadata()), format!("{found:?}"));
    }
}

/// The length of a record in a file that all threads change.
const RECORD: usize = 16;

/// The one value that a record can have, apart from zeros.
fn record(index: usize) -> [u8; RECORD] {
    let index = index as u64;
    (u128::from(index ^ 0xA5A5_5A5A_1234_8765) << 64 | u128::from(!index)).to_le_bytes()
}

fn records(first: usize, count: usize) -> Vec<u8> {
    (first..first + count).flat_map(record).collect()
}

/// Checks that each record of `data` is complete or zero. Other bytes come from a
/// cluster that nobody wrote, or that another file uses.
fn check_records(data: &[u8], first: usize, name: &str) {
    for (index, found) in (first..).zip(data.as_chunks::<RECORD>().0) {
        assert!(
            *found == [0; RECORD] || *found == record(index),
            "{name}: record {index} is {found:x?}"
        );
    }
}

/// The file of one thread, and what it must hold.
struct Own {
    path: String,
    file: OpenedFile,
    content: Vec<u8>,
}

/// Returns whether the change is done. A full volume is a valid answer.
fn is_done(result: FsResult<()>) -> bool {
    match result {
        Ok(()) => true,
        Err(FsError::NoSpace) => false,
        Err(error) => panic!("{error}"),
    }
}

fn change_own(volume: &dyn TargetFilesystem, own: &mut Own, thread: usize, random: &mut Random) {
    let writer = writer(volume);
    match random.below(10) {
        0..=4 => {
            let offset = random.below(own.content.len() + 2000);
            let length = 1 + random.below(6000);
            let seed = u32::try_from(random.below(200)).expect("a small number");
            let data = pattern(seed, length);
            let mut count = 0;
            let result = writer.write_open_file(&own.file, offset as u64, &data);
            if is_done(result.map(|written| count = written)) {
                let end = own.content.len().max(offset + count);
                own.content.resize(end, 0);
                own.content[offset..offset + count].copy_from_slice(&data[..count]);
            }
        }
        5 => {
            let size = random.below(20_000);
            if is_done(writer.set_open_file_size(&own.file, size as u64)) {
                own.content.resize(size, 0);
            }
        }
        6 => {
            let parent = ["", "directory/"][random.below(2)];
            let to = format!("{parent}file {} of {thread}", random.below(1000));
            if is_done(
                writer
                    .rename(&own.path, &to, false)
                    .or_else(|error| match error {
                        FsError::AlreadyExists(_) if to == own.path => Ok(()),
                        error => Err(error),
                    }),
            ) {
                own.path = to;
            }
        }
        7 => {
            // The handle of the removed file still works.
            writer.remove_file(&own.path).expect("remove");
            assert!(read_all(volume, &own.file, 3000) == own.content);
            let path = format!("other {} of {thread}", random.below(1000));
            loop {
                match writer.create_file(&path) {
                    Ok(file) => {
                        own.file = file;
                        break;
                    }
                    Err(FsError::NoSpace) => std::thread::yield_now(),
                    Err(error) => panic!("{error}"),
                }
            }
            own.path = path;
            own.content.clear();
        }
        8 => {
            let found = volume.read_dir("directory").expect("list");
            assert!(found.iter().any(|entry| entry.name == "second file"));
        }
        _ => {
            let size = volume.metadata(&own.path).expect("the metadata").size;
            assert_eq!(size, own.content.len() as u64, "{}", own.path);
        }
    }
    assert!(
        read_all(volume, &own.file, 3000) == own.content,
        "{} has other bytes",
        own.path
    );
}

/// Files that all threads change: `stripes` only grows, and each thread has its
/// records. `cut` also gets shorter.
fn change_shared(
    volume: &dyn TargetFilesystem,
    [stripes, cut]: [&OpenedFile; 2],
    (thread, round): (usize, usize),
    random: &mut Random,
    name: &str,
) -> bool {
    let writer = writer(volume);
    let write = |file, index: usize, count| {
        let data = records(index, count);
        let offset = index * RECORD;
        let result = writer.write_open_file(file, offset as u64, &data);
        matches!(result.map(|written| written == data.len()), Ok(true))
    };
    // Each thread writes some records of each group, in its own order.
    let index = (round * THREADS + thread) * 11;
    let is_written = write(stripes, index, 11);
    let mut buffer = vec![0; RECORD * 500];
    let first = random.below(index + 500);
    for file in [stripes, cut] {
        let offset = (first * RECORD) as u64;
        let count = volume.read_open_file(file, offset, &mut buffer);
        check_records(&buffer[..count.expect("read")], first, name);
    }
    if random.below(4) == 0 {
        let size = (random.below(1200) * RECORD) as u64;
        is_done(writer.set_open_file_size(cut, size));
    } else {
        write(cut, random.below(1200), 1 + random.below(300));
    }
    is_written
}

/// Fills the free space with bytes that no test writes, and makes it free again.
fn spoil_free_space(image: &Image) -> u64 {
    let volume = open_writable(image.kind(), image.source.clone()).expect("open for writes");
    let writer = writer(&*volume);
    let free = volume.free_space().expect("the free space");
    let file = writer.create_file("spoiled").expect("create");
    let length = usize::try_from(free).expect("a small volume");
    let count = writer.write_open_file(&file, 0, &vec![0xEE; length]);
    // ext needs some of the blocks for the pointers to the other ones.
    assert!(count.expect("write") >= length / 100 * 99);
    drop(file);
    writer.remove_file("spoiled").expect("remove");
    free
}

fn change_all(image: &Image, source: impl fsmnt_device::WriteAt + 'static, rounds: usize) {
    let name = image.name;
    let volume = open_writable(image.kind(), source).expect("open for writes");
    let volume = &*volume;
    let create = |path: &str| writer(volume).create_file(path).expect("create");
    let shared = [create("stripes"), create("cut")];
    let own: Vec<_> = (0..THREADS)
        .map(|thread| {
            let path = format!("own {thread}");
            std::sync::Mutex::new((
                0,
                vec![false; rounds],
                Own {
                    file: create(&path),
                    path,
                    content: Vec::new(),
                },
            ))
        })
        .collect();
    stress(THREADS, rounds, |thread, random| {
        let (round, written, own) = &mut *own[thread].lock().expect("no thread failed");
        change_own(volume, own, thread, random);
        let [stripes, cut] = &shared;
        written[*round] = change_shared(volume, [stripes, cut], (thread, *round), random, name);
        *round += 1;
    });

    let mut expected = BTreeMap::new();
    let content = read_all(volume, &shared[0], 5000);
    check_records(&content, 0, name);
    for (thread, own) in own.into_iter().enumerate() {
        let (_, written, own) = own.into_inner().expect("no thread failed");
        for (round, _) in written.iter().enumerate().filter(|(_, written)| **written) {
            let index = (round * THREADS + thread) * 11;
            let found = &content[index * RECORD..][..11 * RECORD];
            assert!(found == records(index, 11), "{name}: records {index}");
        }
        expected.insert(own.path, own.content);
    }
    expected.insert("stripes".into(), content);
    expected.insert("cut".into(), read_all(volume, &shared[1], 5000));
    drop(shared);
    check_result(image, volume, &expected);
}

/// Compares the files through paths.
fn check_result(
    image: &Image,
    volume: &dyn TargetFilesystem,
    expected: &BTreeMap<String, Vec<u8>>,
) {
    for (path, content) in expected {
        assert!(
            volume.read(path).expect("read") == *content,
            "{} {path}",
            image.name
        );
    }
    let count = ["", "directory"].map(|path| count_files(volume, path));
    // The directory itself and its two files are there from the start.
    assert_eq!(count[0] + count[1], expected.len() + 3, "{}", image.name);
}

/// Removes all files that `change_all` made, and checks that no cluster is lost.
fn check_space(image: &Image, free: u64) {
    if let Some(directory) = std::env::var_os("FSMNT_KEEP_IMAGES") {
        let path = std::path::Path::new(&directory).join(format!("{}.img", image.name));
        std::fs::write(path, bytes_of(image)).expect("keep the image");
    }
    let reader = image.open();
    assert!(reader.notices().is_empty(), "the volume is clean");
    let volume = open_writable(image.kind(), image.source.clone()).expect("open for writes");
    for directory in ["", "directory"] {
        for entry in volume.read_dir(directory).expect("list") {
            let path = format!("{directory}/{}", entry.name);
            let is_system = entry.flags.contains(FsEntryFlags::SYSTEM_FILE);
            if !entry.metadata.is_dir
                && !is_system
                && !["/first file", "directory/second file"].contains(&&*path)
            {
                writer(&*volume).remove_file(&path).expect("remove");
            }
        }
    }
    let lost = free - volume.free_space().expect("the free space");
    // A directory keeps the clusters that it got.
    assert!(lost <= 24 * 512, "{}: {lost} bytes are lost", image.name);
}

#[test]
fn threads_change_files_at_the_same_time() {
    // The first volume has enough space, and the second one gets full.
    for (clusters, rounds) in [(20_000, 300), (700, 150)] {
        for image in writable_images_with(1, clusters) {
            let free = spoil_free_space(&image);
            change_all(&image, image.source.clone(), rounds);
            check_space(&image, free);
        }
    }
}

#[test]
fn no_data_is_read_or_written_under_the_lock_of_the_metadata() {
    // The clusters are large, so the directories do not get longer. ext and NTFS put their
    // structures between the files, and their parsers have tests of their own.
    for image in writable_images_with(32, 4200) {
        if matches!(
            image.kind(),
            DetectedBootSector::Ext | DetectedBootSector::Ntfs
        ) {
            continue;
        }
        let bytes = bytes_of(&image);
        let first = File {
            path: String::new(),
            content: pattern(1, 512),
        };
        let data = image.place(&first).expect("the first file");
        let source = DataSource::new(image.source.clone(), data..bytes.len() as u64);
        change_all(&image, source, 60);
    }
}
