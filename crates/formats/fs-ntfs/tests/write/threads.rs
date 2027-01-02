//! Many threads with one writer.

use std::collections::BTreeMap;
use std::sync::Mutex;

use fsmnt_testkit::{BlockingSource, DataSource, SharedImage, stress};

use crate::support::{CLUSTER_SIZES, Open, bytes, contents, empty, pattern, time};
use fsmnt_testkit::ntfs::Checker;

#[test]
fn threads_change_their_own_files_and_one_shared_file() {
    const THREADS: usize = 8;
    const PART: usize = 20_000;

    for size in CLUSTER_SIZES {
        let open = Open::empty(size);
        let shared = open.create("shared", b"");
        let victims = Mutex::new(Vec::new());
        let expected = Mutex::new(BTreeMap::new());
        stress(THREADS, 60, |thread, random| {
            let fs = &mut open.fs();
            let (writer, seed) = (&open.writer, thread.to_le_bytes()[0] + 1);
            let round = random.below(1000);
            // Each thread writes its own part of the shared file, and the parts
            // share clusters.
            let start = thread * PART + random.below(PART - 500);
            let data = pattern(seed, PART)[start - thread * PART..][..500].to_vec();
            writer
                .write(fs, &shared, start as u64, &data, time(3))
                .expect("write");
            let mut found = [0; 500];
            writer
                .read(fs, &shared, start as u64, &mut found)
                .expect("read");
            assert!(found[..] == data[..], "another write destroyed a part");

            let name = format!("{thread}-{round}");
            let Ok(file) = writer.create_file(fs, &name, time(4)) else {
                return;
            };
            let content = pattern(seed, 1 + random.below(12_000));
            for (index, part) in content.chunks(5000).enumerate() {
                writer
                    .write(fs, &file, 5000 * index as u64, part, time(4))
                    .expect("write");
            }
            assert!(open.content(&file) == content);
            match random.below(4) {
                0 => writer.remove_file(fs, &name, time(5)).expect("remove"),
                1 => {
                    let new = format!("{name} moved");
                    if writer.rename(fs, &name, &new, false, time(5)).is_ok() {
                        expected.lock().unwrap().insert(new, content);
                    } else {
                        expected.lock().unwrap().insert(name, content);
                    }
                }
                2 => {
                    let cut = content.len() / 2;
                    writer
                        .set_size(fs, &file, cut as u64, time(5))
                        .expect("cut");
                    expected
                        .lock()
                        .unwrap()
                        .insert(name, content[..cut].to_vec());
                }
                _ => {
                    expected.lock().unwrap().insert(name, content);
                }
            }
            // Another thread reads this file, which can be removed.
            victims.lock().unwrap().push(file);
            let victim = {
                let mut victims = victims.lock().unwrap();
                let index = random.below(victims.len());
                if victims.len() > 10 {
                    victims.swap_remove(index)
                } else {
                    victims[index].clone()
                }
            };
            let content = open.content(&victim);
            assert!(
                content.is_empty() || (1..=8).any(|seed| content == pattern(seed, content.len()))
            );
        });
        drop((shared, victims.into_inner()));
        let mut found = contents(&open.close()).files;
        let shared = found.remove("/shared").expect("the shared file");
        for thread in 0..THREADS {
            let part = pattern(thread.to_le_bytes()[0] + 1, PART);
            let found = shared.iter().skip(thread * PART).take(PART);
            assert!(
                found
                    .zip(&part)
                    .all(|(found, byte)| *found == 0 || found == byte)
            );
        }
        let expected = expected.into_inner().unwrap();
        assert_eq!(found.len(), expected.len());
        for (name, content) in expected {
            assert!(found[&format!("/{name}")] == content, "{name}");
        }
    }
}

/// Writes at the end of one file go on at the same time as the clusters are new.
#[test]
fn threads_append_parts_of_one_cluster() {
    for size in CLUSTER_SIZES {
        let open = Open::empty(size);
        let file = open.create("f", &[9; 2000]);
        stress(8, 100, |thread, random| {
            let place = 2000 + 64 * (8 * random.below(3000) + thread);
            let byte = thread.to_le_bytes()[0] + 1;
            open.writer
                .write(&mut open.fs(), &file, place as u64, &[byte; 64], time(2))
                .expect("write");
            let mut found = [0; 64];
            open.writer
                .read(&mut open.fs(), &file, place as u64, &mut found)
                .expect("read");
            assert_eq!(found, [byte; 64]);
        });
        let content = open.content(&file);
        for (index, part) in content[2000..].chunks(64).enumerate() {
            let byte = (index % 8).to_le_bytes()[0] + 1;
            assert!(
                part.iter().all(|found| *found == byte) || part.iter().all(|found| *found == 0)
            );
        }
        drop(file);
        open.close();
    }
}

/// A volume with the file `a`, which has clusters, and their places.
fn with_data() -> (Vec<u8>, std::ops::Range<u64>) {
    let open = Open::empty(4096);
    drop(open.create("a", &pattern(1, 1 << 20)));
    drop(open.create("b", &pattern(2, 50_000)));
    let image = open.close();
    let place = Checker::run(&image).places("a").remove(0);
    (image, place)
}

#[test]
fn a_write_that_waits_stops_no_other_request() {
    let (image, place) = with_data();
    let (source, gate) = BlockingSource::new(SharedImage::new(image));
    let open = Open::new(source);
    let a = open.writer.open(&mut open.fs(), "a").expect("open");
    let b = open.writer.open(&mut open.fs(), "b").expect("open");
    gate.finishes_during_write(
        place.start..place.start + 4096,
        || {
            open.writer
                .write(&mut open.fs(), &a, 0, &[5; 4096], time(2))
                .expect("write")
        },
        || {
            let fs = &mut open.fs();
            open.writer
                .write(fs, &b, 40_000, &vec![6; 60_000], time(2))
                .expect("write");
            open.writer.create_file(fs, "c", time(2)).expect("create");
            open.writer
                .rename(fs, "a", "d", false, time(2))
                .expect("rename");
            open.writer.remove_file(fs, "b", time(2)).expect("remove");
            let mut buffer = [0; 5000];
            open.writer.read(fs, &a, 0, &mut buffer).expect("read");
            open.writer
                .write(fs, &a, 1 << 20, &[7; 9000], time(2))
                .expect("append");
        },
    );
    assert_eq!(open.content(&a)[..4096], [5; 4096]);
}

#[test]
fn a_write_that_needs_new_clusters_stops_no_other_request() {
    let open = Open::empty(4096);
    let free = open.create("probe", &pattern(1, 1 << 20));
    drop(free);
    // The place of the data is the same in a second run.
    let image = open.close();
    let place = Checker::run(&image).places("probe").remove(0);
    let (source, gate) = BlockingSource::new(SharedImage::new(empty(4096)));
    let open = Open::new(source);
    let a = open
        .writer
        .create_file(&mut open.fs(), "probe", time(1))
        .expect("create");
    let b = open.create("b", b"small");
    gate.finishes_during_write(
        place,
        || {
            let data = pattern(1, 1 << 20);
            open.writer
                .write(&mut open.fs(), &a, 0, &data, time(2))
                .expect("write")
        },
        || {
            let fs = &mut open.fs();
            assert_eq!(open.writer.size(&a).expect("size"), 0);
            assert_eq!(open.writer.read(fs, &a, 0, &mut [0; 10]).expect("read"), 0);
            open.writer
                .write(fs, &b, 0, &[6; 500], time(2))
                .expect("write");
            open.writer
                .create_directory(fs, "c", time(2))
                .expect("create");
        },
    );
    assert!(open.content(&a) == pattern(1, 1 << 20));
    drop((a, b));
    open.writer.finish(&mut open.fs()).expect("finish");
    fsmnt_testkit::ntfs::check(&bytes(&open.source));
}

#[test]
fn the_metadata_is_free_during_io_for_data() {
    let (image, place) = with_data();
    let open = Open::new(DataSource::new(SharedImage::new(image), place));
    let fs = &mut open.fs();
    let a = open.writer.open(fs, "a").expect("open");
    open.writer
        .write(fs, &a, 100, &[1; 9000], time(2))
        .expect("write");
    open.writer
        .read(fs, &a, 0, &mut vec![0; 20_000])
        .expect("read");
    open.writer.set_size(fs, &a, 0, time(2)).expect("cut");
    let data = pattern(4, 1 << 20);
    open.writer
        .write(fs, &a, 5000, &data[..500_000], time(3))
        .expect("write");
    assert!(open.content(&a)[5000..] == data[..500_000]);
}
