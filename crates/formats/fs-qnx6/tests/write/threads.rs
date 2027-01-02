//! Many requests at the same time.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Barrier, Mutex};

use fs_qnx6::io::{self, ReadAt, WriteAt};
use fs_qnx6::{Qnx6Error, Qnx6Writer};
use fsmnt_testkit::qnx6::EmptyQnx6;
use fsmnt_testkit::{DataSource, SharedImage, checked_locks, stress};

use crate::support::{NEW, SMALL, TIME, check, newest, pattern};
use crate::volume::bytes;

const LAYOUT: EmptyQnx6 = EmptyQnx6 {
    blocks: 30_000,
    inodes: 1000,
    ..SMALL
};

#[test]
fn threads_change_their_own_files() {
    const THREADS: usize = 4;
    let image = SharedImage::new(LAYOUT.build());
    let volume = Qnx6Writer::new(image.clone(), checked_locks()).expect("open");
    let models: [_; THREADS] = std::array::from_fn(|_| Mutex::new(BTreeMap::new()));
    stress(THREADS, 300, |thread, random| {
        let mut model = models[thread].lock().expect("lock");
        let name = |number: usize| match number % 2 {
            0 => format!("{thread}-{number}"),
            _ => format!("the long name of a file {thread}-{number}"),
        };
        let path = name(random.below(8));
        let bytes = path.as_bytes();
        match random.below(8) {
            0 => {
                let result = volume.create_file(bytes, &NEW);
                match model.entry(path) {
                    Entry::Occupied(_) => {
                        assert!(matches!(result, Err(Qnx6Error::AlreadyExists)));
                    }
                    Entry::Vacant(place) => {
                        result.expect("create");
                        place.insert(Vec::new());
                    }
                }
            }
            1 => {
                let result = volume.remove_file(bytes, TIME);
                assert_eq!(result.is_ok(), model.remove(&path).is_some());
            }
            2 => {
                let to = name(random.below(8));
                let result = volume.rename(bytes, to.as_bytes(), true, TIME);
                let content = model.remove(&path);
                assert_eq!(result.is_ok(), content.is_some());
                if let Some(content) = content {
                    model.insert(to, content);
                }
            }
            3 => volume.flush().expect("flush"),
            _ => {
                let Some(content) = model.get_mut(&path) else {
                    return;
                };
                let file = volume.open(bytes).expect("open");
                let offset = random.below(content.len() + 1000);
                let data = pattern(
                    random.below(200).try_into().expect("a byte"),
                    1 + random.below(9000),
                );
                volume
                    .write(&file, offset as u64, &data, TIME)
                    .expect("write");
                content.resize(content.len().max(offset + data.len()), 0);
                content[offset..offset + data.len()].copy_from_slice(&data);
                let mut found = vec![0; content.len() + 1];
                let count = volume.read(&file, 0, &mut found).expect("read");
                assert!(found[..count] == *content);
            }
        }
    });
    volume.flush().expect("flush");
    let mut found = check(&bytes(&image));
    found.remove("/.boot");
    let models = models
        .into_iter()
        .flat_map(|model| model.into_inner().expect("lock"));
    let expected = models.map(|(path, content)| (format!("/{path}"), Some(content)));
    let is_same = found == expected.collect();
    assert!(is_same, "the files differ");
}

#[test]
fn threads_share_one_file() {
    const PART: usize = 700;
    let image = SharedImage::new(LAYOUT.build());
    let volume = Qnx6Writer::new(image.clone(), checked_locks()).expect("open");
    let file = volume.create_file(b"file", &NEW).expect("create");
    volume
        .write(&file, 0, &vec![0; PART * 64], TIME)
        .expect("write");
    // Each thread writes to its own parts, which share blocks with the other ones.
    // Each part has one value at each moment, because a write shows all or nothing.
    stress(4, 400, |thread, random| {
        let part = random.below(64);
        let offset = (part * PART) as u64;
        match random.below(10) {
            0 => volume.flush().expect("flush"),
            1..=4 => {
                let part = part / 4 * 4 + thread;
                let value = u8::try_from(random.below(256)).expect("a byte");
                let offset = (part * PART) as u64;
                volume
                    .write(&file, offset, &[value; PART], TIME)
                    .expect("write");
                let mut found = [0; PART];
                volume.read(&file, offset, &mut found).expect("read");
                assert_eq!(found, [value; PART]);
            }
            _ => {
                let mut found = [0; PART];
                volume.read(&file, offset, &mut found).expect("read");
                assert!(found.iter().all(|&byte| byte == found[0]), "a mix");
            }
        }
    });
    volume.flush().expect("flush");
    check(&bytes(&image));
}

#[test]
fn threads_cut_and_remove_the_files_of_each_other() {
    let image = SharedImage::new(LAYOUT.build());
    let volume = Qnx6Writer::new(image.clone(), checked_locks()).expect("open");
    stress(4, 400, |thread, random| {
        let path = [b'a' + u8::try_from(random.below(3)).expect("a letter")];
        let marker = u8::try_from(thread).expect("a byte") + 1;
        match random.below(8) {
            0 => drop(volume.create_file(&path, &NEW)),
            1 => drop(volume.remove_file(&path, TIME)),
            2 => volume.flush().expect("flush"),
            choice => {
                let Ok(file) = volume.open(&path) else {
                    return;
                };
                let offset = random.below(30_000) as u64;
                match choice {
                    3 => volume.set_size(&file, offset, TIME).expect("set the size"),
                    4 | 5 => {
                        let data = vec![marker; 1 + random.below(5000)];
                        volume.write(&file, offset, &data, TIME).expect("write");
                    }
                    _ => {
                        let mut found = vec![0; 5000];
                        let count = volume.read(&file, offset, &mut found).expect("read");
                        // Nothing of the metadata, which has other bytes.
                        assert!(found[..count].iter().all(|&byte| byte <= 4));
                    }
                }
            }
        }
    });
    volume.flush().expect("flush");
    check(&bytes(&image));
}

#[test]
fn no_data_moves_with_the_lock_of_the_metadata() {
    let image = SharedImage::new(LAYOUT.build());
    let system = {
        let volume = Qnx6Writer::new(image.clone(), checked_locks()).expect("open");
        let file = volume.create_file(b"file", &NEW).expect("create");
        volume
            .write(&file, 0, &vec![1; 200_000], TIME)
            .expect("write");
        volume.flush().expect("flush");
        let image = bytes(&image);
        // The first block with this content.
        image
            .windows(512)
            .position(|block| block == [1; 512])
            .expect("the data")
    };
    // 200000 bytes are 391 blocks, one after the other.
    let data = system as u64..system as u64 + 390 * 512;
    let source = DataSource::new(image.clone(), data);
    let volume = Qnx6Writer::new(source, checked_locks()).expect("open");
    let file = volume.open(b"file").expect("open");
    let mut content = vec![0; 200_000];
    volume.read(&file, 0, &mut content).expect("read");
    volume
        .write(&file, 100, &[2; 10], TIME)
        .expect("write a part of a block");
    volume.set_size(&file, 300, TIME).expect("cut");
    volume
        .write(&file, 900, &[3; 10], TIME)
        .expect("write after the end");
    volume.remove_file(b"file", TIME).expect("remove");
    drop(file);
    volume.flush().expect("flush");
    check(&bytes(&image));
}

/// A source that counts its flushes, and makes them slow.
struct Slow {
    inner: SharedImage,
    flushes: AtomicU64,
}

impl ReadAt for Slow {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
}

impl WriteAt for Slow {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        self.inner.write_at(offset, data)
    }

    fn flush(&self) -> io::Result<()> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        std::thread::sleep(std::time::Duration::from_millis(20));
        Ok(())
    }
}

#[test]
fn several_syncs_share_a_snapshot() {
    let image = SharedImage::new(LAYOUT.build());
    let source = Slow {
        inner: image.clone(),
        flushes: AtomicU64::new(0),
    };
    let volume = Qnx6Writer::new(source, checked_locks()).expect("open");
    // The first flush has the files of all threads, so the others have nothing to write.
    let all_created = Barrier::new(16);
    stress(16, 1, |thread, _| {
        let path = format!("{thread}");
        volume.create_file(path.as_bytes(), &NEW).expect("create");
        all_created.wait();
        volume.flush().expect("flush");
        assert!(check(&bytes(&image)).contains_key(&format!("/{path}")));
    });
    let snapshots = newest(&bytes(&image)).1 - 1;
    assert_eq!(snapshots, 1);
    assert_eq!(
        volume.source().flushes.load(Ordering::Relaxed),
        2 * snapshots
    );
}
