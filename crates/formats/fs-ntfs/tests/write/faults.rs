//! Cuts after each write, write errors, and failed allocations.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use fs_ntfs::NtfsError;
use fsmnt_parser_core::io::{ErrorKind, ReadAt, Result, WriteAt};
use fsmnt_testkit::{SharedImage, fail_each_allocation};

use crate::support::{Open, bytes, contents, empty, pattern, time};
use fsmnt_testkit::ntfs::Checker;

/// Writes, each with its offset.
type Writes = Vec<(u64, Vec<u8>)>;
/// The content of each stream, by the reference to its file and by its name.
type Streams = BTreeMap<(u64, String), Vec<u8>>;
type Operation = fn(&Open<Faulty>) -> fs_ntfs::Result<()>;

/// A source that records each write, and can fail one of them.
#[derive(Clone)]
struct Faulty {
    inner: SharedImage,
    writes: Arc<Mutex<Writes>>,
    fails_at: Option<usize>,
}

impl Faulty {
    fn new(image: Vec<u8>, fails_at: Option<usize>) -> Self {
        Self {
            inner: SharedImage::new(image),
            writes: Arc::default(),
            fails_at,
        }
    }

    fn count(&self) -> usize {
        self.writes.lock().unwrap().len()
    }
}

impl ReadAt for Faulty {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> Result<usize> {
        self.inner.read_at(offset, buffer)
    }

    fn size(&self) -> Result<u64> {
        self.inner.size()
    }
}

impl WriteAt for Faulty {
    fn write_at(&self, offset: u64, data: &[u8]) -> Result<usize> {
        let mut writes = self.writes.lock().unwrap();
        writes.push((offset, data.to_vec()));
        if self.fails_at == Some(writes.len() - 1) {
            return Err(ErrorKind::InvalidData.into());
        }
        self.inner.write_at(offset, data)
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// Each operation of this list changes other structures.
fn operations() -> Vec<Operation> {
    vec![
        |open| {
            let fs = &mut open.fs();
            let file = open.writer.create_file(fs, "d/new", time(5))?;
            open.writer
                .write(fs, &file, 0, &pattern(8, 30_000), time(5))
                .map(drop)
        },
        |open| {
            open.writer
                .create_directory(&mut open.fs(), "d/directory", time(5))
        },
        |open| {
            open.writer
                .rename(&mut open.fs(), "d/n3", "e/moved", false, time(6))
        },
        |open| {
            open.writer
                .rename(&mut open.fs(), "d/n4", "d/n5", true, time(6))
        },
        |open| {
            open.writer
                .create_hard_link(&mut open.fs(), "d/n6", "e/link", time(6))
        },
        |open| open.writer.remove_file(&mut open.fs(), "d/n7", time(6)),
        |open| {
            (20..50).try_for_each(|index| {
                open.writer
                    .remove_file(&mut open.fs(), &format!("d/n{index}"), time(6))
            })
        },
        |open| {
            (100..140).try_for_each(|index| {
                open.writer
                    .create_file(&mut open.fs(), &format!("d/n{index}"), time(6))
                    .map(drop)
            })
        },
        |open| {
            let fs = &mut open.fs();
            open.writer
                .create_symbolic_link(fs, "e/symbolic", "../d/n1", false, time(7))
        },
        |open| {
            let fs = &mut open.fs();
            let file = open.writer.open(fs, "big")?;
            open.writer.set_size(fs, &file, 5000, time(7))?;
            open.writer
                .write(fs, &file, 60_000, b"end", time(7))
                .map(drop)
        },
        |open| {
            let fs = &mut open.fs();
            let file = open.writer.create_stream(fs, "d/n1", "stream", time(7))?;
            open.writer
                .write(fs, &file, 0, &[1; 2000], time(7))
                .map(drop)
        },
    ]
}

fn start(cluster_size: usize) -> Vec<u8> {
    let open = Open::empty(cluster_size);
    for directory in ["d", "e"] {
        open.writer
            .create_directory(&mut open.fs(), directory, time(1))
            .expect("create");
    }
    for index in 0..60 {
        drop(open.create(
            &format!("d/n{index}"),
            &pattern(index, usize::from(index) * 50),
        ));
    }
    drop(open.create("big", &pattern(7, 100_000)));
    open.close()
}

/// The problems that a checker cannot repair without a loss.
fn severe(image: &[u8]) -> Vec<String> {
    let problems = Checker::run(image).problems.into_iter();
    let words = [
        "shares",
        "has a user",
        "outside",
        "is torn",
        "lists",
        "gap",
        "sizes",
        "the index",
    ];
    let is_severe = |problem: &String| {
        words.iter().any(|word| problem.contains(word)) && !problem.contains("$Reparse")
    };
    problems.filter(is_severe).collect()
}

/// Checks that a cut volume still has each file that the operation did not touch.
fn check_cut(image: &[u8], before: &Streams, after: &Streams, what: &str) {
    let problems = severe(image);
    assert!(problems.is_empty(), "{what}: {problems:#?}");
    let found = Checker::run(image).streams();
    for (key, content) in before {
        if after.get(key) == Some(content) {
            assert!(found.get(key) == Some(content), "{what}: {key:?} is lost");
        }
    }
}

#[test]
fn a_cut_after_each_write_loses_no_other_file() {
    for size in [512, 4096] {
        let first = start(size);
        for (number, operation) in operations().iter().enumerate() {
            let open = Open::new(Faulty::new(first.clone(), None));
            operation(&open).expect("the operation");
            open.writer.finish(&mut open.fs()).expect("finish");
            let after = bytes(&open.source);
            fsmnt_testkit::ntfs::check(&after);
            let (before, after) = (
                Checker::run(&first).streams(),
                Checker::run(&after).streams(),
            );
            let mut image = first.clone();
            let writes = open.source.writes.lock().unwrap().clone();
            // The list of the log is long, and it changes no structure.
            let logged = |data: &[u8]| data.iter().all(|byte| *byte == 0xFF);
            for (index, (offset, data)) in writes.iter().enumerate() {
                let at = usize::try_from(*offset).unwrap();
                image[at..at + data.len()].copy_from_slice(data);
                if !logged(data) && (index % 3 == 0 || writes.len() < 200) {
                    let what = format!("operation {number}, write {index} of {size}");
                    check_cut(&image, &before, &after, &what);
                }
            }
        }
    }
}

/// Writes volumes that are cut in the middle of an operation into the directory
/// `FSMNT_NTFS_IMAGES`, and next to each one the files that it must keep.
#[test]
#[ignore = "makes images for other programs to repair"]
fn cut_images() {
    let directory = std::env::var_os("FSMNT_NTFS_IMAGES").expect("the directory");
    let directory = std::path::Path::new(&directory);
    let first = start(4096);
    for (number, operation) in operations().iter().enumerate() {
        let open = Open::new(Faulty::new(first.clone(), None));
        operation(&open).expect("the operation");
        open.writer.finish(&mut open.fs()).expect("finish");
        let (before, after) = (contents(&first), contents(&bytes(&open.source)));
        let mut kept = contents(&first);
        kept.files
            .retain(|path, content| after.files.get(path) == Some(content));
        assert!(kept.files.len() < before.files.len() + after.files.len());
        let writes = open.source.writes.lock().unwrap().clone();
        // The dirty flag comes first, in the record and in its copy.
        let begin = 2;
        let mut image = first.clone();
        for (index, (offset, data)) in writes.iter().enumerate() {
            let step = 1 + (writes.len() - begin) / 12;
            if index > begin && (index - begin) % step == 0 {
                let name = directory.join(format!("cut-{number}-{index}"));
                std::fs::write(name.with_extension("img"), &image).expect("write");
                let text = crate::torture::manifest(&kept);
                std::fs::write(name.with_extension("txt"), text).expect("write");
            }
            let at = usize::try_from(*offset).unwrap();
            image[at..at + data.len()].copy_from_slice(data);
        }
    }
}

#[test]
fn an_error_of_each_write_leaves_a_volume_that_goes_on() {
    let first = start(4096);
    for (number, operation) in operations().iter().enumerate() {
        let open = Open::new(Faulty::new(first.clone(), None));
        operation(&open).expect("the operation");
        open.writer.finish(&mut open.fs()).expect("finish");
        let count = open.source.count();
        let before = Checker::run(&first).streams();
        let after = Checker::run(&bytes(&open.source)).streams();
        for fails_at in (0..count).step_by(1 + count / 60) {
            let open = Open::new(Faulty::new(first.clone(), Some(fails_at)));
            let _ = operation(&open);
            // The next changes must not use what the failed one left.
            let fs = &mut open.fs();
            if let Ok(file) = open.writer.create_file(fs, "later", time(9)) {
                let _ = open
                    .writer
                    .write(fs, &file, 0, &pattern(1, 50_000), time(9));
            }
            let _ = open.writer.finish(fs);
            let what = format!("operation {number}, failed write {fails_at}");
            check_cut(&bytes(&open.source), &before, &after, &what);
        }
    }
}

#[test]
fn a_failed_allocation_changes_nothing() {
    /// An operation must not allocate for itself.
    static DATA: [u8; 30_000] = [1; 30_000];

    let first = start(4096);
    let before = contents(&first);
    let source = RefCell::new(SharedImage::new(Vec::new()));
    let operations: [fn(&Open) -> fs_ntfs::Result<()>; 7] = [
        |open| {
            open.writer
                .create_directory(&mut open.fs(), "d/directory", time(5))
        },
        |open| {
            open.writer
                .rename(&mut open.fs(), "d/n3", "e/moved", false, time(6))
        },
        |open| {
            open.writer
                .rename(&mut open.fs(), "d/n4", "d/n5", true, time(6))
        },
        |open| open.writer.remove_file(&mut open.fs(), "d/n7", time(6)),
        |open| {
            let fs = &mut open.fs();
            let file = open.writer.open(fs, "big")?;
            open.writer.set_size(fs, &file, 5000, time(7))
        },
        |open| {
            let fs = &mut open.fs();
            let file = open.writer.open(fs, "big")?;
            // The write starts in old data.
            open.writer
                .write(fs, &file, 95_000, &DATA, time(7))
                .map(drop)
        },
        |open| {
            let fs = &mut open.fs();
            let file = open.writer.open(fs, "d/n9")?;
            open.writer
                .write(fs, &file, 100_000, &[1; 9000], time(7))
                .map(drop)
        },
    ];
    for operation in operations {
        fail_each_allocation(
            || {
                let image = SharedImage::new(first.clone());
                *source.borrow_mut() = image.clone();
                Open::new(image)
            },
            |open| operation(&open),
            |error| {
                let image = bytes(&*source.borrow());
                let checker = Checker::run(&image);
                assert!(checker.problems.is_empty(), "{:#?}", checker.problems);
                assert!(
                    contents(&image) == before,
                    "the failed operation changed a file"
                );
                matches!(error, NtfsError::OutOfMemory)
            },
        );
    }
}

#[test]
fn an_open_without_memory_is_an_error() {
    let image = SharedImage::new(empty(4096));
    fail_each_allocation(
        || fsmnt_parser_core::io::ReadCursor::new(&image),
        |mut fs| fs_ntfs::NtfsWriter::new(&mut fs, fsmnt_testkit::checked_locks()),
        |error| matches!(error, NtfsError::OutOfMemory),
    );
}
