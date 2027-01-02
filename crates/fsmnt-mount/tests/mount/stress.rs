//! Many programs that change one volume at the same time.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Barrier, Mutex};
use std::thread::{self, ScopedJoinHandle};
use std::time::{Duration, Instant};

use fsmnt_testkit::{Random, stress};
use fsmnt_vfs::TargetFilesystem;

use crate::support::on_writable_volumes;

const THREADS: usize = 8;
const ROUNDS: usize = 150;
/// The directory that all threads use.
const SHARED: &str = "shared";
/// The file that all threads make longer.
const LOG: &str = "shared/log";

/// The directories of one thread.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Place {
    /// The directory of the thread.
    Own,
    /// A directory in it, which gets new names.
    Moving,
    /// The directory of all threads. There, each name starts with the thread.
    Shared,
}

type Name = (Place, usize);

/// One program, and what it knows about its files.
struct Program {
    thread: usize,
    root: PathBuf,
    files: BTreeMap<Name, Vec<u8>>,
    /// How many files the program made, for a new name.
    created: usize,
    /// How often the directory [`Place::Moving`] got a new name.
    moved: usize,
    log: File,
    logged: usize,
}

/// Runs an operation that Windows refuses while another program, such as a virus scanner,
/// has the file open.
fn patiently(operation: impl Fn() -> io::Result<()>) -> io::Result<()> {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        match operation() {
            Err(error)
                if cfg!(windows)
                    && error.kind() == ErrorKind::PermissionDenied
                    && Instant::now() < end =>
            {
                thread::sleep(Duration::from_millis(1));
            }
            result => return result,
        }
    }
}

fn bytes(random: &mut Random, limit: usize) -> Vec<u8> {
    let first = random.next().to_le_bytes()[0];
    (0..random.below(limit))
        .map(|index| first.wrapping_add(index.to_le_bytes()[0]))
        .collect()
}

/// Writes `data` at `offset`, as a file does it.
fn write_at(content: &mut Vec<u8>, offset: usize, data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let end = offset + data.len();
    content.resize(content.len().max(end), 0);
    content[offset..end].copy_from_slice(data);
}

impl Program {
    fn new(root: &Path, thread: usize) -> Self {
        let program = Self {
            thread,
            root: root.to_path_buf(),
            files: BTreeMap::new(),
            created: 0,
            moved: 0,
            log: File::options()
                .append(true)
                .open(root.join(LOG))
                .expect("open the log"),
            logged: 0,
        };
        for place in [Place::Own, Place::Moving] {
            fs::create_dir(root.join(program.directory(place))).expect("create a directory");
        }
        program
    }

    /// The path of a directory on the volume.
    fn directory(&self, place: Place) -> String {
        let thread = self.thread;
        match place {
            Place::Own => format!("thread{thread}"),
            Place::Moving => format!("thread{thread}/moving{}", self.moved),
            Place::Shared => SHARED.to_string(),
        }
    }

    fn file_name(&self, name: Name) -> String {
        format!("{}-{}.file", self.thread, name.1)
    }

    fn path(&self, name: Name) -> PathBuf {
        let directory = self.root.join(self.directory(name.0));
        directory.join(self.file_name(name))
    }

    fn new_name(&mut self, random: &mut Random) -> Name {
        self.created += 1;
        let places = [Place::Own, Place::Moving, Place::Shared];
        (places[random.below(places.len())], self.created)
    }

    /// Takes a file out of the model, or makes one if there is none.
    fn take(&mut self, random: &mut Random) -> (Name, Vec<u8>) {
        if self.files.is_empty() {
            self.create(random);
        }
        let index = random.below(self.files.len());
        let name = *self.files.keys().nth(index).expect("a file");
        let content = self.files.remove(&name).expect("the same file");
        (name, content)
    }

    fn create(&mut self, random: &mut Random) {
        let name = self.new_name(random);
        let path = self.path(name);
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("create a file");
        let again = File::options().write(true).create_new(true).open(&path);
        let error = again.expect_err("the file exists").kind();
        assert_eq!(error, ErrorKind::AlreadyExists);
        let mut content = Vec::new();
        for _ in 0..=random.below(3) {
            let data = bytes(random, 6_000);
            file.write_all(&data).expect("write a new file");
            content.extend(data);
        }
        self.files.insert(name, content);
    }

    /// Does one random operation.
    fn step(&mut self, random: &mut Random) {
        match random.below(13) {
            0..=2 => self.create(random),
            3 => {
                let (name, mut content) = self.take(random);
                let mut file = self.open(name, File::options().write(true));
                let (offset, data) = (random.below(20_000), bytes(random, 9_000));
                file.seek(SeekFrom::Start(offset as u64)).expect("seek");
                file.write_all(&data).expect("write");
                write_at(&mut content, offset, &data);
                let length = file.metadata().expect("the metadata of a handle").len();
                assert_eq!(length, content.len() as u64);
                self.files.insert(name, content);
            }
            4 => {
                let (name, mut content) = self.take(random);
                let mut file = self.open(name, File::options().append(true));
                for _ in 0..3 {
                    let data = bytes(random, 700);
                    file.write_all(&data).expect("append");
                    content.extend(data);
                }
                self.files.insert(name, content);
            }
            5 => {
                let (name, mut content) = self.take(random);
                let size = random.below(20_000);
                let file = self.open(name, File::options().write(true));
                file.set_len(size as u64).expect("change the size");
                content.resize(size, 0);
                self.files.insert(name, content);
            }
            6 => {
                let (name, _) = self.take(random);
                let content = bytes(random, 9_000);
                fs::write(self.path(name), &content).expect("replace the content");
                self.files.insert(name, content);
            }
            7 => {
                let (from, content) = self.take(random);
                let to = self.new_name(random);
                self.rename(from, to);
                self.files.insert(to, content);
            }
            8 => {
                let (from, content) = self.take(random);
                let (to, _) = self.take(random);
                if from != to {
                    self.rename(from, to);
                }
                self.files.insert(to, content);
            }
            9 => self.remove(random),
            10 => self.move_directory(random),
            11 => self.check_names(),
            _ => {
                let (name, content) = self.take(random);
                let path = self.path(name);
                let length = path.metadata().expect("read the metadata").len();
                assert_eq!(length, content.len() as u64, "{}", path.display());
                assert!(
                    fs::read(&path).expect("read") == content,
                    "{}",
                    path.display()
                );
                self.files.insert(name, content);
            }
        }
        self.logged += 1;
        // One record is one write, so the records of other programs stay whole.
        let record = format!("{} {:05}\n", self.thread, self.logged);
        let written = self.log.write(record.as_bytes()).expect("write to the log");
        assert_eq!(written, record.len());
    }

    fn open(&self, name: Name, options: &fs::OpenOptions) -> File {
        options.open(self.path(name)).expect("open a file")
    }

    fn rename(&self, from: Name, to: Name) {
        patiently(|| fs::rename(self.path(from), self.path(to))).expect("rename a file");
    }

    fn remove(&mut self, random: &mut Random) {
        let (name, mut content) = self.take(random);
        let path = self.path(name);
        // Only Unix removes the name of a file that a program uses.
        let open = cfg!(unix).then(|| self.open(name, File::options().read(true).write(true)));
        patiently(|| fs::remove_file(&path)).expect("remove a file");
        let error = File::open(&path).expect_err("the file is gone").kind();
        assert_eq!(error, ErrorKind::NotFound);
        if let Some(mut file) = open {
            let data = bytes(random, 3_000);
            file.seek(SeekFrom::End(0)).expect("seek");
            file.write_all(&data).expect("write a file without a name");
            content.extend(data);
            let length = file.metadata().expect("the metadata of a handle").len();
            assert_eq!(length, content.len() as u64, "a file without a name");
            let mut found = Vec::new();
            file.rewind().expect("rewind");
            file.read_to_end(&mut found).expect("read");
            assert!(found == content, "a file without a name");
        }
    }

    /// Gives a directory another name while a file in it is open.
    fn move_directory(&mut self, random: &mut Random) {
        self.created += 1;
        let name = (Place::Moving, self.created);
        let mut file = self.open(name, File::options().write(true).create_new(true));
        let mut content = bytes(random, 3_000);
        file.write_all(&content).expect("write");
        let from = self.root.join(self.directory(Place::Moving));
        self.moved += 1;
        let to = self.root.join(self.directory(Place::Moving));
        patiently(|| fs::rename(&from, &to)).expect("rename a directory");
        assert!(!from.exists());
        let data = bytes(random, 3_000);
        file.write_all(&data).expect("write after the move");
        content.extend(data);
        self.files.insert(name, content);
    }

    /// Compares the listings with the model.
    fn check_names(&self) {
        for place in [Place::Own, Place::Moving, Place::Shared] {
            let expected: BTreeMap<_, _> = self
                .files
                .iter()
                .filter(|((file, _), _)| *file == place)
                .map(|(&name, content)| (self.file_name(name), content.len() as u64))
                .collect();
            let directory = self.root.join(self.directory(place));
            let found: BTreeMap<_, _> = fs::read_dir(&directory)
                .expect("list a directory")
                .map(|entry| entry.expect("an entry"))
                .filter_map(|entry| {
                    let name = entry.file_name().into_string().expect("a UTF-8 name");
                    let is_own = name.starts_with(&format!("{}-", self.thread));
                    is_own.then(|| (name, entry.metadata().expect("the metadata").len()))
                })
                .collect();
            assert_eq!(found, expected, "{}", directory.display());
        }
    }
}

/// Returns the path of each file, relative to the root.
fn files_of(fs: &dyn TargetFilesystem) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    let mut directories = vec![String::new()];
    while let Some(directory) = directories.pop() {
        for entry in fs.read_dir(&directory).expect("list a directory") {
            let path = format!("{directory}{}", entry.name);
            if entry.metadata.is_dir {
                directories.push(path + "/");
            } else {
                files.insert(path);
            }
        }
    }
    files
}

#[test]
fn many_programs_change_one_volume() {
    on_writable_volumes(
        |root| {
            fs::create_dir(root.join(SHARED)).expect("create a directory");
            File::create_new(root.join(LOG)).expect("create the log");
            let programs: Vec<_> = (0..THREADS)
                .map(|thread| Mutex::new(Program::new(root, thread)))
                .collect();
            stress(THREADS, ROUNDS, |thread, random| {
                programs[thread].lock().expect("the program").step(random);
            });
            programs
                .into_iter()
                .map(|program| {
                    let program = program.into_inner().expect("the program");
                    program.check_names();
                    let files = program.files.iter().map(|(&name, content)| {
                        let directory = program.directory(name.0);
                        (
                            format!("{directory}/{}", program.file_name(name)),
                            content.clone(),
                        )
                    });
                    files.collect::<BTreeMap<_, _>>()
                })
                .reduce(|mut all, files| {
                    all.extend(files);
                    all
                })
                .expect("the programs")
        },
        |files, source| {
            let mut expected: BTreeSet<_> = files.keys().cloned().collect();
            expected.insert(LOG.to_string());
            assert_eq!(files_of(source), expected);
            for (path, content) in &files {
                assert!(source.read(path).expect("read") == *content, "{path}");
            }
            let log = source.read_to_string(LOG).expect("read the log");
            let mut records = [0; THREADS];
            for record in log.lines() {
                let (thread, number) = record.split_once(' ').expect("a whole record");
                let last = &mut records[thread.parse::<usize>().expect("a thread")];
                assert_eq!(number.parse::<usize>().ok(), Some(*last + 1), "{record}");
                *last += 1;
            }
            assert_eq!(records, [ROUNDS; THREADS]);
        },
    );
}

#[test]
fn only_one_program_creates_a_path() {
    on_writable_volumes(
        |root| {
            let barrier = Barrier::new(THREADS);
            for round in 0..30 {
                let path = root.join(format!("path{round}"));
                let create = |thread: usize| -> io::Result<()> {
                    barrier.wait();
                    if round % 2 == 0 {
                        let mut file = File::create_new(&path)?;
                        file.write_all(&[b'0' + thread.to_le_bytes()[0]])
                    } else {
                        fs::create_dir(&path)
                    }
                };
                let created = thread::scope(|scope| {
                    let create = &create;
                    let threads: Vec<_> = (0..THREADS)
                        .map(|thread| scope.spawn(move || create(thread)))
                        .collect();
                    let results = threads.into_iter().map(ScopedJoinHandle::join);
                    results
                        .map(|result| result.expect("a thread"))
                        .filter(|result| match result {
                            Ok(()) => true,
                            Err(error) => {
                                assert_eq!(error.kind(), ErrorKind::AlreadyExists, "{error}");
                                false
                            }
                        })
                        .count()
                });
                assert_eq!(created, 1, "round {round}");
            }
        },
        |(), _| {},
    );
}

/// A program replaces a file through a rename, so that others see the old or the new
/// content.
#[test]
fn a_replaced_file_is_always_there() {
    on_writable_volumes(
        |root| {
            let path = root.join("current");
            fs::write(&path, [0; 1_000]).expect("write a file");
            let writers = Barrier::new(3);
            let are_done = AtomicBool::new(false);
            thread::scope(|scope| {
                for writer in 0..2_u8 {
                    let (path, writers) = (&path, &writers);
                    scope.spawn(move || {
                        let new = path.with_file_name(format!("new{writer}"));
                        for round in 0..40_u8 {
                            let byte = round * 2 + writer;
                            fs::write(&new, vec![byte; 1_000 + usize::from(byte)])
                                .expect("write a file");
                            patiently(|| fs::rename(&new, path)).expect("replace the file");
                        }
                        writers.wait();
                    });
                }
                for _ in 0..THREADS - 2 {
                    scope.spawn(|| {
                        while !are_done.load(Ordering::Relaxed) {
                            let content = fs::read(&path).expect("read the file");
                            let byte = content[0];
                            assert_eq!(content, vec![byte; 1_000 + usize::from(byte)]);
                            // A writer on Windows needs a moment without a reader.
                            thread::sleep(Duration::from_millis(3));
                        }
                    });
                }
                writers.wait();
                are_done.store(true, Ordering::Relaxed);
            });
        },
        |(), source| {
            assert_eq!(files_of(source), BTreeSet::from(["current".to_string()]));
        },
    );
}

#[test]
fn a_listing_works_while_files_come_and_go() {
    on_writable_volumes(
        |root| {
            fs::write(root.join("stays"), b"").expect("write a file");
            stress(THREADS, 60, |thread, _| {
                if thread % 2 == 0 {
                    let path = root.join(format!("file{thread}"));
                    fs::write(&path, b"data").expect("write a file");
                    patiently(|| fs::remove_file(&path)).expect("remove a file");
                } else {
                    let mut names = fs::read_dir(root)
                        .expect("list the root")
                        .map(|entry| entry.expect("an entry").file_name());
                    assert!(names.any(|name| name == "stays"));
                }
            });
        },
        |(), source| assert_eq!(files_of(source), BTreeSet::from(["stays".to_string()])),
    );
}
