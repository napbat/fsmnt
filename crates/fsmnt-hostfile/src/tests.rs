//! Tests on regular files.

use std::fs::OpenOptions;
use std::thread;

use fsmnt_parser_core::io::{ReadAt as _, WriteAt as _};

use super::HostFile;

const PIECE: usize = 5_000;
const THREADS: u8 = 8;

#[test]
fn threads_read_and_write_one_file() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("file");
    let mut options = OpenOptions::new();
    let file = HostFile::open_with(options.read(true).write(true).create_new(true), &path)
        .expect("create");
    thread::scope(|scope| {
        for number in 0..THREADS {
            let file = &file;
            scope.spawn(move || {
                let offset = u64::from(number) * 5_000;
                for _ in 0..50 {
                    file.write_all_at(offset, &[number; PIECE]).expect("write");
                    let mut piece = [0xff; PIECE];
                    file.read_exact_at(offset, &mut piece).expect("read");
                    assert_eq!(piece, [number; PIECE]);
                }
            });
        }
    });
    file.flush().expect("flush");
    assert_eq!(std::fs::read(&path).expect("file").len(), 40_000);

    let file = HostFile::open(&path).expect("open");
    assert_eq!(file.size().expect("size"), 40_000);
    let mut piece = [0; PIECE];
    assert_eq!(file.read_at(39_990, &mut piece).expect("the end"), 10);
    assert_eq!(file.read_at(40_000, &mut piece).expect("past the end"), 0);
    assert!(file.write_at(0, b"x").is_err(), "the file is read-only");
}

/// The proxy can give a handle without `FILE_FLAG_OVERLAPPED`.
#[test]
fn a_normal_handle_also_works() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("file");
    std::fs::write(&path, b"0123456789").expect("write");
    let file = HostFile::from(std::fs::File::open(&path).expect("open")).with_length(7);
    assert_eq!(file.size().expect("size"), 7);
    let mut bytes = [0; 4];
    file.read_exact_at(3, &mut bytes).expect("read");
    assert_eq!(&bytes, b"3456");
    assert_eq!(file.read_at(10, &mut bytes).expect("past the end"), 0);
}
