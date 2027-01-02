//! Tests of the host-directory backend.

use super::*;
use crate::MetadataChange;

fn fixture() -> (tempfile::TempDir, DirFilesystem) {
    let dir = tempfile::tempdir().expect("create temp dir");
    std::fs::create_dir(dir.path().join("sub")).expect("create sub");
    std::fs::write(dir.path().join("hello.txt"), b"hello").expect("write file");
    std::fs::write(dir.path().join("sub/nested.txt"), b"nested").expect("write nested");
    let fs = DirFilesystem::new(dir.path());
    (dir, fs)
}

#[test]
fn reads_file_contents() {
    let (_dir, fs) = fixture();
    assert_eq!(fs.read("hello.txt").expect("read"), b"hello");
    assert_eq!(fs.read("sub/nested.txt").expect("read nested"), b"nested");
}

#[test]
#[cfg(unix)]
fn the_allocated_size_is_the_one_of_the_host() {
    use std::os::unix::fs::MetadataExt;

    let (dir, mut fs) = fixture();
    let sparse = std::fs::File::create(dir.path().join("sparse")).expect("create");
    sparse.set_len(1 << 30).expect("a hole");
    let entries = fs.read_dir("").expect("list");
    assert_eq!(entries.len(), 3);
    for entry in entries {
        let host = std::fs::metadata(dir.path().join(&entry.name)).expect("stat");
        assert_eq!(entry.metadata.allocated, Some(host.blocks() * 512));
    }
}

#[test]
fn reads_bounded_file_ranges() {
    let (_dir, fs) = fixture();
    let mut buffer = [0_u8; 8];
    let count = fs.read_at("sub/nested.txt", 2, &mut buffer).expect("read");
    assert_eq!(count, 4);
    assert_eq!(&buffer[..count], b"sted");

    assert_eq!(
        fs.read_at("sub/nested.txt", 100, &mut buffer)
            .expect("read past end"),
        0
    );
}

#[test]
fn open_files_keep_independent_native_handles() {
    let (_dir, fs) = fixture();
    let first = fs
        .open("hello.txt")
        .expect("open first")
        .into_file()
        .expect("regular file");
    let second = fs
        .open("sub/nested.txt")
        .expect("open second")
        .into_file()
        .expect("regular file");

    let mut first_buffer = [0_u8; 5];
    let mut second_buffer = [0_u8; 4];
    assert_eq!(
        fs.read_open_file(&second, 2, &mut second_buffer)
            .expect("read second"),
        4
    );
    assert_eq!(
        fs.read_open_file(&first, 0, &mut first_buffer)
            .expect("read first"),
        5
    );
    assert_eq!(&second_buffer, b"sted");
    assert_eq!(&first_buffer, b"hello");
}

#[test]
fn open_directories_cache_successful_listings() {
    let (_dir, fs) = fixture();
    let directory = fs
        .open("")
        .expect("open root")
        .into_directory()
        .expect("directory");
    let first = fs
        .opened_directory_entries(&directory)
        .expect("first listing")
        .as_ptr();
    let second = fs
        .opened_directory_entries(&directory)
        .expect("cached listing")
        .as_ptr();
    assert_eq!(first, second);
}

#[test]
fn accepts_leading_slash_and_backslashes() {
    let (_dir, fs) = fixture();
    assert_eq!(fs.read("/hello.txt").expect("read"), b"hello");
    assert_eq!(fs.read("sub\\nested.txt").expect("read"), b"nested");
}

#[test]
fn rejects_parent_traversal() {
    let (_dir, fs) = fixture();
    let err = fs.read("../escape.txt").expect_err("must reject ..");
    assert!(matches!(err, FsError::InvalidPath(_)));
}

#[test]
fn rejects_drive_letter() {
    let (_dir, fs) = fixture();
    let err = fs
        .read("C:/Windows/notepad.exe")
        .expect_err("must reject drive");
    assert!(matches!(err, FsError::InvalidPath(_)));
}

#[test]
fn missing_file_is_not_found() {
    let (_dir, fs) = fixture();
    let err = fs.read("nope.txt").expect_err("must be missing");
    assert!(matches!(err, FsError::NotFound(_)));
}

#[test]
fn existence_and_kind_checks() {
    let (_dir, fs) = fixture();
    assert!(fs.try_exists("hello.txt").expect("exists"));
    assert!(!fs.try_exists("nope.txt").expect("exists"));
    assert!(fs.try_is_dir("sub").expect("is_dir"));
    assert!(!fs.try_is_dir("hello.txt").expect("is_dir"));
    assert!(fs.try_is_file("hello.txt").expect("is_file"));
    assert!(!fs.try_is_file("sub").expect("is_file"));
}

#[test]
fn metadata_reports_size_and_kind() {
    let (_dir, fs) = fixture();
    let meta = fs.metadata("hello.txt").expect("metadata");
    assert_eq!(meta.size, 5);
    assert!(!meta.is_dir);
    let meta = fs.metadata("sub").expect("metadata");
    assert!(meta.is_dir);
}

#[test]
fn read_dir_lists_root() {
    let (_dir, fs) = fixture();
    let mut names: Vec<String> = fs
        .read_dir("")
        .expect("read_dir")
        .into_iter()
        .map(|e| e.name)
        .collect();
    names.sort();
    assert_eq!(names, ["hello.txt", "sub"]);
}

fn writable_fixture() -> (tempfile::TempDir, DirFilesystem) {
    let (dir, _) = fixture();
    let fs = DirFilesystem::new_writable(dir.path());
    (dir, fs)
}

#[test]
fn only_a_writable_directory_has_a_writer() {
    let (dir, fs) = fixture();
    assert!(fs.writer().is_none());
    assert!(DirFilesystem::new_writable(dir.path()).writer().is_some());
}

#[test]
fn writes_reach_the_host_and_the_open_handle() {
    let (dir, fs) = writable_fixture();
    let file = fs.create_file("sub/new.txt").expect("create");
    assert_eq!(fs.write_open_file(&file, 0, b"hello").expect("write"), 5);
    // A gap reads as zeros.
    assert_eq!(fs.write_open_file(&file, 7, b"!").expect("write"), 1);
    fs.sync_open_file(&file).expect("sync");

    let mut buffer = [0xff_u8; 16];
    let read = fs.read_open_file(&file, 0, &mut buffer).expect("read");
    assert_eq!(&buffer[..read], b"hello\0\0!");
    let on_host = std::fs::read(dir.path().join("sub/new.txt")).expect("host file");
    assert_eq!(on_host, b"hello\0\0!");

    let error = fs.create_file("sub/new.txt").expect_err("the file exists");
    assert!(matches!(error, FsError::AlreadyExists(_)));
}

#[test]
fn a_read_handle_does_not_write() {
    let (_dir, fs) = writable_fixture();
    let file = fs
        .open("hello.txt")
        .and_then(OpenedTarget::into_file)
        .expect("open");
    fs.write_open_file(&file, 0, b"X")
        .expect_err("the handle is for reads");
    assert_eq!(fs.read("hello.txt").expect("read"), b"hello");

    let file = fs.open_writable("hello.txt").expect("open for writes");
    fs.write_open_file(&file, 0, b"J").expect("write");
    assert_eq!(fs.read("hello.txt").expect("read"), b"Jello");
}

#[test]
fn changes_size_and_attributes() {
    let (_dir, fs) = writable_fixture();
    fs.set_file_size("hello.txt", 2).expect("cut");
    assert_eq!(fs.read("hello.txt").expect("read"), b"he");

    let modified = DateTime::from_timestamp(1_000_000_000, 0);
    let change = MetadataChange {
        modified,
        readonly: Some(true),
        ..MetadataChange::default()
    };
    fs.set_metadata("hello.txt", &change).expect("change");
    let metadata = fs.metadata("hello.txt").expect("metadata");
    assert_eq!(metadata.modified, modified);
    assert!(metadata.readonly);

    let writable = MetadataChange {
        readonly: Some(false),
        ..MetadataChange::default()
    };
    fs.set_metadata("hello.txt", &writable)
        .expect("change back");
    assert!(!fs.metadata("hello.txt").expect("metadata").readonly);
}

#[test]
fn creates_and_removes_names() {
    let (_dir, fs) = writable_fixture();
    fs.create_directory("made").expect("create a directory");
    assert!(matches!(
        fs.create_directory("made"),
        Err(FsError::AlreadyExists(_))
    ));
    assert!(matches!(
        fs.remove_directory("sub"),
        Err(FsError::DirectoryNotEmpty(_))
    ));
    assert!(matches!(fs.remove_file("sub"), Err(FsError::NotAFile(_))));
    assert!(matches!(
        fs.remove_directory("hello.txt"),
        Err(FsError::NotADirectory(_))
    ));
    fs.remove_directory("made").expect("remove the directory");
    fs.remove_file("hello.txt").expect("remove the file");
    assert!(!fs.exists("made") && !fs.exists("hello.txt"));
}

#[test]
fn rename_replaces_only_on_request() {
    let (_dir, fs) = writable_fixture();
    assert!(matches!(
        fs.rename("hello.txt", "sub/nested.txt", false),
        Err(FsError::AlreadyExists(_))
    ));
    fs.rename("hello.txt", "sub/nested.txt", true)
        .expect("replace");
    assert_eq!(fs.read("sub/nested.txt").expect("read"), b"hello");
    assert!(!fs.exists("hello.txt"));
}

#[test]
fn changes_outside_the_root_and_of_the_root_are_rejected() {
    let (_dir, fs) = writable_fixture();
    assert!(matches!(
        fs.create_file("../x"),
        Err(FsError::InvalidPath(_))
    ));
    assert!(matches!(
        fs.rename("hello.txt", "../x", true),
        Err(FsError::InvalidPath(_))
    ));
    assert!(matches!(
        fs.remove_directory("/"),
        Err(FsError::InvalidPath(_))
    ));
}

#[test]
fn an_open_file_changes_size_after_its_name_is_gone() {
    let (dir, fs) = writable_fixture();
    let file = fs.open_writable("hello.txt").expect("open");
    std::fs::rename(dir.path().join("hello.txt"), dir.path().join("moved")).expect("move");
    fs.set_open_file_size(&file, 1).expect("cut");
    assert_eq!(fs.read("moved").expect("read"), b"h");
}

#[test]
fn a_name_can_change_its_case() {
    let (_dir, fs) = writable_fixture();
    fs.rename("hello.txt", "Hello.txt", false).expect("rename");
    let entries = fs.read_dir("").expect("list");
    assert!(entries.iter().any(|entry| entry.name == "Hello.txt"));
}

#[test]
fn reports_the_space_of_the_host_volume() {
    let (_dir, fs) = fixture();
    let free = fs.free_space().expect("free space");
    assert!(fs.total_size().expect("total size") >= free);
}

#[test]
fn threads_share_one_open_file() {
    let directory = tempfile::tempdir().expect("directory");
    let content: Vec<u8> = (0..=u8::MAX).cycle().take(64 * 1024).collect();
    std::fs::write(directory.path().join("file"), &content).expect("write");
    let filesystem = DirFilesystem::new(directory.path());
    let file = filesystem
        .open("file")
        .and_then(OpenedTarget::into_file)
        .expect("open");
    std::thread::scope(|scope| {
        for thread in 0..8 {
            let (filesystem, file, content) = (&filesystem, &file, &content);
            scope.spawn(move || {
                let mut buffer = [0; 97];
                for step in 0..500 {
                    let start = (thread * 7919 + step * 131) % (content.len() - buffer.len());
                    let count = filesystem
                        .read_open_file(file, start as u64, &mut buffer)
                        .expect("read");
                    assert_eq!(buffer[..count], content[start..start + count]);
                }
            });
        }
    });
}

#[test]
fn threads_change_one_directory_and_one_file_at_the_same_time() {
    const THREADS: u64 = 8;
    const BLOCK: u8 = 97;
    let directory = tempfile::tempdir().expect("directory");
    let filesystem = DirFilesystem::new_writable(directory.path());
    let writer = filesystem.writer().expect("writable");
    let file = writer.create_file("shared").expect("create");
    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let file = &file;
            scope.spawn(move || {
                let data = [b'a' + u8::try_from(thread).expect("few threads"); BLOCK as usize];
                let own = format!("own-{thread}");
                for step in 0..50 {
                    let offset = (step * THREADS + thread) * u64::from(BLOCK);
                    let count = writer.write_open_file(file, offset, &data).expect("write");
                    assert_eq!(count, data.len());
                    drop(writer.create_file(&own).expect("create"));
                    writer.remove_file(&own).expect("remove");
                }
            });
        }
    });
    let content = std::fs::read(directory.path().join("shared")).expect("read");
    assert_eq!(content.len() as u64, 50 * THREADS * u64::from(BLOCK));
    for (block, thread) in content.chunks(usize::from(BLOCK)).zip((b'a'..b'i').cycle()) {
        assert!(block.iter().all(|&byte| byte == thread));
    }
}
