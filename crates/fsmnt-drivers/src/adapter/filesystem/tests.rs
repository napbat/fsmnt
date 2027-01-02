//! Tests of the handles, with a format in memory.

use core::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_parser_core::io;

use super::*;

/// Counts the lookups. A path is its own content, and `d` is a directory.
#[derive(Debug, Default)]
struct Names {
    resolved: AtomicUsize,
}

#[derive(Debug, thiserror::Error)]
#[error("damaged")]
struct Damaged;

impl FormatError for Damaged {
    fn at(self, _path: &str) -> FsError {
        FsError::format(self)
    }
}

impl Format for Names {
    type Node = String;
    type Stream = ();
    type Error = Damaged;

    fn resolve(&self, path: &str) -> FsResult<String> {
        self.resolved.fetch_add(1, Ordering::Relaxed);
        match path {
            "missing" => Err(FsError::NotFound(path.into())),
            "broken" => Err(FsError::Io(io::ErrorKind::InvalidData.into())),
            _ => Ok(path.into()),
        }
    }

    fn kind(&self, node: &String, _path: &str) -> FsResult<NodeKind> {
        Ok(NodeKind::directory_or_file(node == "d"))
    }

    fn metadata(&self, node: &String, _path: &str) -> FsResult<FsMetadata> {
        Ok(FsMetadata {
            is_dir: node == "d",
            ..FsMetadata::default()
        })
    }

    fn list(&self, _node: &String, _path: &str) -> FsResult<Vec<FsEntry>> {
        Ok(Vec::new())
    }

    fn open_stream(&self, node: &String, path: &str) -> FsResult<()> {
        match node.as_str() {
            "d" => Err(FsError::NotAFile(path.into())),
            _ => Ok(()),
        }
    }

    fn length(node: &String, _stream: &()) -> u64 {
        match node.as_str() {
            "lie" => u64::MAX / 4,
            name => name.len() as u64,
        }
    }

    fn read_at(
        &self,
        node: &String,
        _stream: &(),
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize, Damaged> {
        if node == "damaged" {
            return Err(Damaged);
        }
        let start = usize::try_from(offset).expect("a small offset");
        let rest = node.as_bytes().get(start..).unwrap_or_default();
        // Parsers can return less than the caller asked for.
        let count = rest.len().min(buffer.len()).min(2);
        buffer[..count].copy_from_slice(&rest[..count]);
        Ok(count)
    }

    fn total_size(&self) -> Option<u64> {
        None
    }

    fn volume_uuid(&self) -> Option<String> {
        None
    }
}

fn names() -> FormatFilesystem<Names> {
    FormatFilesystem::from_format(Names::default()).expect("memory")
}

#[test]
fn a_handle_resolves_its_path_one_time() {
    let fs = names();
    let file = fs.open("a file").expect("open").into_file();
    let file = file.expect("a file");
    for _ in 0..3 {
        fs.read_open_file(&file, 0, &mut [0; 2]).expect("read");
    }
    assert_eq!(fs.format.resolved.load(Ordering::Relaxed), 1);
}

#[test]
fn only_a_missing_path_is_no_error_for_a_question() {
    let fs = names();
    assert!(!fs.try_is_dir("missing").expect("a missing path"));
    assert!(matches!(fs.try_exists("broken"), Err(FsError::Io(_))));
}

#[test]
fn a_handle_keeps_its_state_and_rejects_another_filesystem() {
    let fs = names();
    let file = fs.open("name").expect("open").into_file().expect("a file");
    fs.metadata("other").expect("metadata");
    let mut buffer = [0; 2];
    assert_eq!(fs.read_open_file(&file, 1, &mut buffer).expect("read"), 2);
    assert_eq!(&buffer, b"am");

    let foreign = OpenedFile::new("name", FsMetadata::default(), ()).expect("memory");
    assert!(matches!(
        fs.read_open_file(&foreign, 0, &mut buffer),
        Err(FsError::ForeignHandle)
    ));
}

#[test]
fn a_false_length_does_not_allocate_it() {
    assert_eq!(
        names().read("lie").expect("the content that is there"),
        b"lie"
    );
}

#[test]
fn the_error_of_the_parser_stays() {
    let Err(FsError::Format(error)) = names().read("damaged") else {
        panic!("a damaged file must not read");
    };
    assert!(error.is::<Damaged>());
}
