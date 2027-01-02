//! Requests that run at the same time.

use fsmnt_testkit::BlockingSource;
use fsmnt_vfs::{OpenedFile, TargetFilesystem};

use crate::images::{File, Image, files, images, open, open_writable, pattern, writable_images};

const THREADS: usize = 8;

fn open_file(volume: &dyn TargetFilesystem, path: &str) -> OpenedFile {
    volume
        .open(path)
        .expect("open a file")
        .into_file()
        .expect("a file")
}

fn read_all(volume: &dyn TargetFilesystem, file: &OpenedFile, step: usize) -> Vec<u8> {
    let mut content = Vec::new();
    let mut buffer = vec![0; step];
    loop {
        let offset = content.len() as u64;
        match volume.read_open_file(file, offset, &mut buffer) {
            Ok(0) => return content,
            Ok(count) => content.extend_from_slice(&buffer[..count]),
            Err(error) => panic!("{}: {error}", file.path()),
        }
    }
}

#[test]
fn threads_read_one_file_and_other_files_at_the_same_time() {
    for image in images() {
        let volume = image.open();
        let volume = &*volume;
        let mut files = files(volume);
        files.truncate(40);
        assert!(!files.is_empty(), "{}", image.name);
        let shared = open_file(volume, &files[0].path);
        std::thread::scope(|scope| {
            for thread in 0..THREADS {
                let (files, shared, name) = (&files, &shared, image.name);
                scope.spawn(move || {
                    let step = 700 + thread * 611;
                    let content = read_all(volume, shared, step);
                    assert!(content == files[0].content, "{name}: the shared handle");
                    for index in 0..files.len() {
                        let file = &files[(index + thread * 5) % files.len()];
                        let content = read_all(volume, &open_file(volume, &file.path), step);
                        assert!(content == file.content, "{name}: {}", file.path);
                    }
                });
            }
        });
    }
}

/// The place of the start of a file, if the image has its content in clear text
/// at the start of a sector, in one place.
fn place(image: &[u8], file: &File) -> Option<u64> {
    let start = &file.content[..file.content.len().min(512)];
    let mut places = image
        .as_chunks::<512>()
        .0
        .iter()
        .enumerate()
        .filter(|(_, sector)| sector.starts_with(start));
    let (sector, _) = places.next()?;
    places.next().is_none().then_some(sector as u64 * 512)
}

fn bytes_of(image: &Image) -> Vec<u8> {
    use fsmnt_device::ReadAt;

    let size = image.source.size().expect("the size");
    let mut bytes = vec![0; usize::try_from(size).expect("a small image")];
    image.source.read_exact_at(0, &mut bytes).expect("read");
    bytes
}

#[test]
fn a_request_goes_on_while_another_one_waits_for_the_drive() {
    for image in images() {
        let name = image.name;
        let bytes = bytes_of(&image);
        let (source, gate) = BlockingSource::new(image.source.clone());
        let volume = open(image.kind(), source).expect("open the image");
        let volume = &*volume;
        let files = files(volume);
        let mut placed = files
            .iter()
            .filter_map(|file| place(&bytes, file).map(|place| (file, place)));
        let Some((first, place)) = placed.next() else {
            assert_eq!(name, "ext4 with fscrypt", "the image needs a plain file");
            continue;
        };
        let handle = open_file(volume, &first.path);
        // The handle is in use already, so its caches exist.
        assert!(read_all(volume, &handle, 4096) == first.content, "{name}");

        let other = placed.next().map(|(file, _)| file);
        let (start, ()) = gate.finishes_during(
            place..place + 1,
            || {
                let mut start = [0; 512];
                let count = volume.read_open_file(&handle, 0, &mut start);
                (count.expect("read the start"), start)
            },
            || {
                if let Some(other) = other {
                    let content = volume.read(&other.path).expect("read another file");
                    assert!(content == other.content, "{name}: {}", other.path);
                }
                volume.read_dir("").expect("list the root");
                volume.metadata(&first.path).expect("read the metadata");
                // The same handle, at another position.
                let offset = first.content.len() / 2;
                let mut rest = [0; 16];
                if offset > 512 {
                    let count = volume.read_open_file(&handle, offset as u64, &mut rest);
                    assert_eq!(count.expect("read the middle"), 16, "{name}");
                    assert_eq!(rest, first.content[offset..][..16], "{name}");
                }
            },
        );
        assert_eq!(start.1[..start.0], first.content[..start.0], "{name}");
    }
}

#[test]
fn threads_read_open_files_that_a_writer_just_changed() {
    for image in writable_images() {
        let name = image.name;
        let mut volume =
            open_writable(image.kind(), image.source.clone()).expect("open for writes");
        let mut contents = [pattern(5, 9_000), pattern(6, 30_000)];
        let writer = volume.writer().expect("the volume can change");
        let handles = ["new", "directory/second file"].map(|path| {
            writer
                .create_file(path)
                .or_else(|_| writer.open_writable(path))
                .expect("open a file for writes")
        });
        for round in 0..20 {
            // No flush comes before the reads.
            let writer = volume.writer().expect("the volume can change");
            for (handle, content) in handles.iter().zip(&mut contents) {
                let more = pattern(round + 7, 900);
                content.extend_from_slice(&more);
                let offset = content.len() - more.len();
                let data = if round == 0 { &content[..] } else { &more };
                let offset = if round == 0 { 0 } else { offset as u64 };
                writer.write_open_file(handle, offset, data).expect("write");
            }
            let (volume, handles, contents) = (&*volume, &handles, &contents);
            std::thread::scope(|scope| {
                for thread in 0..THREADS {
                    scope.spawn(move || {
                        let index = thread % handles.len();
                        let content = read_all(volume, &handles[index], 1000 + thread * 333);
                        assert!(content == contents[index], "{name}: round {round}");
                    });
                }
            });
        }
    }
}
