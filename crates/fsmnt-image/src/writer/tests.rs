use std::io::ErrorKind;

use fsmnt_parser_core::io::{ReadAt as _, WriteAt as _};

use super::ImageWriter;
use crate::{ImageContainer as _, ImageError, ImageFormat, ImageReader, VhdError};

#[test]
fn a_new_image_reads_back_in_its_format() {
    let directory = tempfile::tempdir().expect("temp dir");
    for (name, format) in [("a.img", ImageFormat::Raw), ("a.vhd", ImageFormat::Vhd)] {
        let path = directory.path().join(name);
        let image = ImageWriter::create(&path, format, 4096).expect("create");
        let error = image
            .write_all_at(4090, b"12345678")
            .expect_err("past the end");
        assert_eq!(error.kind(), ErrorKind::WriteZero);
        image.finish().expect("store");

        // The second writer keeps the content.
        let image = ImageWriter::open(&path).expect("open again");
        assert_eq!((image.format(), image.len()), (format, 4096));
        image.write_all_at(0, b"start").expect("write");
        drop(image);

        let image = ImageReader::open(&path).expect("read");
        assert_eq!((image.format(), image.len()), (format, 4096), "{name}");
        let mut media = vec![0xff; 4096];
        image.read_exact_at(0, &mut media).expect("media");
        let mut expected = vec![0; 4096];
        expected[..5].copy_from_slice(b"start");
        expected[4090..].copy_from_slice(b"123456");
        assert!(media == expected, "{name}");

        let error = ImageWriter::create(&path, format, 512).expect_err("it exists");
        assert!(
            matches!(error.reason(), ImageError::Io(error) if error.kind() == ErrorKind::AlreadyExists),
            "{error:?}"
        );
    }
}

#[test]
fn a_format_without_a_writer_is_refused_and_leaves_no_file() {
    let directory = tempfile::tempdir().expect("temp dir");
    let path = directory.path().join("new");
    for format in [ImageFormat::Ewf, ImageFormat::Vhdx] {
        let error = ImageWriter::create(&path, format, 512).expect_err("refused");
        assert!(
            matches!(error.reason(), ImageError::ReadOnlyFormat(found) if *found == format),
            "{error:?}"
        );
    }
    let error = ImageWriter::create(&path, ImageFormat::Vhd, 100).expect_err("refused");
    assert!(
        matches!(
            error.reason(),
            ImageError::Vhd(VhdError::InvalidLength(100))
        ),
        "{error:?}"
    );
    assert!(!path.exists());

    let path = directory.path().join("disk.vhdx");
    std::fs::write(&path, b"vhdxfile").expect("file");
    let error = ImageWriter::open(&path).expect_err("refused");
    assert!(
        matches!(
            error.reason(),
            ImageError::ReadOnlyFormat(ImageFormat::Vhdx)
        ),
        "{error:?}"
    );
}

/// Windows can store holes only in a file with this attribute, and attaches no
/// VHD that has it.
#[cfg(windows)]
#[test]
fn only_a_raw_image_is_a_sparse_file() {
    use std::os::windows::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x200;

    let directory = tempfile::tempdir().expect("temporary directory");
    for (format, is_sparse) in [(ImageFormat::Raw, true), (ImageFormat::Vhd, false)] {
        let path = directory.path().join(format.to_string());
        ImageWriter::create(&path, format, 1 << 20).expect("new image");
        let attributes = std::fs::metadata(&path)
            .expect("metadata")
            .file_attributes();
        assert_eq!(
            attributes & FILE_ATTRIBUTE_SPARSE_FILE != 0,
            is_sparse,
            "{format}"
        );
    }
}

#[test]
fn an_image_has_one_writer_at_a_time() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("disk.img");
    let first = ImageWriter::create(&path, ImageFormat::Raw, 1 << 20).expect("new image");
    let error = ImageWriter::open(&path).expect_err("the image is in use");
    assert!(matches!(error.reason(), ImageError::InUse), "{error:?}");
    // A program that reads waits for the one that is about to finish.
    let finish = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        first.finish().expect("finish");
    });
    ImageReader::open(&path).expect("the writer finished");
    ImageWriter::open(&path).expect("the image is free");
    finish.join().expect("the other program");
}
