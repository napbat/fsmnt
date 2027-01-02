use std::io::ErrorKind;

use fsmnt_parser_core::io::{ReadAt as _, WriteAt as _};

use super::{ImageWriter, NewImage};
use crate::{ImageContainer as _, ImageError, ImageFormat, ImageReader, VhdError};

#[test]
fn a_new_image_reads_back_in_its_format() {
    let directory = tempfile::tempdir().expect("temp dir");
    for (name, new) in [
        ("a.img", NewImage::new(ImageFormat::Raw, 4096)),
        ("a.vhd", NewImage::new(ImageFormat::Vhd, 4096)),
        ("fixed.vhd", NewImage::new(ImageFormat::Vhd, 4096).fixed()),
        ("a.vhdx", NewImage::new(ImageFormat::Vhdx, 4096)),
        (
            "large-sectors.vhdx",
            NewImage::new(ImageFormat::Vhdx, 4096).with_sector_size(4096),
        ),
    ] {
        let format = new.format;
        let path = directory.path().join(name);
        let image = ImageWriter::create(&path, &new).expect("create");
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

        let error = ImageWriter::create(&path, &new).expect_err("it exists");
        assert!(
            matches!(error.reason(), ImageError::Io(error) if error.kind() == ErrorKind::AlreadyExists),
            "{error:?}"
        );
    }
}

#[test]
fn an_impossible_image_is_refused_and_leaves_no_file() {
    let directory = tempfile::tempdir().expect("temp dir");
    let path = directory.path().join("new");
    let refuse = |new: NewImage| {
        let error = ImageWriter::create(&path, &new).expect_err("refused");
        assert!(!path.exists());
        error
    };
    let error = refuse(NewImage::new(ImageFormat::Ewf, 512));
    assert!(
        matches!(error.reason(), ImageError::ReadOnlyFormat(ImageFormat::Ewf)),
        "{error:?}"
    );
    let error = refuse(NewImage::new(ImageFormat::Vhd, 100));
    assert!(
        matches!(
            error.reason(),
            ImageError::Vhd(VhdError::InvalidLength(100))
        ),
        "{error:?}"
    );
    for new in [
        NewImage::new(ImageFormat::Vhdx, 100),
        NewImage::new(ImageFormat::Vhdx, 512).fixed(),
        NewImage::new(ImageFormat::Vhdx, 512).with_sector_size(4096),
    ] {
        let error = refuse(new);
        assert!(
            matches!(error.reason(), ImageError::InvalidOptions { .. }),
            "{error:?}"
        );
    }

    let path = directory.path().join("disk.E01");
    std::fs::write(&path, b"EVF\x09\x0d\x0a\xff\x00").expect("file");
    let error = ImageWriter::open(&path).expect_err("refused");
    assert!(
        matches!(error.reason(), ImageError::ReadOnlyFormat(ImageFormat::Ewf)),
        "{error:?}"
    );
}

#[test]
fn a_child_keeps_its_changes_and_its_parent() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (top, bottom) = (
        directory.path().join("top"),
        directory.path().join("bottom"),
    );
    for path in [&top, &bottom] {
        std::fs::create_dir(path).expect("directory");
    }
    for format in [ImageFormat::Vhd, ImageFormat::Vhdx] {
        let name = |directory: &std::path::Path, name: &str| {
            directory.join(format!("{name}.{format}").to_lowercase())
        };
        let (base, child) = (name(&bottom, "base"), name(&top, "child"));
        let image = ImageWriter::create(&base, &NewImage::new(format, 1 << 20)).expect("base");
        image.write_all_at(0, &[1; 2048]).expect("write");
        image.finish().expect("finish");
        let before = std::fs::read(&base).expect("base");

        let grandchild = name(directory.path(), "grandchild");
        for (path, parent, value) in [(&child, &base, 2), (&grandchild, &child, 3)] {
            let image = ImageWriter::create_child(path, parent).expect("child");
            image.write_all_at(700 * value, &[3; 100]).expect("write");
            image.finish().expect("finish");
        }
        // A writer also finds the chain again.
        let image = ImageWriter::open(&grandchild).expect("open");
        image.write_all_at(0, &[9]).expect("write");
        drop(image);
        assert!(std::fs::read(&base).expect("base") == before);
        let mut media = [0; 2100];
        let image = ImageReader::open(&grandchild).expect("read");
        image.read_exact_at(0, &mut media).expect("media");
        let mut expected = [1; 2100];
        expected[0] = 9;
        expected[1400..1500].fill(3);
        expected[2048..].fill(0);
        assert!(media == expected, "{format}");

        // The time of the file tells about the change of a VHD.
        let image = ImageWriter::open(&base).expect("base");
        image.write_all_at(0, &[5]).expect("write");
        image.finish().expect("finish");
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let file = std::fs::File::options().write(true).open(&base);
        file.and_then(|file| file.set_modified(later))
            .expect("time");
        for error in [
            ImageWriter::open(&child).map(drop).expect_err("changed"),
            ImageReader::open(&child).map(drop).expect_err("changed"),
        ] {
            let ImageError::ParentNotFound(search) = error.reason() else {
                panic!("{error:?}");
            };
            assert!(
                matches!(
                    search.tried()[0].reason(),
                    ImageError::ParentChanged | ImageError::ParentMismatch
                ),
                "{search:?}"
            );
        }
    }
}

/// Windows can store holes only in a file with this attribute, and attaches no
/// VHD that has it.
#[cfg(windows)]
#[test]
fn only_a_raw_image_is_a_sparse_file() {
    use std::os::windows::fs::MetadataExt as _;

    const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x200;

    let directory = tempfile::tempdir().expect("temporary directory");
    for (format, is_sparse) in [
        (ImageFormat::Raw, true),
        (ImageFormat::Vhd, false),
        (ImageFormat::Vhdx, false),
    ] {
        let path = directory.path().join(format.to_string());
        ImageWriter::create(&path, &NewImage::new(format, 1 << 20)).expect("new image");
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
    let first =
        ImageWriter::create(&path, &NewImage::new(ImageFormat::Raw, 1 << 20)).expect("new image");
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
