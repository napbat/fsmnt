//! The state of the whole volume: what the writer refuses, and its marks.

use fs_ntfs::io::ReadCursor;
use fs_ntfs::{NtfsError, NtfsWriter};
use fsmnt_testkit::{SharedImage, checked_locks};

use crate::support::{Open, bytes, empty, time, with_file};

/// The offset of the flags in `$Volume` of an image with clusters of 4 KiB.
fn flags(image: &[u8]) -> usize {
    let table = u64::from_le_bytes(*image[48..].first_chunk().unwrap()) * 4096;
    let record = usize::try_from(table).unwrap() + 3 * 1024;
    let mut at = record + usize::from(u16::from_le_bytes([image[record + 20], image[record + 21]]));
    while image[at] != 0x70 {
        at += usize::from(u16::from_le_bytes([image[at + 4], image[at + 5]]));
    }
    at + 24 + 10
}

fn mirrored_flags(image: &[u8]) -> usize {
    let table = u64::from_le_bytes(*image[48..].first_chunk().unwrap()) * 4096;
    let mirror = u64::from_le_bytes(*image[56..].first_chunk().unwrap()) * 4096;
    flags(image) - usize::try_from(table).unwrap() + usize::try_from(mirror).unwrap()
}

fn refusal(image: &[u8]) -> NtfsError {
    let image = SharedImage::new(image.to_vec());
    NtfsWriter::new(&mut ReadCursor::new(&image), checked_locks()).expect_err("a refusal")
}

#[test]
fn a_volume_with_open_changes_is_refused() {
    let mut image = empty(4096);
    for at in [flags(&image), mirrored_flags(&image)] {
        image[at] = 1;
    }
    assert!(matches!(refusal(&image), NtfsError::VolumeDirty));
    for at in [flags(&image), mirrored_flags(&image)] {
        image[at] = 0;
        image[at - 2] = 1;
    }
    let error = refusal(&image);
    assert!(matches!(error, NtfsError::UnsupportedVersion { major: 1, .. }), "{error:?}");
}

#[test]
fn a_log_with_changes_is_refused() {
    let image = empty(4096);
    let log = with_file(&image, "$LogFile", |file, fs| {
        let data = file.data(fs, "").unwrap().unwrap();
        let value = data.to_attribute().unwrap().value(fs).unwrap();
        usize::try_from(value.data_position().value().unwrap().get()).unwrap()
    });
    let mut page = vec![0_u8; 4096];
    page[..4].copy_from_slice(b"RSTR");
    page[4..8].copy_from_slice(&[30, 0, 9, 0]);
    page[24] = 48;
    page[48] = 1;
    let mut changed = image.clone();
    changed[log..log + 4096].copy_from_slice(&page);
    assert!(matches!(refusal(&changed), NtfsError::LogNotClean));
    // The flag of a clean end.
    changed[log + 48 + 14] = 2;
    let open = Open::new(SharedImage::new(changed));
    drop(open.create("f", b"1"));
    let image = open.close();
    assert!(image[log..log + 8192].iter().all(|byte| *byte == 0xFF));
}

#[test]
fn a_hibernated_volume_is_refused() {
    let open = Open::empty(4096);
    drop(open.create("hiberfil.sys", b"HIBR and the memory of a computer"));
    assert!(matches!(refusal(&open.close()), NtfsError::Hibernated));
    let open = Open::empty(4096);
    drop(open.create("hiberfil.sys", &[0; 8192]));
    Open::new(SharedImage::new(open.close()));
}

#[test]
fn the_volume_is_dirty_between_the_first_change_and_the_end() {
    let open = Open::empty(4096);
    let at = flags(&open.image());
    assert_eq!(open.image()[at], 0);
    let file = open.create("f", b"1");
    assert_eq!(open.image()[at], 1);
    let fs = &mut open.fs();
    open.writer.finish(fs).expect("finish");
    assert_eq!(open.image()[at], 0);
    open.writer.write(fs, &file, 0, &[1; 9000], time(4)).expect("write");
    assert_eq!(open.image()[at], 1);
    drop(file);
    let image = open.close();
    assert_eq!(image[at], 0);
    assert_eq!(bytes(&SharedImage::new(image.clone())), image);
}

#[test]
fn system_files_do_not_change() {
    let open = Open::empty(4096);
    let fs = &mut open.fs();
    let system = |result: Result<(), NtfsError>| {
        assert!(matches!(result, Err(NtfsError::SystemFile)), "{result:?}");
    };
    system(open.writer.remove_file(fs, "$Bitmap", time(1)));
    system(open.writer.rename(fs, "$Extend/$Quota", "q", false, time(1)));
    system(open.writer.create_directory(fs, "$Extend/d", time(1)));
    let file = open.writer.open(fs, "$Bitmap").expect("open");
    system(open.writer.write(fs, &file, 0, b"1", time(1)).map(drop));
    system(open.writer.set_size(fs, &file, 0, time(1)));
}
