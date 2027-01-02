//! Compares each file of an image with what the kernel showed.

use std::collections::{BTreeMap, BTreeSet};

use fs_f2fs::io::{NoProgress, ReadAt};
use fs_f2fs::{F2fs, F2fsError, F2fsFile, F2fsFileType, F2fsRecord, F2fsTimestamp};
use fsmnt_parser_core::bytes::le_u64;
use sha2::{Digest, Sha256};

use crate::fixture::{self, Expected, Manifest};

fn nanoseconds(time: F2fsTimestamp) -> i64 {
    time.seconds * 1_000_000_000 + i64::from(time.nanoseconds)
}

/// Which values an image can have.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    /// The kernel made the image, and the manifest comes from it.
    Kernel,
    /// As [`Kernel`](Self::Kernel), but the kernel recovered the volume for the manifest.
    /// That changed the times of the directories, and a truncated file kept old blocks
    /// after its end.
    Recovered,
    /// As [`Kernel`](Self::Kernel), but without the keys.
    Locked,
    /// `sload.f2fs` copied a directory, and the manifest comes from this directory.
    Tool,
}

fn content<R: ReadAt>(volume: &F2fs<R>, inode: u32, expected: &[u8]) -> Vec<u8> {
    let file = volume.open_file(inode).expect("open a file");
    if file.inode().size() > 1 << 30 {
        return sparse_content(volume, &file, expected);
    }
    // A prime number, so that the reads start at each place in a block.
    let mut buffer = vec![0; 262_147];
    let mut hash = Sha256::new();
    let mut offset = 0;
    loop {
        let count = file
            .read_at(volume, offset, &mut buffer)
            .expect("read a file");
        if count == 0 {
            break hash.finalize().to_vec();
        }
        hash.update(&buffer[..count]);
        offset += count as u64;
    }
}

/// Reads only the data of a sparse file, and a part of the holes around it. The manifest
/// has the places of the data before the hash.
fn sparse_content<R: ReadAt>(volume: &F2fs<R>, file: &F2fsFile, expected: &[u8]) -> Vec<u8> {
    const HOLE: usize = 10_000;
    let places = &expected[..expected.len() - 32];
    let mut hash = Sha256::new();
    let (places_read, _) = places.as_chunks::<16>();
    assert!(places_read.len() > 4, "the file has data below each node");
    for place in places_read {
        let [offset, length] = [0, 8].map(|at| le_u64(place, at));
        let length = usize::try_from(length).expect("the data is small");
        let before = usize::try_from(offset).unwrap_or(HOLE).min(HOLE);
        let mut buffer = vec![1; before + length + HOLE];
        let count = file
            .read_at(volume, offset - before as u64, &mut buffer)
            .expect("read a sparse file");
        let (hole, rest) = buffer[..count].split_at(before);
        let (data, after) = rest.split_at(length);
        assert!(hole.iter().chain(after).all(|byte| *byte == 0));
        hash.update(data);
    }
    [places, &hash.finalize()].concat()
}

fn check_metadata(path: &str, inode: &fs_f2fs::F2fsInode, expected: &Expected, source: Source) {
    assert_eq!(inode.mode(), expected.mode, "{path}");
    assert_eq!(inode.uid(), expected.uid, "{path}");
    assert_eq!(inode.gid(), expected.gid, "{path}");
    let is_directory = inode.file_type() == F2fsFileType::Directory;
    let modified = nanoseconds(inode.modified());
    if source == Source::Tool {
        if !is_directory {
            assert_eq!(inode.size(), expected.size, "{path}");
        }
        if path != "." {
            assert_eq!(modified, expected.times[1], "{path}");
        }
        return;
    }
    assert_eq!(inode.links(), expected.links, "{path}");
    assert_eq!(inode.number(), expected.inode, "{path}");
    if !(inode.is_encrypted() && inode.file_type() == F2fsFileType::SymbolicLink) {
        assert_eq!(inode.size(), expected.size, "{path}");
    }
    let times = [inode.accessed(), inode.modified(), inode.changed()].map(nanoseconds);
    if !(is_directory && source == Source::Recovered) {
        assert_eq!(times, expected.times, "{path}");
    }
    let created = inode.created().map_or(0, |time| time.seconds);
    assert_eq!(created, expected.birth, "{path}");
    assert_eq!(inode.project(), expected.project, "{path}");
    // The kernel adds the bytes in the inode, which are not a block.
    if expected.blocks % 8 == 0 && source != Source::Recovered {
        assert_eq!(inode.allocated_size(), expected.blocks * 512, "{path}");
    }
    let device = inode.device().map_or(0, |(major, minor)| {
        // `makedev` of Linux.
        let (major, minor) = (u64::from(major), u64::from(minor));
        minor & 0xFF | (major & 0xFFF) << 8 | (minor & !0xFF) << 12
    });
    assert_eq!(device, expected.device, "{path}");
}

fn check<R: ReadAt>(volume: &F2fs<R>, manifest: &Manifest, source: Source) {
    let mut missing: BTreeSet<&[u8]> = manifest.keys().map(Vec::as_slice).collect();
    for (bytes, number) in fixture::walk(volume) {
        let path = bytes.escape_ascii().to_string();
        let expected = match manifest.get(&bytes) {
            Some(expected) => expected,
            None if source == Source::Locked && !path.starts_with("crypt-") => continue,
            None if source == Source::Tool && path == "lost+found" => continue,
            None => panic!("the kernel does not show {path}"),
        };
        missing.remove(bytes.as_slice());
        let inode = volume.inode(number).expect("read an inode");
        check_metadata(&path, &inode, expected, source);
        if path != "." {
            let names = bytes.split(|byte| *byte == b'/');
            assert_eq!(volume.resolve_path(names).expect(&path), number, "{path}");
        }

        match (inode.file_type(), &expected.content) {
            #[cfg(not(feature = "zstd"))]
            (F2fsFileType::Regular, Some(_))
                if inode.compression() == Some(fs_f2fs::F2fsCompression::Zstd) =>
            {
                let file = volume.open_file(number).expect("open a file");
                let error = file.read_all(volume).expect_err("there is no decoder");
                assert!(matches!(error, F2fsError::ZstdDisabled), "{error}");
            }
            (F2fsFileType::Regular, Some(hash)) => {
                assert_eq!(&content(volume, number, hash), hash, "{path}");
            }
            (F2fsFileType::Regular, None) => {
                let error = volume.open_file(number).expect_err("there is no key");
                assert!(
                    matches!(error, F2fsError::MissingFscryptKey { .. }),
                    "{error}"
                );
            }
            (F2fsFileType::SymbolicLink, Some(target)) => {
                assert_eq!(
                    &volume.read_link(number).expect("a target"),
                    target,
                    "{path}"
                );
            }
            (_, content) => assert!(content.is_none(), "{path}"),
        }
        let attributes = volume.xattrs(number).expect("read attributes");
        let attributes: BTreeMap<_, _> = attributes
            .iter()
            .filter_map(|attribute| {
                let name = [attribute.prefix()?.as_bytes(), attribute.name()].concat();
                Some((name, attribute.value().to_vec()))
            })
            .collect();
        assert_eq!(attributes, expected.attributes, "{path}");
    }
    let missing: Vec<_> = missing
        .iter()
        .map(|path| path.escape_ascii().to_string())
        .collect();
    assert!(missing.is_empty(), "the volume does not show {missing:?}");
    check_scan(volume);
}

/// The scan must find the same names and inodes as the walk through the tree.
fn check_scan<R: ReadAt>(volume: &F2fs<R>) {
    let mut inodes = BTreeMap::new();
    let mut names = BTreeMap::<u32, Vec<(Vec<u8>, u32)>>::new();
    let unreadable = volume.scan(&mut NoProgress, |record| match record {
        F2fsRecord::Inode(inode) => {
            assert_eq!(inodes.insert(inode.number(), inode), None);
        }
        F2fsRecord::Name {
            directory,
            name,
            inode,
            ..
        } => names
            .entry(directory)
            .or_default()
            .push((name.to_vec(), inode)),
    });
    assert_eq!(unreadable.expect("scan the volume"), 0);

    let mut found = vec![(b".".to_vec(), fs_f2fs::F2FS_ROOT_INODE)];
    let mut pending = vec![(Vec::new(), fs_f2fs::F2FS_ROOT_INODE)];
    while let Some((path, directory)) = pending.pop() {
        for (name, number) in names.remove(&directory).unwrap_or_default() {
            let mut path: Vec<u8> = path.clone();
            if !path.is_empty() {
                path.push(b'/');
            }
            path.extend_from_slice(&name);
            if inodes[&number].file_type() == F2fsFileType::Directory {
                pending.push((path.clone(), number));
            }
            found.push((path, number));
        }
    }
    assert!(names.is_empty(), "a directory has no name");
    found.sort();
    let mut expected = fixture::walk(volume);
    expected.sort();
    assert!(found == expected, "the scan and the walk do not agree");
    for (_, number) in expected {
        assert_eq!(volume.inode(number).expect("an inode"), inodes[&number]);
    }
}

fn check_image(name: &str, source: Source) {
    let Some(image) = fixture::image(name) else {
        return;
    };
    let volume = fixture::open(&image);
    assert_eq!(volume.recovery().damaged, 0);
    check(&volume, &fixture::manifest(name), source);
}

#[test]
fn each_kind_of_file_is_as_the_kernel_shows_it() {
    check_image("features", Source::Kernel);
}

#[test]
fn encrypted_files_without_a_key_are_as_the_kernel_shows_them() {
    let volume = F2fs::new(fixture::features()).expect("open the image");
    check(
        &volume,
        &fixture::manifest("features-locked"),
        Source::Locked,
    );
}

#[test]
fn a_volume_after_an_unclean_stop_is_as_the_kernel_recovers_it() {
    check_image("unclean", Source::Recovered);
    check_image("unclean-plain", Source::Recovered);
}

#[test]
fn a_volume_over_two_devices_has_all_files() {
    let parts = ["devices-1", "devices-2"].map(fixture::image);
    let volume = fixture::from_parts(parts.to_vec()).expect("open both parts");
    check(&volume, &fixture::manifest("devices"), Source::Kernel);
}

#[test]
fn names_with_hctr2_are_as_the_kernel_shows_them() {
    check_image("hctr2", Source::Kernel);
    let image = fixture::image("hctr2").expect("Git tracks this fixture");
    let volume = F2fs::new(image).expect("open the image");
    check(&volume, &fixture::manifest("hctr2-locked"), Source::Locked);
}

#[test]
fn the_nodes_of_a_device_show_its_place() {
    let [first, second] = ["devices-1", "devices-2"]
        .map(|name| fixture::image(name).expect("Git tracks this fixture"));
    let find = |candidate: &[u8]| F2fs::find_device(&first[..], candidate).expect("search");
    assert_eq!(find(&second), Some(1));
    assert_eq!(find(&second[..second.len() / 2]), None);
    assert_eq!(find(&vec![0; second.len()]), None);
    assert_eq!(find(fixture::features()), None);
}

#[test]
fn a_volume_with_blocks_of_16_kib_has_all_files() {
    check_image("block-16k", Source::Tool);
    check_image("block-16k-packed", Source::Tool);
}

#[test]
fn a_read_only_volume_has_all_files() {
    check_image("read-only", Source::Kernel);
}

#[test]
fn a_large_volume_has_all_files() {
    for name in ["large", "plain", "zoned"] {
        check_image(name, Source::Kernel);
    }
}
