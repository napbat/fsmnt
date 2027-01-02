//! Pools that `testdata/make-pools.ps1` makes on a PC with Windows.
//!
//! The variable `FSMNT_STORAGE_POOLS` has the directory that the script got. Without
//! it, the test does nothing. Each pool has a directory with its disks (`*.vhdx`).
//! `blocks.txt` has the SHA-256 of each 16 MiB of the virtual disk as Windows read it,
//! and `layout.txt` has the number of disks that can be missing.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fsmnt_device::{AssembledVolume, DeviceMember, SourceMemberId};
use fsmnt_image::ImageReader;
use fsmnt_parser_core::io::ReadAt;
use nt_storage_spaces::{Disk, Feature, Member, SpacesError, volumes};
use sha2::{Digest, Sha256};

const BLOCK: usize = 16 << 20;

fn lines(path: &Path) -> Vec<String> {
    let text = fs::read_to_string(path).expect("a file of the script");
    let lines = text.trim_start_matches('\u{FEFF}').lines();
    lines.map(str::to_owned).collect()
}

fn disks(directory: &Path) -> Vec<Arc<ImageReader>> {
    let files = fs::read_dir(directory).expect("the directory of a pool");
    let mut paths: Vec<PathBuf> = files
        .map(|file| file.expect("a file").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "vhdx")
        })
        .collect();
    paths.sort();
    let open = |path: &PathBuf| Arc::new(ImageReader::open(path).expect("a VHDX"));
    paths.iter().map(open).collect()
}

/// Reads the whole virtual disk, and returns the first block that is not the one of
/// Windows.
fn wrong_block(volume: &AssembledVolume, expected: &[String]) -> Option<usize> {
    let mut buffer = vec![0; BLOCK];
    assert_eq!(
        volume.length().div_ceil(BLOCK as u64),
        expected.len() as u64
    );
    expected.iter().enumerate().position(|(index, expected)| {
        let start = index as u64 * BLOCK as u64;
        let length = (volume.length() - start).min(BLOCK as u64);
        let bytes = &mut buffer[..usize::try_from(length).expect("at most a block")];
        volume.read_exact_at(start, bytes).expect("a block");
        // The hash has 32 bytes.
        let digest = Sha256::digest(&*bytes);
        let digits = expected.trim().as_bytes().as_chunks::<2>().0;
        let is_same = digest.iter().zip(digits).all(|(byte, digits)| {
            let digits = str::from_utf8(digits).expect("a hash");
            u8::from_str_radix(digits, 16) == Ok(*byte)
        });
        digits.len() != digest.len() || !is_same
    })
}

fn check_pool(directory: &Path) {
    let name = directory.display();
    let redundancy: usize = lines(&directory.join("layout.txt"))[0]
        .trim()
        .parse()
        .expect("a number");
    let blocks = lines(&directory.join("blocks.txt"));
    let images = disks(directory);
    let members: Vec<Member> = images
        .iter()
        .map(|image| {
            let member = Member::read(&**image, image.len(), 512);
            member.expect("good metadata").expect("a disk of a pool")
        })
        .collect();
    let all = 0..images.len();
    let without: Vec<Option<usize>> = if redundancy == 0 {
        vec![None]
    } else {
        std::iter::once(None).chain(all.map(Some)).collect()
    };
    for missing in without {
        let there = || (0..images.len()).filter(|index| Some(*index) != missing);
        let disks: Vec<Disk<'_>> = there()
            .map(|index| Disk {
                member: &members[index],
                reader: &*images[index],
            })
            .collect();
        let volume = match volumes(&disks) {
            Ok(mut volumes) => volumes.remove(0).volume,
            Err(SpacesError::Unsupported(Feature::DoubleParity)) => {
                eprintln!("{name}: a dual parity has no map");
                return;
            }
            Err(error) => panic!("{name}: {error}"),
        };
        let members = there().map(|index| {
            let id = SourceMemberId::Synthetic("disk".into());
            let image = Arc::clone(&images[index]);
            let length = image.len();
            Some(DeviceMember::new(id, Box::new(image), length, 512).expect("a sector size"))
        });
        let volume = AssembledVolume::new_incomplete(volume.map, members.collect());
        let wrong = wrong_block(&volume.expect("a valid map"), &blocks);
        assert_eq!(wrong, None, "{name} without the disk {missing:?}");
        eprintln!(
            "{name} without the disk {missing:?}: {} blocks",
            blocks.len()
        );
    }
}

#[test]
fn pools_of_this_pc_have_the_bytes_that_windows_read() {
    let Some(root) = std::env::var_os("FSMNT_STORAGE_POOLS") else {
        eprintln!("FSMNT_STORAGE_POOLS is not set");
        return;
    };
    let mut count = 0;
    for entry in fs::read_dir(root).expect("the directory of the script") {
        let path = entry.expect("an entry").path();
        // The script writes this file last.
        if path.join("blocks.txt").is_file() {
            check_pool(&path);
            count += 1;
        }
    }
    assert!(count > 0, "the directory has no pool");
}
