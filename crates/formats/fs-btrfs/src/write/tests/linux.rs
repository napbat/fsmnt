//! Volumes that Linux and the writer change. `testdata/check-with-linux.sh` runs these
//! tests between the steps of Linux.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use fsmnt_testkit::{Random, SharedImage, checked_locks};
use sha2::{Digest, Sha256};

use super::check::check;
use super::crash::volumes_after_a_crash;
use super::format::LAYOUTS;
use super::model::{Content, Model, Runner, time};
use super::volume::read;
use crate::io::ReadAt;
use crate::{Btrfs, BtrfsError, BtrfsWriter};

fn directory() -> PathBuf {
    let directory = std::env::var_os("FSMNT_BTRFS_IMAGES").expect("the directory of the volumes");
    PathBuf::from(directory)
}

fn steps() -> usize {
    let steps = std::env::var("FSMNT_BTRFS_STEPS").expect("the number of operations");
    steps.parse().expect("a number")
}

fn load(directory: &Path) -> Vec<SharedImage> {
    let paths = (0..).map(|index| directory.join(format!("{index}.img.zst")));
    let files = paths.map_while(|path| std::fs::File::open(path).ok());
    let images = files.map(|file| ::zstd::stream::decode_all(file).expect("decompress"));
    images.map(SharedImage::new).collect()
}

fn store(directory: &Path, images: &[SharedImage]) {
    std::fs::create_dir_all(directory).expect("make the directory");
    for (index, image) in images.iter().enumerate() {
        let size = usize::try_from(image.size().expect("size")).expect("a small image");
        let mut bytes = vec![0; size];
        image.read_exact_at(0, &mut bytes).expect("read");
        let bytes = ::zstd::stream::encode_all(&bytes[..], 1).expect("compress");
        let path = directory.join(format!("{index}.img.zst"));
        std::fs::write(path, bytes).expect("write the image");
    }
}

fn hex(data: &[u8], length: usize) -> String {
    let mut text = format!("{:x}", Sha256::digest(data));
    text.truncate(length);
    text
}

/// The lines that `guest.py` also makes.
fn list(model: &Model) -> Vec<String> {
    let paths = model.paths();
    let mut links: BTreeMap<usize, usize> = BTreeMap::new();
    for (_, index) in &paths {
        *links.entry(*index).or_default() += 1;
    }
    let describe = |(path, index): &(String, usize)| {
        let object = &model.objects[*index];
        let content: &[u8] = match &object.content {
            Content::File(data) | Content::Link(data) => data,
            Content::Directory(_) => &[],
        };
        let attributes: Vec<_> = object
            .attributes
            .iter()
            .filter(|(name, _)| name.starts_with("user."))
            .map(|(name, value)| format!("{name}={}", hex(value, 16)))
            .collect();
        let mut line = String::new();
        let (uid, gid) = object.owner;
        let modified = object.modified;
        write!(
            line,
            "{:o} {uid}:{gid} {}.{} {} {} {} [{}] {path}",
            object.mode,
            modified.seconds(),
            modified.nanoseconds(),
            links[index],
            content.len(),
            hex(content, 64),
            attributes.join(",")
        )
        .expect("write to a string");
        line
    };
    let mut list: Vec<_> = paths.iter().map(describe).collect();
    list.sort();
    list
}

/// Compares the subvolumes with the lists of Linux, and returns them.
fn compare(directory: &Path, images: &[SharedImage]) -> Vec<(u64, Model)> {
    let mut models = Vec::new();
    for entry in std::fs::read_dir(directory).expect("list") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|extension| extension != "txt") {
            continue;
        }
        let number = path.file_stem().and_then(|stem| stem.to_str());
        let number = number
            .and_then(|number| number.parse().ok())
            .expect("a number");
        let model = read(images, number);
        let expected = std::fs::read_to_string(&path).expect("read the list");
        let mut expected: Vec<_> = expected.lines().map(str::to_owned).collect();
        expected.sort();
        let found = list(&model);
        let only = |left: &[String], right: &[String]| -> Vec<String> {
            let lines = left.iter().filter(|line| !right.contains(line));
            lines.take(5).cloned().collect()
        };
        assert!(
            expected == found,
            "{}: Linux {:#?}, here {:#?}",
            path.display(),
            only(&expected, &found),
            only(&found, &expected)
        );
        models.push((number, model));
    }
    models.sort_by_key(|(number, _)| *number);
    models
}

fn store_lists(directory: &Path, models: &[(u64, Model)]) {
    for (number, model) in models {
        let text = list(model).join("\n") + "\n";
        std::fs::write(directory.join(format!("{number}.txt")), text).expect("write the list");
    }
}

fn is_read_only(images: &[SharedImage], subvolume: u64) -> bool {
    let volume = BtrfsWriter::with_subvolume(images.to_vec(), subvolume, checked_locks());
    let handle = volume.as_ref().expect("open").open("").expect("the root");
    let result = volume
        .expect("open")
        .set_xattr(&handle, "user.test", None, time(1));
    match result {
        Err(BtrfsError::ReadOnlySubvolume) => true,
        Err(BtrfsError::NotFound) => false,
        result => panic!("{result:?}"),
    }
}

/// Changes each subvolume, and adds snapshots.
fn change(images: &[SharedImage], models: &mut Vec<(u64, Model)>, seed: u64, steps: usize) {
    for round in 0..models.len() {
        let (number, model) = models[round].clone();
        if is_read_only(images, number) {
            continue;
        }
        let volume = BtrfsWriter::with_subvolume(images.to_vec(), number, checked_locks());
        let volume = volume.expect("open");
        let mut runner = Runner::new(&volume, model, seed * 100 + round as u64);
        runner.names = 40;
        runner.largest = [30_000, 300_000][round % 2];
        let step = |runner: &mut Runner<'_, SharedImage>| match runner.step() {
            Ok(()) => {}
            // Much free space and this error do not go together.
            Err(BtrfsError::DiskFull) if volume.space().free < 16 << 20 => {}
            Err(error) => panic!("{seed}, subvolume {number}: {error:?}"),
        };
        for _ in 0..steps {
            step(&mut runner);
        }
        if round == 0 {
            let now = time(3);
            let id = volume.create_snapshot("", "own snapshot", false, [77; 16], now);
            models.push((id.expect("snapshot"), runner.model.clone()));
            runner.model.objects[0].modified = now;
            for _ in 0..steps / 4 {
                step(&mut runner);
            }
        }
        let now = runner.close();
        models[round].1 = runner.model;
        volume.finish(now).expect("finish");
    }
}

#[test]
#[ignore = "only for check-with-linux.sh"]
fn changes_the_volumes_of_linux() {
    let steps = steps();
    for (seed, entry) in std::fs::read_dir(directory()).expect("list").enumerate() {
        let directory = entry.expect("entry").path();
        if !directory.is_dir() {
            continue;
        }
        let images = load(&directory);
        let mut models = compare(&directory, &images);
        check(&images);
        change(&images, &mut models, seed as u64, steps);
        check(&images);
        for (number, model) in &models {
            assert_eq!(model.difference(&read(&images, *number)), None);
        }
        store(&directory, &images);
        store_lists(&directory, &models);
        println!("{} has changes", directory.display());
    }
    // Volumes that only this crate made.
    for (seed, mut layout) in LAYOUTS.into_iter().enumerate() {
        layout.size = 256;
        let images = layout.format();
        let mut models = vec![(5, read(&images, 5))];
        change(&images, &mut models, seed as u64, steps);
        let directory = directory().join(format!("own-{seed}"));
        store(&directory, &images);
        store_lists(&directory, &models);
    }
}

#[test]
#[ignore = "only for check-with-linux.sh"]
fn reads_the_changes_of_linux() {
    for entry in std::fs::read_dir(directory()).expect("list") {
        let directory = entry.expect("entry").path();
        if !directory.is_dir() {
            continue;
        }
        let images = load(&directory);
        Btrfs::from_devices(images.clone()).expect("open");
        compare(&directory, &images);
        check(&images);
        println!("{} is the same here", directory.display());
    }
}

#[test]
#[ignore = "only for check-with-linux.sh"]
fn makes_volumes_after_a_crash() {
    let mut random = Random::new(1);
    let mut count = 0;
    for (seed, layout) in LAYOUTS.into_iter().enumerate() {
        // `btrfs check` of volumes with several devices needs loop devices.
        if layout.devices > 1 {
            continue;
        }
        volumes_after_a_crash(layout, seed as u64, &mut |images| {
            if random.below(3) == 0 {
                store(&directory().join(format!("crash-{count}")), images);
                count += 1;
            }
        });
    }
}
