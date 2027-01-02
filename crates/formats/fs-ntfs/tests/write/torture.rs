//! Random operations, small ones here and long ones for the real checkers.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use fsmnt_testkit::{Random, SharedImage};

use crate::model::Model;
use crate::support::{CLUSTER_SIZES, Contents, Open, bytes, contents, empty, time};

fn run(image: Vec<u8>, seed: u64, steps: usize, check_every: usize) -> (Vec<u8>, Contents) {
    let before = contents(&image);
    let open = Open::new(SharedImage::new(image));
    let mut random = Random::new(seed);
    let root = format!("model {seed}");
    let mut model = Model::new(&open, &root, 40);
    for step in 1..=steps {
        model.step(&open, &mut random);
        if step % check_every == 0 {
            open.writer.flush(&mut open.fs()).expect("flush");
            let image = open.image();
            let checker = fsmnt_testkit::ntfs::Checker::run(&image);
            assert!(
                checker.problems.is_empty(),
                "step {step}: {:#?}",
                checker.problems
            );
        }
    }
    let mut expected = before;
    // ntfs-3g gave these files object identifiers and short names.
    let fs = &mut open.fs();
    let special: Vec<_> = expected
        .files
        .keys()
        .filter(|path| path.starts_with("/special/"))
        .cloned()
        .collect();
    for (index, path) in special.into_iter().enumerate() {
        let content = expected.files.remove(&path).expect("the path is there");
        if index % 2 == 0 {
            open.writer.remove_file(fs, &path, time(9)).expect("remove");
        } else {
            let new = format!("/moved {index}.extension");
            open.writer
                .rename(fs, &path, &new, false, time(9))
                .expect("rename");
            expected.files.insert(new, content);
        }
    }
    model.finish(&mut expected);
    let image = open.close();
    let found = contents(&image);
    assert!(
        found.directories == expected.directories && found.files.keys().eq(expected.files.keys()),
        "the names differ"
    );
    for (path, content) in &expected.files {
        assert!(found.files[path] == *content, "{path} differs");
    }
    (image, expected)
}

#[test]
fn random_operations_agree_with_a_model() {
    for size in CLUSTER_SIZES {
        for seed in 0..3 {
            run(empty(size), seed, 400, 50);
        }
    }
}

/// Runs a model in each thread, and returns the image and what it must have.
fn run_threads(image: Vec<u8>, seed: u64, steps: usize, threads: u64) -> (Vec<u8>, Contents) {
    let mut expected = contents(&image);
    let open = Open::new(SharedImage::new(image));
    let models: Vec<Model> = std::thread::scope(|scope| {
        let open = &open;
        let run = |seed: u64| {
            let mut model = Model::new(open, &format!("model {seed}"), 20);
            move || {
                let mut random = Random::new(seed);
                for _ in 0..steps {
                    model.step(open, &mut random);
                }
                model
            }
        };
        let workers: Vec<_> = (seed..seed + threads)
            .map(|seed| scope.spawn(run(seed)))
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("a model"))
            .collect()
    });
    for model in models {
        model.finish(&mut expected);
    }
    let image = open.close();
    assert!(
        contents(&image) == expected,
        "the volume differs from the models"
    );
    (image, expected)
}

#[test]
fn models_in_many_threads_agree() {
    for size in CLUSTER_SIZES {
        run_threads(empty(size), 10, 150, 8);
    }
}

pub(crate) fn manifest(contents: &Contents) -> String {
    let mut lines = String::new();
    for path in &contents.directories {
        writeln!(lines, "D 0 0 {path}").expect("write to a string");
    }
    for (path, content) in &contents.files {
        let mut crc = flate2::Crc::new();
        crc.update(content);
        writeln!(lines, "F {} {} {path}", crc.sum(), content.len()).expect("write to a string");
    }
    lines
}

fn images(directory: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(directory).expect("read the directory");
    let paths = entries.map(|entry| entry.expect("an entry").path());
    paths
        .filter(|path| path.extension().is_some_and(|extension| extension == "img"))
        .collect()
}

/// Changes all `*.img` files in the directory `FSMNT_NTFS_IMAGES`, and writes the
/// expected content next to each one. `FSMNT_NTFS_STEPS` is the number of
/// operations, `FSMNT_NTFS_SEED` the first seed, and `FSMNT_NTFS_THREADS` the number
/// of threads that do so at the same time.
#[test]
#[ignore = "changes images for other programs to check"]
fn change_images() {
    let directory = std::env::var_os("FSMNT_NTFS_IMAGES").expect("the directory");
    let number = |name: &str, default: u64| {
        std::env::var(name).map_or(default, |value| value.parse().expect("a number"))
    };
    let (steps, seed) = (
        number("FSMNT_NTFS_STEPS", 1000),
        number("FSMNT_NTFS_SEED", 1),
    );
    for path in images(Path::new(&directory)) {
        println!("{}", path.display());
        let image = std::fs::read(&path).expect("read the image");
        let steps = usize::try_from(steps).expect("a small number");
        let (image, expected) = match number("FSMNT_NTFS_THREADS", 1) {
            1 => run(image, seed, steps, usize::MAX),
            threads => run_threads(image, seed, steps, threads),
        };
        std::fs::write(&path, bytes(&image)).expect("write the image");
        std::fs::write(path.with_extension("txt"), manifest(&expected)).expect("write");
    }
}
