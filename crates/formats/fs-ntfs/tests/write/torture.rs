//! Random operations, small ones here and long ones for the real checkers.

use std::path::{Path, PathBuf};

use fsmnt_testkit::{Random, SharedImage};

use crate::model::Model;
use crate::support::{CLUSTER_SIZES, Contents, Open, bytes, contents, empty};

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
            let checker = crate::check::Checker::run(&image);
            assert!(checker.problems.is_empty(), "step {step}: {:#?}", checker.problems);
        }
    }
    let mut expected = before;
    model.finish(&mut expected);
    let image = open.close();
    let found = contents(&image);
    assert!(
        found.directories == expected.directories
            && found.files.keys().eq(expected.files.keys()),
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

fn manifest(contents: &Contents) -> String {
    let mut lines = String::new();
    for path in contents.directories.keys() {
        lines += &format!("D 0 0 {path}\n");
    }
    for (path, content) in &contents.files {
        let mut crc = flate2::Crc::new();
        crc.update(content);
        lines += &format!("F {} {} {path}\n", crc.sum(), content.len());
    }
    lines
}

fn images(directory: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(directory).expect("read the directory");
    let paths = entries.map(|entry| entry.expect("an entry").path());
    paths.filter(|path| path.extension().is_some_and(|extension| extension == "img")).collect()
}

/// Changes all `*.img` files in the directory `FSMNT_NTFS_IMAGES`, and writes the
/// expected content next to each one. `FSMNT_NTFS_STEPS` is the number of
/// operations, and `FSMNT_NTFS_SEED` the first seed.
#[test]
#[ignore = "changes images for other programs to check"]
fn change_images() {
    let directory = std::env::var_os("FSMNT_NTFS_IMAGES").expect("the directory");
    let number = |name: &str, default: u64| {
        std::env::var(name).map_or(default, |value| value.parse().expect("a number"))
    };
    let (steps, seed) = (number("FSMNT_NTFS_STEPS", 1000), number("FSMNT_NTFS_SEED", 1));
    for path in images(Path::new(&directory)) {
        println!("{}", path.display());
        let image = std::fs::read(&path).expect("read the image");
        let steps = usize::try_from(steps).expect("a small number");
        let (image, expected) = run(image, seed, steps, usize::MAX);
        std::fs::write(&path, bytes(&image)).expect("write the image");
        std::fs::write(path.with_extension("txt"), manifest(&expected)).expect("write");
    }
}
