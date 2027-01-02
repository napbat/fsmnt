//! Operations on a whole volume.

use std::sync::atomic::{AtomicU64, Ordering};

use fsmnt_testkit::{Random, SharedImage, checked_locks};

use super::check::check;
use super::format::{LAYOUTS, Layout, SINGLE};
use super::model::{Model, NEW, Runner, pattern, time};
use crate::write::commit::Need;
use crate::write::inode::flags::PREALLOCATED;
use crate::write::state::Change;
use crate::{Btrfs, BtrfsError, BtrfsWriter};

/// Reads a subvolume with the reader of this crate.
pub(super) fn read(images: &[SharedImage], subvolume: u64) -> Model {
    Model::of(&Btrfs::from_devices(images.to_vec()).unwrap(), subvolume).unwrap()
}

/// The size of a test with random operations.
#[derive(Clone, Copy)]
struct Scale {
    rounds: usize,
    steps: usize,
    names: usize,
    largest: usize,
    can_be_full: bool,
}

const SMALL: Scale = Scale {
    rounds: 4,
    steps: 150,
    names: 12,
    largest: 60_000,
    can_be_full: false,
};

/// Runs random operations on a volume and its snapshots, and compares all of them with
/// their models several times.
fn run(layout: Layout, seed: u64, scale: Scale) {
    let images = layout.format();
    check(&images);
    let mut random = Random::new(seed);
    let mut models = vec![(5, read(&images, 5))];
    for round in 0..scale.rounds {
        let chosen = random.below(models.len());
        let (subvolume, model) = models.swap_remove(chosen);
        let volume =
            BtrfsWriter::with_subvolume(images.clone(), subvolume, checked_locks()).unwrap();
        let mut runner = Runner::new(&volume, model, seed * 1000 + round as u64);
        runner.names = scale.names;
        runner.largest = scale.largest;
        for step in 0..scale.steps {
            match runner.step() {
                Ok(()) => {}
                Err(BtrfsError::DiskFull) if scale.can_be_full => {}
                Err(error) => panic!("{layout:?}, {seed}, round {round}, step {step}: {error:?}"),
            }
        }
        if round + 1 < scale.rounds && models.len() < 6 {
            // The snapshot has the state in the middle of the operations.
            let name = format!("snapshot {round}");
            let now = time(77 + i64::try_from(round).unwrap());
            let uuid = [u8::try_from(round + 1).unwrap(); 16];
            match volume.create_snapshot("", &name, false, uuid, now) {
                Ok(id) => {
                    models.push((id, runner.model.clone()));
                    runner.model.objects[0].modified = now;
                }
                Err(BtrfsError::DiskFull) if scale.can_be_full => {}
                Err(error) => panic!("{layout:?}, {seed}, round {round}: {error:?}"),
            }
            for _ in 0..scale.steps / 4 {
                let result = runner.step();
                let is_full = matches!(result, Err(BtrfsError::DiskFull));
                assert!(result.is_ok() || is_full && scale.can_be_full);
            }
        }
        let now = runner.close();
        models.push((subvolume, runner.model));
        volume.finish(now).unwrap();
        let orphans = check(&images);
        assert!(!orphans.contains(&subvolume), "{orphans:?}");
        for (subvolume, model) in &models {
            let difference = model.difference(&read(&images, *subvolume));
            let place = format!("{layout:?}, {seed}, round {round}, subvolume {subvolume}");
            assert_eq!(difference, None, "{place}");
        }
    }
}

#[test]
fn random_operations_give_the_volume_of_the_model() {
    for (seed, layout) in LAYOUTS.into_iter().enumerate() {
        run(layout, seed as u64, SMALL);
    }
}

/// Takes minutes. `FSMNT_BTRFS_SEED` is the first seed, and `FSMNT_BTRFS_COUNT` the number
/// of seeds.
#[test]
#[ignore = "only for a long search"]
fn many_random_operations_give_the_volume_of_the_model() {
    let number = |name: &str, default: u64| {
        std::env::var(name).map_or(default, |value| value.parse().unwrap())
    };
    let first = number("FSMNT_BTRFS_SEED", 100);
    let end = first + number("FSMNT_BTRFS_COUNT", 90);
    let next = AtomicU64::new(first);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                loop {
                    let seed = next.fetch_add(1, Ordering::Relaxed);
                    if seed >= end {
                        break;
                    }
                    let mut random = Random::new(seed);
                    let layout = Layout {
                        size: 160,
                        ..LAYOUTS[random.below(LAYOUTS.len())]
                    };
                    let scale = Scale {
                        rounds: 6,
                        steps: [100, 1000, 3000][random.below(3)],
                        names: [12, 100, 400][random.below(3)],
                        largest: [5000, 60_000, 400_000][random.below(3)],
                        can_be_full: true,
                    };
                    run(layout, seed, scale);
                }
            });
        }
    });
}

#[test]
fn a_new_subvolume_has_files_of_its_own() {
    let images = SINGLE.format();
    let volume = BtrfsWriter::new(images.clone(), checked_locks()).unwrap();
    let now = time(5);
    volume.create_directory("a", &NEW, now).unwrap();
    let id = volume
        .create_subvolume("a/sub", &NEW, [9; 16], now)
        .unwrap();
    let file = volume.create_file("a/sub/file", &NEW, now).unwrap();
    volume.write(&file, 0, &pattern(1, 9000), now).unwrap();
    assert_eq!(volume.numbers(&file).unwrap().1, id);
    // A file cannot have names in two subvolumes.
    let result = volume.rename("a/sub/file", "file", false, now);
    assert!(matches!(result, Err(BtrfsError::OtherSubvolume)));
    let result = volume.create_link("a/sub/file", "file", now);
    assert!(matches!(result, Err(BtrfsError::OtherSubvolume)));
    let result = volume.remove_directory("a/sub", now);
    assert!(matches!(result, Err(BtrfsError::IsASubvolume)));

    let snapshot = volume
        .create_snapshot("a/sub", "frozen", true, [8; 16], now)
        .unwrap();
    volume.remove_file("a/sub/file", now).unwrap();
    let result = volume.create_file("frozen/new", &NEW, now);
    assert!(matches!(result, Err(BtrfsError::ReadOnlySubvolume)));
    drop(file);
    volume.finish(now).unwrap();
    check(&images);
    let names = |tree| -> Vec<String> {
        let paths = read(&images, tree).paths();
        paths.into_iter().map(|(path, _)| path).collect()
    };
    assert_eq!(names(5), ["", "/a"]);
    assert_eq!(names(id), [""]);
    assert_eq!(names(snapshot), ["", "/file"]);
}

/// Linux makes such a file with `fallocate --keep-size` for a small file.
#[test]
fn a_small_file_with_space_after_its_data_can_grow() {
    let images = SINGLE.format();
    let volume = BtrfsWriter::new(images.clone(), checked_locks()).unwrap();
    let file = volume.create_file("file", &NEW, time(1)).unwrap();
    volume.write(&file, 0, &[1; 1202], time(1)).unwrap();
    let id = volume.node(&file).unwrap().file;
    let set = |change: &mut Change<'_>| {
        change.edit_inode(id, |raw| {
            raw.flags = (raw.flags.get() | PREALLOCATED).into();
        })
    };
    volume.run(time(1), Need::Space, set, |()| {}).unwrap();
    let free = volume.space().free;
    volume.write(&file, 9000, &[2; 10], time(2)).unwrap();
    let mut found = vec![0; 9010];
    assert_eq!(volume.read(&file, 0, &mut found).unwrap(), 9010);
    assert!(found[..1202] == [1; 1202] && found[1202..9000].iter().all(|&byte| byte == 0));
    assert_eq!(found[9000..], [2; 10]);
    assert!(
        free - volume.space().free < 1 << 20,
        "no chunk is necessary"
    );
    drop(file);
    volume.finish(time(3)).unwrap();
    check(&images);
}
