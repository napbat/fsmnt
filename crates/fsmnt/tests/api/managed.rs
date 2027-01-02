//! Volumes that a volume manager puts together from several disks.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use flate2::read::GzDecoder;
use fsmnt::device::DetectedBootSector;
use fsmnt::drivers::VolumeManager;
use fsmnt::{Disk, DiskError, ManagedVolume, ManagedVolumes, SelectVolumeError};
use fsmnt_testkit::storage_spaces::disk::Sparse;
use fsmnt_testkit::storage_spaces::pool::{
    Builder, KIB, MIB, cached_parity, mirror, partitioned, simple,
};
use sha2::{Digest as _, Sha256};

/// Unpacks the disks of `testdata/lvm-on-raid5`. Its script tells what they are.
fn disks(directory: &Path) -> Vec<PathBuf> {
    let packed = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/lvm-on-raid5");
    (1..=3)
        .map(|number| {
            let bytes =
                std::fs::read(packed.join(format!("disk{number}.img.gz"))).expect("fixture");
            let mut image = Vec::new();
            GzDecoder::new(bytes.as_slice())
                .read_to_end(&mut image)
                .expect("unpack");
            let path = directory.join(format!("disk{number}.img"));
            std::fs::write(&path, image).expect("write the disk");
            path
        })
        .collect()
}

fn find(disks: &[&PathBuf]) -> ManagedVolumes {
    let disks: Vec<Disk> = disks.iter().map(Disk::image).collect();
    ManagedVolume::find(&disks).expect("readable disks")
}

#[test]
fn a_volume_on_a_raid_is_read_from_any_two_of_three_disks() {
    let directory = tempfile::tempdir().expect("temp dir");
    let disks = disks(directory.path());
    let mut numbers = (1..=3000)
        .map(|number| number.to_string())
        .collect::<Vec<_>>()
        .join("\n");
    numbers.push('\n');
    for (present, degraded) in [
        (vec![0, 1, 2], false),
        (vec![2, 0, 1], false),
        (vec![1, 2], true),
        (vec![0, 2], true),
        (vec![1, 0], true),
    ] {
        let present: Vec<_> = present.into_iter().map(|index| &disks[index]).collect();
        let found = find(&present);
        assert!(found.unreadable.is_empty(), "{:?}", found.unreadable);
        let managers: Vec<_> = found.volumes.iter().map(ManagedVolume::manager).collect();
        assert_eq!(managers, [VolumeManager::LinuxMd, VolumeManager::LinuxLvm]);
        let holds: Vec<_> = found
            .volumes
            .iter()
            .map(ManagedVolume::holds_volumes)
            .collect();
        assert_eq!(holds, [true, false]);
        assert_eq!(found.volumes[0].is_degraded(), degraded);

        let volume = &found.volumes[1];
        assert_eq!((volume.name(), volume.size_bytes()), ("vg/files", 4 << 20));
        let files = volume.open().expect("open the filesystem");
        assert_eq!(files.format(), Some(DetectedBootSector::Ext));
        assert_eq!(files.read("etc/hostname").expect("file"), b"on a raid\n");
        assert!(files.read("numbers").expect("file") == numbers.as_bytes());
    }
}

#[test]
fn one_disk_of_a_raid_5_is_not_enough() {
    let directory = tempfile::tempdir().expect("temp dir");
    let disks = disks(directory.path());
    let found = find(&[&disks[1]]);
    assert_eq!(
        found.volumes.len(),
        1,
        "the volume on the RAID is out of reach"
    );
    assert!(matches!(
        found.volumes[0].open(),
        Err(DiskError::Assembly(_))
    ));
}

#[test]
fn a_disk_without_a_volume_manager_has_no_volumes() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (image, _) = fsmnt_testkit::fat::three_cluster_fat16_image();
    let path = directory.path().join("disk.img");
    std::fs::write(&path, image).expect("write the disk");
    let found = find(&[&path]);
    assert!(found.volumes.is_empty() && found.unreadable.is_empty());
}

/// Unpacks `testdata/ntfs/deleted.img.gz`. Its script tells what it has.
fn ntfs() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/ntfs/deleted.img.gz");
    let bytes = std::fs::read(path).expect("fixture");
    let mut image = Vec::new();
    GzDecoder::new(bytes.as_slice())
        .read_to_end(&mut image)
        .expect("unpack");
    image
}

/// Pools that `testdata/make-pools.ps1` of `nt-storage-spaces` makes on a PC with Windows.
/// `files.sha256` has the files of the volume in each pool. Without the directory of the
/// script, the test does nothing.
#[test]
fn owned_pools_have_the_files_that_windows_wrote() {
    let Some(root) = std::env::var_os("FSMNT_STORAGE_POOLS") else {
        eprintln!("FSMNT_STORAGE_POOLS is not set");
        return;
    };
    let mut count = 0;
    for entry in std::fs::read_dir(root).expect("the directory of the script") {
        let directory = entry.expect("an entry").path();
        // The script writes this file last.
        if !directory.join("blocks.txt").is_file() {
            continue;
        }
        let name = directory.display();
        let disks: Vec<_> = (0..100)
            .map(|number| directory.join(format!("disk{number}.vhdx")))
            .take_while(|path| path.is_file())
            .collect();
        let found = find(&disks.iter().collect::<Vec<_>>());
        // The other partition is the one that Windows reserves.
        let volumes = found
            .volumes
            .iter()
            .filter(|volume| !volume.holds_volumes());
        let Some(volume) = volumes.max_by_key(|volume| volume.size_bytes()) else {
            eprintln!("{name}: {}", found.unreadable[0].reason);
            continue;
        };
        let files = volume.open().expect("open the filesystem");
        let list = std::fs::read_to_string(directory.join("files.sha256")).expect("a list");
        for line in list.lines() {
            let (expected, path) = line.split_once("  ").expect("a hash and a path");
            let digest = Sha256::digest(files.read(path).expect("a file"));
            let digits = digest.iter().map(|byte| format!("{byte:02x}"));
            assert_eq!(digits.collect::<String>(), expected, "{name}: {path}");
            count += 1;
        }
    }
    assert!(count > 0, "the directory has no files");
}

fn save(disks: &[Arc<Sparse>], directory: &Path) -> Vec<PathBuf> {
    let paths = (0..disks.len()).map(|number| directory.join(format!("pool{number}.img")));
    let paths: Vec<_> = paths.collect();
    for (disk, path) in disks.iter().zip(&paths) {
        disk.save(path).expect("write the disk");
    }
    paths
}

#[test]
fn a_partition_of_a_storage_pool_is_read_from_any_two_of_three_disks() {
    let directory = tempfile::tempdir().expect("temp dir");
    let disks = save(&cached_parity(&ntfs()), directory.path());
    for (present, degraded) in [
        (vec![0, 1, 2], false),
        (vec![2, 1], true),
        (vec![0, 2], true),
        (vec![0, 1], true),
    ] {
        let present: Vec<_> = present.into_iter().map(|index| &disks[index]).collect();
        let found = find(&present);
        assert!(found.unreadable.is_empty(), "{:?}", found.unreadable);
        let [disk, partition] = &found.volumes[..] else {
            panic!("a virtual disk and its partition: {:?}", found.volumes);
        };
        for volume in [disk, partition] {
            assert_eq!(volume.manager(), VolumeManager::WindowsStorageSpaces);
            assert_eq!(volume.is_degraded(), degraded);
        }
        assert!(disk.holds_volumes() && !partition.holds_volumes());
        assert_eq!(partition.name(), format!("{}/0", disk.name()));
        assert_eq!(partition.id(), format!("{}/0", disk.id()));
        assert_eq!(
            (disk.size_bytes(), partition.size_bytes()),
            (8 << 20, 4 << 20)
        );
        let files = partition.open().expect("open the filesystem");
        assert_eq!(files.format(), Some(DetectedBootSector::Ntfs));
        assert_eq!(files.read("docs/kept.txt").expect("file"), b"kept\n");
        let new = files.read("docs/new.txt").expect("file");
        assert!(new == b"new\n".repeat(60_000));
    }
}

/// The partition table of a virtual disk counts in its own sectors, which are larger
/// than the ones of the physical disks.
#[test]
fn a_virtual_disk_has_its_own_sector_size() {
    let directory = tempfile::tempdir().expect("temp dir");
    let mut pool = Builder::with_sectors(2, 4096);
    let length = 8 * MIB;
    let disk = pool.add(mirror(2, 1, 64 * KIB), length);
    pool.write(disk, 0, &partitioned(&ntfs(), length, 4096));
    let found = find(
        &save(&pool.finish(), directory.path())
            .iter()
            .collect::<Vec<_>>(),
    );
    assert!(found.unreadable.is_empty(), "{:?}", found.unreadable);
    let files = found.volumes[1].open().expect("open the filesystem");
    assert_eq!(files.read("docs/kept.txt").expect("file"), b"kept\n");
}

#[test]
fn a_virtual_disk_that_is_not_supported_does_not_hide_the_others() {
    let directory = tempfile::tempdir().expect("temp dir");
    let mut pool = Builder::new(2);
    let refused = pool.add(simple(2, 64 * KIB), 4 * MIB);
    pool.find(refused).read_cache = 1;
    let disk = pool.add(simple(2, 64 * KIB), 8 * MIB);
    pool.write(disk, 0, &ntfs());
    let found = find(
        &save(&pool.finish(), directory.path())
            .iter()
            .collect::<Vec<_>>(),
    );
    let [unreadable] = &found.unreadable[..] else {
        panic!("one virtual disk: {:?}", found.unreadable);
    };
    assert!(unreadable.name.ends_with(&format!("/Disk {refused}")));
    assert_eq!(
        unreadable.reason.to_string(),
        "the virtual disk has a read cache; this is not supported"
    );
    assert!(matches!(
        found.by_name(&unreadable.name),
        Err(SelectVolumeError::Unreadable { .. })
    ));
    // This one has no partition table.
    let [volume] = &found.volumes[..] else {
        panic!("one virtual disk: {:?}", found.volumes);
    };
    assert!(!volume.holds_volumes());
    let files = volume.open().expect("open the filesystem");
    assert_eq!(files.read("docs/kept.txt").expect("file"), b"kept\n");
}

#[test]
fn a_volume_has_a_name_and_an_identifier() {
    let directory = tempfile::tempdir().expect("temp dir");
    let disks = disks(directory.path());
    let mut found = find(&disks.iter().collect::<Vec<_>>());
    let names: Vec<_> = found.volumes.iter().map(|volume| volume.name()).collect();
    let (name, id) = (names[1].to_owned(), found.volumes[1].id().to_owned());
    for select in [&name, &id] {
        assert_eq!(found.by_name(select).expect("the volume").id(), id);
    }
    let Err(SelectVolumeError::NotFound { known, .. }) = found.by_name("other") else {
        panic!("no volume has this name");
    };
    assert!(known.contains(&name), "{known:?}");

    found.volumes.push(found.volumes[1].clone());
    let Err(SelectVolumeError::Ambiguous { ids, .. }) = found.by_name(&name) else {
        panic!("two volumes have this name");
    };
    assert_eq!(ids, [id.clone(), id]);
}
