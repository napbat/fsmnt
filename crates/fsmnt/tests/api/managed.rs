//! Volumes that a volume manager puts together from several disks.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use fsmnt::device::DetectedBootSector;
use fsmnt::drivers::VolumeManager;
use fsmnt::{Disk, DiskError, ManagedVolume, ManagedVolumes};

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
        let mut files = volume.open().expect("open the filesystem");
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
