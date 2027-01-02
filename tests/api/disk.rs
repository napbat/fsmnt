//! The short way into the library: `Disk`, `Partition` and `Volume`.

use std::io::{Cursor, Read, Seek, SeekFrom};

use fsmnt::device::DetectedBootSector;
use fsmnt::{DirFilesystem, Disk, DiskError, Partition, TreeEntry, Volume, drivers};
use fsmnt_testkit::fat::{THREE_CLUSTER_FILE_PATH, three_cluster_fat16_image};
use fsmnt_testkit::{fixture_path, single_partition_mbr};

#[test]
fn a_disk_leads_to_its_files_and_to_its_bytes() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (bytes, content) = three_cluster_fat16_image();
    let media = single_partition_mbr(&bytes, 0x0E, 8, 512).expect("partition table");
    let path = directory.path().join("disk.img");
    std::fs::write(&path, media).expect("write the image");
    let disk = Disk::image(path);

    let partitions = disk.partitions().expect("partitions");
    assert_eq!(partitions.len(), 1);
    let partition = &partitions[0];
    assert_eq!(partition.layout().offset, 8 * 512);
    assert_eq!(partition.system_volumes().expect("no volume"), []);

    let mut raw = Vec::new();
    let mut reader = partition.reader().expect("raw partition");
    reader.read_to_end(&mut raw).expect("read all");
    assert!(raw == bytes, "the reader gives the partition and no more");
    let end = disk.reader().expect("raw disk").seek(SeekFrom::End(0));
    assert_eq!(
        end.expect("length"),
        partition.layout().offset + partition.layout().size_bytes
    );

    let mut volume = partition.open().expect("open");
    assert_eq!(volume.format(), Some(DetectedBootSector::Fat16));
    assert!(volume.read(THREE_CLUSTER_FILE_PATH).expect("file") == content);
    let tree = volume.tree().expect("tree");
    let paths: Vec<_> = tree.entries().map(TreeEntry::path).collect();
    assert_eq!(paths, ["FILE.BIN"]);

    assert!(matches!(
        disk.open_partition(1),
        Err(DiskError::NoPartition { index: 1, .. })
    ));
}

#[test]
fn a_volume_opens_from_any_source() {
    let (image, content) = three_cluster_fat16_image();
    let registry = drivers::default_registry();
    let mut volume = Volume::from_reader(Cursor::new(image), &registry).expect("open");
    assert!(volume.read(THREE_CLUSTER_FILE_PATH).expect("file") == content);
    assert!(Volume::from_reader(Cursor::new(vec![0; 4096]), &registry).is_err());

    let directory = tempfile::tempdir().expect("temp dir");
    std::fs::write(directory.path().join("name"), b"text").expect("file");
    let mut volume = Volume::new(DirFilesystem::new(directory.path()));
    assert_eq!(volume.format(), None);
    assert_eq!(volume.read("name").expect("file"), b"text");
}

/// The whole image as the one partition of a disk without a table.
fn whole_image(name: &str) -> Option<Partition> {
    let path = fixture_path(
        env!("CARGO_MANIFEST_DIR"),
        format!("crates/formats/fs-btrfs/testdata/{name}"),
    );
    if !path.exists() {
        eprintln!("skipping: {name} is not generated");
        return None;
    }
    let mut partitions = Disk::image(path).partitions().expect("partitions");
    assert_eq!(partitions.len(), 1);
    partitions.pop()
}

#[test]
fn one_filesystem_can_be_in_several_images() {
    let (Some(first), Some(second)) = (
        whole_image("btrfs-multi-1.img"),
        whole_image("btrfs-multi-2.img"),
    ) else {
        return;
    };
    let mut volume = Volume::from_members(&[first.clone(), second]).expect("both members");
    assert_eq!(volume.format(), Some(DetectedBootSector::Btrfs));
    let tree = volume.tree().expect("tree");
    let mut files = 0;
    for file in tree.entries().filter(|entry| !entry.metadata().is_dir) {
        let content = volume.read(&file.path()).expect("read from both images");
        assert_eq!(
            u64::try_from(content.len()).ok(),
            Some(file.metadata().size),
            "{}",
            file.path()
        );
        files += 1;
    }
    assert!(files > 0, "the fixture has files");

    assert!(
        Volume::from_members(&[first.clone(), first]).is_err(),
        "the same member two times"
    );
    assert!(Volume::from_members(&[]).is_err());
}
