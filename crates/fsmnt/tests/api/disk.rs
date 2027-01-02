//! The short way into the library: `Disk`, `Partition` and `Volume`.

use std::io::{Cursor, Read as _};

use fsmnt::device::{DetectedBootSector, ReadAt, ReadCursor, WriteAt};
use fsmnt::driver::{DriverRegistry, FilesystemDriver, FilesystemOpenOptions};
use fsmnt::{
    DirFilesystem, Disk, DiskError, FsError, FsResult, OpenedTarget, Partition, TargetFilesystem,
    TreeEntry, Volume, drivers,
};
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

    let reader = partition.reader().expect("raw partition");
    let mut raw = Vec::new();
    ReadCursor::new(&reader)
        .read_to_end(&mut raw)
        .expect("read all");
    assert!(raw == bytes, "the reader gives the partition and no more");
    let end = disk.reader().expect("raw disk").size();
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
        format!("../formats/fs-btrfs/testdata/{name}"),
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

/// A driver that changes the last bytes of the partition.
#[derive(Debug)]
struct LastBytesDriver;

impl FilesystemDriver for LastBytesDriver {
    fn name(&self) -> &'static str {
        "last-bytes"
    }

    fn supports(&self, detected: DetectedBootSector) -> bool {
        detected == DetectedBootSector::Fat16
    }

    fn open(
        &self,
        _reader: Box<dyn ReadAt>,
        _detected: DetectedBootSector,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        Err(FsError::Unsupported("read"))
    }

    fn open_writable(
        &self,
        device: Box<dyn WriteAt>,
        _detected: DetectedBootSector,
        _options: &FilesystemOpenOptions,
    ) -> FsResult<Box<dyn TargetFilesystem>> {
        device.write_all_at(device.size()? - 4, b"last")?;
        Ok(Box::new(DirFilesystem::new(".")))
    }
}

#[test]
fn a_partition_of_an_image_can_be_written_and_nothing_else() {
    let directory = tempfile::tempdir().expect("temp dir");
    let (bytes, _) = three_cluster_fat16_image();
    let mut media = single_partition_mbr(&bytes, 0x0E, 8, 512).expect("partition table");
    let end = media.len();
    media.extend([0xAA; 512]);
    let path = directory.path().join("disk.img");
    std::fs::write(&path, &media).expect("write the image");

    let partition = Disk::image(&path)
        .partitions()
        .expect("partitions")
        .remove(0);
    let writer = partition.writer().expect("writer");
    let size = writer.size().expect("size");
    assert!(
        writer.write_all_at(size - 2, b"1234").is_err(),
        "the partition ends"
    );
    drop(writer);
    media[end - 2..end].copy_from_slice(b"12");
    assert!(std::fs::read(&path).expect("image") == media);

    let mut drivers = DriverRegistry::new();
    drivers.register(Box::new(LastBytesDriver));
    let disk = Disk::image(&path).with_drivers(drivers);
    let partition = disk.partitions().expect("partitions").remove(0);
    let volume = partition.open_writable().expect("the driver writes");
    assert_eq!(volume.format(), Some(DetectedBootSector::Fat16));
    media[end - 4..end].copy_from_slice(b"last");
    assert!(std::fs::read(&path).expect("image") == media);

    assert!(matches!(
        Disk::drive("0").writer(),
        Err(DiskError::ReadOnlyDrive { .. })
    ));
}

#[test]
fn threads_read_one_volume_and_one_file_at_the_same_time() {
    let (image, content) = three_cluster_fat16_image();
    let volume =
        Volume::from_reader(Cursor::new(image), &drivers::default_registry()).expect("open");
    let file = volume
        .open(THREE_CLUSTER_FILE_PATH)
        .and_then(OpenedTarget::into_file)
        .expect("open the file");
    std::thread::scope(|scope| {
        for thread in 0..8 {
            let (volume, file, content) = (&volume, &file, &content);
            scope.spawn(move || {
                let mut buffer = [0; 33];
                for step in 0..200 {
                    let start = (thread * 211 + step * 37) % (content.len() - buffer.len());
                    let count = volume
                        .read_open_file(file, start as u64, &mut buffer)
                        .expect("read");
                    assert_eq!(buffer[..count], content[start..start + count]);
                    assert_eq!(volume.read_dir("").expect("list").len(), 1);
                }
            });
        }
    });
}
