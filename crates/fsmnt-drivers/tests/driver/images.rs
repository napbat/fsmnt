//! One image of each filesystem.

use fsmnt_device::{DetectedBootSector, ReadAt, WriteAt, detect_boot_sector_at};
use fsmnt_driver_api::{FilesystemOpenOptions, FscryptKeySpec};
use fsmnt_drivers::default_registry;
use fsmnt_testkit::exfat::EmptyExFat;
use fsmnt_testkit::fat::EmptyFat;
use fsmnt_testkit::qnx6::{self, FixtureByteOrder};
use fsmnt_testkit::{SharedImage, read_optional_fixture};
use fsmnt_vfs::{FsResult, TargetFilesystem};
use sha2::{Digest, Sha512};

/// The largest file that the tests read.
const MAX_SIZE: u64 = 1024 * 1024;

pub(crate) struct Image {
    pub(crate) name: &'static str,
    pub(crate) source: SharedImage,
}

/// A file that the listings of a volume have.
pub(crate) struct File {
    pub(crate) path: String,
    pub(crate) content: Vec<u8>,
}

impl Image {
    pub(crate) fn kind(&self) -> DetectedBootSector {
        detect_boot_sector_at(&self.source, 0).expect("detect the filesystem")
    }

    pub(crate) fn open(&self) -> Box<dyn TargetFilesystem> {
        open(self.kind(), self.source.clone()).expect("open the image")
    }
}

/// Opens a volume as a driver of a system does.
pub(crate) fn open(
    kind: DetectedBootSector,
    source: impl ReadAt + 'static,
) -> FsResult<Box<dyn TargetFilesystem>> {
    default_registry().open_with_options(Box::new(source), kind, &options())
}

/// Options with the keys of the encrypted image, which the other ones ignore.
pub(crate) fn options() -> FilesystemOpenOptions {
    let keys = ["v2", "v2-casefold", "v2-aes128", "v2-adiantum"].map(|name| {
        let label = format!("tracium-fscrypt-{name}-fixture");
        FscryptKeySpec::v2(Sha512::digest(label).to_vec())
    });
    FilesystemOpenOptions::default().with_fscrypt_keys(keys.to_vec())
}

pub(crate) fn open_writable(
    kind: DetectedBootSector,
    source: impl WriteAt + 'static,
) -> FsResult<Box<dyn TargetFilesystem>> {
    let options = FilesystemOpenOptions::default();
    default_registry().open_writable(Box::new(source), kind, &options)
}

/// The images that exist here. The ones without a generator are not in Git, so a
/// checkout without them has fewer.
pub(crate) fn images() -> Vec<Image> {
    let mut images = writable_images();
    images.push(Image {
        name: "QNX6",
        source: SharedImage::new(qnx6::image(FixtureByteOrder::Little, 1, 2)),
    });
    for (name, path) in [
        ("NTFS", "fs-ntfs/testdata/testfs1"),
        ("ext4", "fs-ext/testdata/ext4.img"),
        ("ext4 with fscrypt", "fs-ext/testdata/ext4-fscrypt.img"),
        ("Btrfs", "fs-btrfs/testdata/btrfs-basic.img"),
    ] {
        let path = format!("../formats/{path}");
        if let Some(image) = read_optional_fixture(env!("CARGO_MANIFEST_DIR"), &path) {
            let source = SharedImage::new(image);
            images.push(Image { name, source });
        }
    }
    images
}

/// Volumes of the formats that can change, with two files and a directory.
pub(crate) fn writable_images() -> Vec<Image> {
    let fat = EmptyFat {
        bits: 16,
        sector_size: 512,
        sectors_per_cluster: 1,
        clusters: 5000,
        root_entries: 512,
    };
    let exfat = EmptyExFat {
        sector_size: 512,
        sectors_per_cluster: 1,
        clusters: 1000,
    };
    let images = [("FAT", fat.build()), ("exFAT", exfat.build())];
    images
        .into_iter()
        .map(|(name, image)| {
            let image = Image {
                name,
                source: SharedImage::new(image),
            };
            let mut volume =
                open_writable(image.kind(), image.source.clone()).expect("open for writes");
            let writer = volume.writer().expect("the volume can change");
            writer.create_directory("directory").expect("create");
            for (path, seed) in [("first file", 1), ("directory/second file", 2)] {
                let file = writer.create_file(path).expect("create");
                let content = pattern(seed, 20_000);
                writer.write_open_file(&file, 0, &content).expect("write");
            }
            drop(volume);
            image
        })
        .collect()
}

/// Bytes without a repetition, so that each part shows its place.
pub(crate) fn pattern(seed: u32, length: usize) -> Vec<u8> {
    (0_u32..)
        .flat_map(|index| (index ^ seed << 24).to_le_bytes())
        .take(length)
        .collect()
}

/// The files of `volume` that are not empty, the largest one first.
pub(crate) fn files(volume: &dyn TargetFilesystem) -> Vec<File> {
    let mut files = Vec::new();
    let mut waiting = vec![String::new()];
    while let Some(directory) = waiting.pop() {
        for entry in volume.read_dir(&directory).expect("a listing") {
            let path = format!("{directory}/{}", entry.name);
            if entry.metadata.is_dir {
                waiting.push(path);
            } else if (1..=MAX_SIZE).contains(&entry.metadata.size)
                && let Ok(content) = volume.read(&path)
            {
                files.push(File { path, content });
            }
        }
    }
    files.sort_by_key(|file| std::cmp::Reverse(file.content.len()));
    files
}
