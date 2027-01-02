//! One image of each filesystem.

use std::io::Read as _;
use std::sync::Arc;

use chrono::DateTime;
use flate2::read::GzDecoder;
use fsmnt_device::{
    AssembledVolume, DetectedBootSector, DeviceMember, PartitionReader, ReadAt, SourceMemberId,
    WriteAt, detect_boot_sector_at,
};
use fsmnt_driver_api::{Clock, DriverRegistry, FilesystemOpenOptions, FscryptKeySpec};
use fsmnt_drivers::{
    BitLockerDriver, SourceKind, VolumeSource, find_volumes, registry_with_bitlocker,
};
use fsmnt_parser_core::memory::{try_box, try_collect};
use fsmnt_testkit::exfat::EmptyExFat;
use fsmnt_testkit::fat::EmptyFat;
use fsmnt_testkit::ldm::{self, Group, Part};
use fsmnt_testkit::qnx6::{self, EmptyQnx6, FixtureByteOrder};
use fsmnt_testkit::{
    SharedImage, apfs, bitlocker, checked_locks, fixture_path, read_optional_fixture,
    read_zstd_fixture,
};
use fsmnt_vfs::{FsResult, TargetFilesystem};
use sha2::{Digest, Sha512};

/// The largest file that the tests read.
const MAX_SIZE: u64 = 1024 * 1024;

pub(crate) struct Image {
    pub(crate) name: &'static str,
    pub(crate) source: SharedImage,
    layout: Layout,
}

/// What the bytes of an image are.
enum Layout {
    Volume,
    /// A volume whose bytes are in clear text here, at the same places.
    Encrypted(Vec<u8>),
    /// Disks of the same length, one after the other, for a volume manager.
    Disks {
        count: u64,
        /// Where the members start on each disk.
        start: u64,
        kind: SourceKind,
    },
}

/// A file that the listings of a volume have.
pub(crate) struct File {
    pub(crate) path: String,
    pub(crate) content: Vec<u8>,
}

impl Image {
    pub(crate) fn new(name: &'static str, image: Vec<u8>) -> Self {
        Self {
            name,
            source: SharedImage::new(image),
            layout: Layout::Volume,
        }
    }

    pub(crate) fn kind(&self) -> DetectedBootSector {
        detect_boot_sector_at(&self.source, 0).expect("detect the filesystem")
    }

    pub(crate) fn open(&self) -> Box<dyn TargetFilesystem> {
        let parts = self.parts(self.source.clone());
        parts.open().expect("open the image")
    }

    /// Returns what a driver of a system has before it opens the volume. `source`
    /// has the bytes of the image.
    pub(crate) fn parts(&self, source: impl ReadAt + 'static) -> Parts {
        // A system makes the registry one time, when it loads the driver.
        let registry = registry_with_bitlocker(BitLockerDriver::new());
        let source = match self.layout {
            Layout::Volume | Layout::Encrypted(_) => Source::Volume(Box::new(source), self.kind()),
            Layout::Disks { count, start, kind } => {
                let source = Arc::new(source);
                let length = source.size().expect("the size") / count;
                let member = |index| {
                    let base = index * length + start;
                    let disk = PartitionReader::new(Arc::clone(&source), base, length - start);
                    member(Box::new(disk), length - start)
                };
                Source::Members((0..count).map(member).collect(), kind)
            }
        };
        Parts {
            registry,
            source,
            options: options(),
        }
    }

    /// Returns the volume in clear text, whose bytes are at the same places.
    pub(crate) fn in_clear_text(&self) -> Self {
        let bytes = match &self.layout {
            Layout::Encrypted(plain) => plain.clone(),
            _ => bytes_of(self),
        };
        Self::new(self.name, bytes)
    }

    /// The place of the start of a file, as [`place`] finds it.
    pub(crate) fn place(&self, file: &File) -> Option<u64> {
        match &self.layout {
            Layout::Encrypted(plain) => place(plain, file),
            _ => place(&bytes_of(self), file),
        }
    }
}

fn member(reader: Box<dyn ReadAt>, length: u64) -> DeviceMember {
    // An empty text needs no memory.
    let id = SourceMemberId::Synthetic(String::new());
    DeviceMember::new(id, reader, length, 512).expect("a valid member")
}

enum Source {
    Volume(Box<dyn ReadAt>, DetectedBootSector),
    Members(Vec<DeviceMember>, SourceKind),
}

pub(crate) struct Parts {
    registry: DriverRegistry,
    source: Source,
    options: FilesystemOpenOptions,
}

impl Parts {
    /// Opens the volume as a driver of a system does.
    pub(crate) fn open(self) -> FsResult<Box<dyn TargetFilesystem>> {
        let (source, kind) = match self.source {
            Source::Volume(source, kind) => (source, kind),
            Source::Members(members, kind) => {
                let source = assemble(members, kind)?;
                let kind = detect_boot_sector_at(&source, 0)?;
                (source, kind)
            }
        };
        self.registry.open_with_options(source, kind, &self.options)
    }
}

/// Puts together the one volume of the members, and the one on it, if it is a
/// member too.
fn assemble(mut members: Vec<DeviceMember>, mut kind: SourceKind) -> FsResult<Box<dyn ReadAt>> {
    loop {
        let sources = try_collect(members.iter().map(|member| VolumeSource {
            reader: member,
            length: member.length(),
            sector_size: member.sector_size(),
            kind,
        }))?;
        let mut found = find_volumes(&sources)?;
        assert!(found.unreadable.is_empty(), "{:?}", found.unreadable);
        let Some(found) = found.volumes.pop() else {
            let volume = members.pop().expect("the volume of the last round");
            return Ok(try_box(volume)?);
        };
        drop(sources);
        let parts = try_collect(members.drain(..).map(Some))?;
        let volume = AssembledVolume::new(found.volume.map, parts).expect("all members are here");
        let length = volume.length();
        members.push(member(try_box(volume)?, length));
        kind = SourceKind::Plain;
    }
}

/// Options with the keys of the encrypted image, which the other ones ignore.
pub(crate) fn options() -> FilesystemOpenOptions {
    let keys = ["v2", "v2-casefold", "v2-aes128", "v2-adiantum"].map(|name| {
        let label = format!("tracium-fscrypt-{name}-fixture");
        FscryptKeySpec::v2(Sha512::digest(label).to_vec())
    });
    let mut keys = keys.to_vec();
    // The one of the F2FS image.
    keys.push(FscryptKeySpec::v2((0..64).collect::<Vec<u8>>()));
    FilesystemOpenOptions::default().with_fscrypt_keys(keys)
}

pub(crate) fn open_writable(
    kind: DetectedBootSector,
    source: impl WriteAt + 'static,
) -> FsResult<Box<dyn TargetFilesystem>> {
    let options = FilesystemOpenOptions::default()
        .with_locks(checked_locks())
        // Without `std` there is no time of the system, and APFS reads 1970 as no time.
        .with_clock(Clock::new(|| {
            DateTime::from_timestamp_nanos(1_700_000_000_000_000_000)
        }))
        .with_unproven_writes(true);
    registry_with_bitlocker(BitLockerDriver::new()).open_writable(Box::new(source), kind, &options)
}

fn unpack(path: &str) -> Vec<u8> {
    unpack_file(&format!("../fsmnt/testdata/{path}.img.gz"))
}

fn unpack_file(path: &str) -> Vec<u8> {
    let bytes = std::fs::read(fixture_path(env!("CARGO_MANIFEST_DIR"), path));
    let mut image = Vec::new();
    GzDecoder::new(bytes.expect("Git tracks this fixture").as_slice())
        .read_to_end(&mut image)
        .expect("unpack an image");
    image
}

/// An empty volume with clusters of 512 bytes.
fn ntfs() -> Vec<u8> {
    unpack_file("../formats/fs-ntfs/testdata/empty-512.gz")
}

/// A volume of Windows with stripes on two dynamic disks.
fn dynamic_disks(volume: &[u8]) -> Image {
    const CHUNK: u64 = 128;
    const COLUMN: u64 = 20 * CHUNK;
    const START: u64 = 65;
    let part = |id, disk, column| Part {
        id,
        component: 11,
        disk,
        start: START,
        column_offset: 0,
        sectors: COLUMN,
        column,
    };
    let group = Group::new(vec![
        ldm::group3(),
        ldm::disk3(2),
        ldm::disk4(3),
        ldm::volume(10, "gen", 1, 2 * COLUMN),
        ldm::component(11, 10, 1, 2, Some((CHUNK, 2))),
        part(12, 2, 0).record(),
        part(13, 3, 1).record(),
    ]);
    let mut disks = [2, 3].map(|seed| group.mbr_disk(seed));
    let bytes = |sectors: u64| usize::try_from(sectors * 512).expect("a small disk");
    assert!(volume.len() <= bytes(2 * COLUMN), "the volume is too large");
    for (index, chunk) in volume.chunks(bytes(CHUNK)).enumerate() {
        let start = bytes(ldm::MBR_DATA + START) + index / 2 * bytes(CHUNK);
        disks[index % 2][start..start + chunk.len()].copy_from_slice(chunk);
    }
    Image {
        layout: Layout::Disks {
            count: 2,
            start: 0,
            kind: SourceKind::PartitionedDisk,
        },
        ..Image::new("LDM", disks.concat())
    }
}

/// The images that exist here. The ones without a generator are not in Git, so a
/// checkout without them has fewer.
pub(crate) fn images() -> Vec<Image> {
    let mut images = writable_images();
    images.push(dynamic_disks(&bytes_of(&images[0])));
    let disks = [1, 2, 3].map(|number| unpack(&format!("lvm-on-raid5/disk{number}")));
    images.push(Image {
        layout: Layout::Disks {
            count: 3,
            start: 1024 * 1024,
            kind: SourceKind::Plain,
        },
        ..Image::new("LVM on md", disks.concat())
    });
    let ntfs = unpack("ntfs/deleted");
    images.push(Image {
        source: SharedImage::new(bitlocker::encrypt(&ntfs)),
        name: "BitLocker",
        layout: Layout::Encrypted(ntfs.clone()),
    });
    images.extend([
        Image::new("NTFS", ntfs),
        Image::new("APFS", apfs::image(&pattern(3, 50_000))),
        Image::new("Btrfs with zstd", unpack("btrfs/zstd")),
        Image::new("QNX6", qnx6::image(FixtureByteOrder::Little, 1, 2)),
    ]);
    for (name, file) in [("F2FS", "features"), ("F2FS after a crash", "unclean")] {
        let path = format!("../formats/fs-f2fs/testdata/{file}.img.zst");
        let image = read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path);
        images.push(Image::new(name, image.expect("Git tracks this fixture")));
    }
    for (name, path) in [
        ("NTFS", "fs-ntfs/testdata/testfs1"),
        ("ext4", "fs-ext/testdata/ext4.img"),
        ("ext4 with fscrypt", "fs-ext/testdata/ext4-fscrypt.img"),
        ("Btrfs", "fs-btrfs/testdata/btrfs-basic.img"),
    ] {
        let path = format!("../formats/{path}");
        if let Some(image) = read_optional_fixture(env!("CARGO_MANIFEST_DIR"), &path) {
            images.push(Image::new(name, image));
        }
    }
    images
}

/// Volumes of the formats that can change, with two files and a directory.
pub(crate) fn writable_images() -> Vec<Image> {
    let mut images = writable_images_with(1, 1000);
    let encrypted = ["exFAT", "NTFS for changes"].map(|inside| {
        let image = images.iter().find(|image| image.name == inside);
        let plain = bytes_of(image.expect("an image of this format"));
        Image {
            layout: Layout::Encrypted(plain.clone()),
            ..Image::new(
                if inside == "exFAT" {
                    "BitLocker with exFAT"
                } else {
                    "BitLocker with NTFS"
                },
                bitlocker::encrypt(&plain),
            )
        }
    });
    images.extend(encrypted);
    images
}

/// Does the same for other clusters. FAT16 has at least 4,200 of them.
pub(crate) fn writable_images_with(sectors_per_cluster: u8, clusters: u32) -> Vec<Image> {
    let fat = EmptyFat {
        bits: 16,
        sector_size: 512,
        sectors_per_cluster,
        clusters: clusters.max(4200),
        root_entries: 512,
    };
    let exfat = EmptyExFat {
        sector_size: 512,
        sectors_per_cluster: sectors_per_cluster.into(),
        clusters,
    };
    let images = [
        ("FAT", fat.build()),
        ("exFAT", exfat.build()),
        ("ext2 for changes", unpack("ext/ext2")),
        ("ext4 for changes", unpack("ext/ext4")),
        ("NTFS for changes", ntfs()),
    ];
    images
        .into_iter()
        .map(|(name, image)| with_files(Image::new(name, image)))
        .collect()
}

/// Does the same for the formats that never write to a block of the last snapshot, so
/// that a write of data has no fixed place.
pub(crate) fn snapshot_images() -> Vec<Image> {
    let qnx6 = EmptyQnx6 {
        byte_order: FixtureByteOrder::Little,
        block_size: 1024,
        blocks: 2000,
        inodes: 256,
        reserve: 3,
    };
    let apfs = read_zstd_fixture(
        env!("CARGO_MANIFEST_DIR"),
        "../formats/fs-apfs/testdata/empty-sensitive.img.zst",
    );
    let apfs = apfs.expect("Git has this image");
    vec![
        with_files(Image::new("QNX6 for changes", qnx6.build())),
        with_files(Image::new("APFS for changes", apfs)),
    ]
}

fn with_files(image: Image) -> Image {
    let volume = open_writable(image.kind(), image.source.clone()).expect("open for writes");
    let writer = volume.writer().expect("the volume can change");
    writer.create_directory("directory").expect("create");
    for (path, seed) in [("first file", 1), ("directory/second file", 2)] {
        let file = writer.create_file(path).expect("create");
        let content = pattern(seed, 20_000);
        writer.write_open_file(&file, 0, &content).expect("write");
    }
    drop(volume);
    image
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

/// The place of the start of a file, if the image has its content in clear text
/// at the start of a sector, in one place.
pub(crate) fn place(image: &[u8], file: &File) -> Option<u64> {
    let start = &file.content[..file.content.len().min(512)];
    let mut places = image
        .as_chunks::<512>()
        .0
        .iter()
        .enumerate()
        .filter(|(_, sector)| sector.starts_with(start));
    let (sector, _) = places.next()?;
    places.next().is_none().then_some(sector as u64 * 512)
}

pub(crate) fn bytes_of(image: &Image) -> Vec<u8> {
    let size = image.source.size().expect("the size");
    let mut bytes = vec![0; usize::try_from(size).expect("a small image")];
    image.source.read_exact_at(0, &mut bytes).expect("read");
    bytes
}
