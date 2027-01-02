//! The images that the targets start from.

use std::fmt;
use std::io::Read as _;
use std::sync::Arc;

use flate2::read::GzDecoder;
use fsmnt_drivers::SourceKind;
use fsmnt_image::{NewVhd, NewVhdx, VhdIdentity, VhdLayer, VhdxLayer, VirtualDisk};
use fsmnt_parser_core::io::WriteAt as _;
use fsmnt_testkit::exfat::EmptyExFat;
use fsmnt_testkit::fat::EmptyFat;
use fsmnt_testkit::ldm::{self, Group, Part};
use fsmnt_testkit::qnx6::{self, EmptyQnx6, FixtureByteOrder};
use fsmnt_testkit::storage_spaces::pool::{Builder, KIB, MIB, cached_parity, mirror, simple};
use fsmnt_testkit::{checked_locks, fixture_path, read_optional_fixture, read_zstd_fixture};

use crate::disk::{Base, Disk};
use crate::volume;

/// The disks of one image, without damage.
pub struct Fixture(Vec<Arc<Base>>);

impl fmt::Debug for Fixture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fixture")
            .field("disks", &self.0.len())
            .finish()
    }
}

impl Fixture {
    fn new(image: &[u8]) -> Self {
        Self(vec![Arc::new(Base::new(image))])
    }

    fn of_disks(disks: impl IntoIterator<Item = Base>) -> Self {
        Self(disks.into_iter().map(Arc::new).collect())
    }

    /// Returns disks with the bytes of the fixture, each time without the old changes.
    pub(crate) fn disks(&self, is_traced: bool) -> Vec<Disk> {
        let disks = self.0.iter();
        disks
            .map(|base| Disk::new(Arc::clone(base), is_traced))
            .collect()
    }
}

fn format(name: &str) -> String {
    format!("../formats/{name}")
}

fn zstd(path: &str) -> Vec<u8> {
    let image = read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), format(path));
    image.expect("Git tracks this fixture")
}

fn gzip(path: &str) -> Vec<u8> {
    let bytes = std::fs::read(fixture_path(env!("CARGO_MANIFEST_DIR"), path));
    let mut image = Vec::new();
    GzDecoder::new(bytes.expect("Git tracks this fixture").as_slice())
        .read_to_end(&mut image)
        .expect("a gzip file");
    image
}

fn all(format: &str, names: &[&str]) -> Vec<Fixture> {
    let names = names.iter();
    names
        .map(|name| Fixture::new(&zstd(&format!("{format}/testdata/{name}.img.zst"))))
        .collect()
}

/// Volumes of F2FS.
#[must_use]
pub fn f2fs() -> Vec<Fixture> {
    all(
        "fs-f2fs",
        &["features", "unclean", "read-only", "hctr2", "block-16k"],
    )
}

/// Volumes of ext with deleted files.
#[must_use]
pub fn deleted_ext() -> Vec<Fixture> {
    let names = [
        "ext2",
        "ext3",
        "ext4",
        "ext4-1k",
        "ext4-wrapped",
        "ext2-full",
    ];
    all(
        "fs-ext",
        &names
            .map(|name| format!("deleted-{name}"))
            .each_ref()
            .map(String::as_str),
    )
}

/// Volumes of FAT with deleted files.
#[must_use]
pub fn deleted_fat() -> Vec<Fixture> {
    let names = [
        "deleted-fat12",
        "deleted-fat16",
        "deleted-fat32",
        "deleted-fat16-full",
    ];
    all("fs-fat", &names)
}

/// Volumes of exFAT with deleted files.
#[must_use]
pub fn deleted_exfat() -> Vec<Fixture> {
    let names = ["deleted-exfat", "deleted-exfat-512", "deleted-exfat-full"];
    all("fs-exfat", &names)
}

/// Volumes of NTFS. Git has only the first one.
#[must_use]
pub fn deleted_ntfs() -> Vec<Fixture> {
    let other = read_optional_fixture(
        env!("CARGO_MANIFEST_DIR"),
        format("fs-ntfs/testdata/testfs1"),
    );
    let images = [Some(gzip("../fsmnt/testdata/ntfs/deleted.img.gz")), other];
    images
        .iter()
        .flatten()
        .map(|image| Fixture::new(image))
        .collect()
}

/// LVM on a RAID 5.
#[must_use]
pub fn linux_volumes() -> Vec<Fixture> {
    let disks = [1, 2, 3].map(|number| {
        let path = format!("../fsmnt/testdata/lvm-on-raid5/disk{number}.img.gz");
        Base::new(&gzip(&path))
    });
    vec![Fixture::of_disks(disks)]
}

/// The small FAT volume that the volumes on several disks hold.
fn small_volume() -> Vec<u8> {
    fsmnt_testkit::fat::three_cluster_fat16_image().0
}

/// A striped volume on two dynamic disks, with an MBR and with a GPT.
#[must_use]
pub fn dynamic_disks() -> Vec<Fixture> {
    const SECTORS: u64 = 1024;
    let part = |id, disk, column| Part {
        id,
        component: 11,
        disk,
        start: 65,
        column_offset: 0,
        sectors: SECTORS,
        column,
    };
    let group = Group::new(vec![
        ldm::group3(),
        ldm::disk3(2),
        ldm::disk4(3),
        ldm::volume(10, "gen", 1, 2 * SECTORS),
        ldm::component(11, 10, 1, 2, Some((128, 2))),
        part(12, 2, 0).record(),
        part(13, 3, 1).record(),
    ]);
    vec![
        Fixture::of_disks([2, 3].map(|seed| Base::new(&group.mbr_disk(seed)))),
        Fixture::of_disks([2, 3].map(|seed| Base::new(&group.gpt_disk(seed)))),
    ]
}

/// Storage pools: a parity with a cache, and mirrors with a tier and with old data.
#[must_use]
pub fn storage_spaces() -> Vec<Fixture> {
    let mut mirrors = Builder::new(4);
    let fast = mirrors.add(mirror(2, 2, 64 * KIB), 4 * MIB);
    mirrors.add_dirty_regions(fast, 3, &[0]);
    mirrors.write(fast, 0, &small_volume());
    mirrors.add(simple(2, 64 * KIB), 4 * MIB);
    [cached_parity(&small_volume()), mirrors.finish()]
        .iter()
        .map(|disks| Fixture::of_disks(disks.iter().map(|disk| Base::from(&**disk))))
        .collect()
}

fn container(create: impl FnOnce(Disk)) -> Base {
    let file = Disk::new(Arc::default(), false);
    create(file.clone());
    file.to_base()
}

/// A fixed and a dynamic VHD, and a differencing one with its parent.
///
/// # Panics
///
/// Panics if a file cannot be made.
#[must_use]
pub fn vhd() -> Vec<Fixture> {
    let identity = VhdIdentity {
        unique_id: [7; 16],
        created: 1,
    };
    let fixed = container(|file| {
        VhdLayer::create_fixed(file, checked_locks(), 1 << 20, identity).expect("a fixed VHD");
    });
    let dynamic = container(|file| {
        let new = NewVhd {
            block_size: 512 * 1024,
            ..NewVhd::new(4 << 20, identity)
        };
        let layer = VhdLayer::create(file, checked_locks(), &new).expect("a dynamic VHD");
        fill(VirtualDisk::new(layer).expect("a whole disk"));
    });
    vec![Fixture::of_disks([fixed]), Fixture::of_disks([dynamic])]
}

/// A dynamic VHDX.
///
/// # Panics
///
/// Panics if the file cannot be made.
#[must_use]
pub fn vhdx() -> Vec<Fixture> {
    let images = [512, 4096].map(|sector_size| {
        container(|file| {
            let new = NewVhdx {
                block_size: 1 << 20,
                sector_size,
                ..NewVhdx::new(8 << 20, [7; 16])
            };
            let layer = VhdxLayer::create(file, checked_locks(), &new).expect("a VHDX");
            fill(VirtualDisk::new(layer).expect("a whole disk"));
        })
    });
    images.map(|image| Fixture::of_disks([image])).into()
}

/// Writes to two blocks. The file then has a log that is not closed.
fn fill<L: fsmnt_image::WritableLayer>(disk: VirtualDisk<L>) {
    for offset in [0, 3 << 20] {
        disk.write_all_at(offset, &[5; 3000]).expect("write");
    }
    disk.flush().expect("flush");
    std::mem::forget(disk);
}

/// Puts files into an empty volume.
fn filled(image: &[u8]) -> Fixture {
    let fixture = Fixture::new(image);
    let disks = fixture.disks(false);
    volume::fill(&disks[0]);
    Fixture::of_disks([disks[0].to_base()])
}

/// Volumes of FAT for changes.
#[must_use]
pub fn write_fat() -> Vec<Fixture> {
    let volumes = [(12, 1, 800), (16, 1, 4200), (32, 1, 2000)];
    volumes
        .map(|(bits, sectors_per_cluster, clusters)| {
            filled(
                &EmptyFat {
                    bits,
                    sector_size: 512,
                    sectors_per_cluster,
                    clusters,
                    root_entries: 128,
                }
                .build(),
            )
        })
        .into()
}

/// Volumes of exFAT for changes.
#[must_use]
pub fn write_exfat() -> Vec<Fixture> {
    [1, 8]
        .map(|sectors_per_cluster| {
            let volume = EmptyExFat {
                sector_size: 512,
                sectors_per_cluster,
                clusters: 600,
            };
            filled(&volume.build())
        })
        .into()
}

/// Volumes of ext for changes.
#[must_use]
pub fn write_ext() -> Vec<Fixture> {
    ["ext2", "ext4"]
        .map(|name| filled(&gzip(&format!("../fsmnt/testdata/ext/{name}.img.gz"))))
        .into()
}

/// Volumes of NTFS for changes.
#[must_use]
pub fn write_ntfs() -> Vec<Fixture> {
    ["512", "4096"]
        .map(|size| {
            filled(&gzip(&format!(
                "../formats/fs-ntfs/testdata/empty-{size}.gz"
            )))
        })
        .into()
}

/// Volumes of QNX6 for changes.
#[must_use]
pub fn write_qnx6() -> Vec<Fixture> {
    let empty = EmptyQnx6 {
        byte_order: FixtureByteOrder::Little,
        block_size: 1024,
        blocks: 2000,
        inodes: 256,
        reserve: 3,
    };
    vec![
        filled(&empty.build()),
        Fixture::new(&qnx6::image(FixtureByteOrder::Big, 1, 2)),
    ]
}

/// What the disks of a fixture with several disks are.
#[must_use]
pub(crate) const fn member_kind(has_table: bool) -> SourceKind {
    if has_table {
        SourceKind::PartitionedDisk
    } else {
        SourceKind::Plain
    }
}
