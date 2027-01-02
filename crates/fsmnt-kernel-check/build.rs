//! Makes the images of the volumes that the kernel opens.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use fsmnt_testkit::exfat::EmptyExFat;
use fsmnt_testkit::fat::EmptyFat;
use fsmnt_testkit::qnx6::{EmptyQnx6, FixtureByteOrder};
use fsmnt_testkit::storage_spaces::pool::cached_parity;
use fsmnt_testkit::{apfs, bitlocker, qnx6, read_zstd_fixture};

/// The length of a block in an image. `src/kernel/image.rs` has the same value.
const BLOCK: usize = 4096;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // On a host, the program is empty.
    if env::var("CARGO_CFG_TARGET_OS").is_ok_and(|system| system != "none") {
        return;
    }

    let mut numbers = String::new();
    for number in 1..=3000 {
        writeln!(numbers, "{number}").expect("write to memory");
    }
    fs::write(output("numbers.txt"), &numbers).expect("write the numbers");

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
    let qnx6 = EmptyQnx6 {
        byte_order: FixtureByteOrder::Little,
        block_size: 1024,
        blocks: 2000,
        inodes: 256,
        reserve: 3,
    };
    let ntfs = unpack("fsmnt/testdata/ntfs/deleted.img.gz");
    save("apfs", &apfs::image(numbers.as_bytes()));
    let path = "../formats/fs-apfs/testdata/empty-small.img.zst";
    println!("cargo::rerun-if-changed={path}");
    let empty = read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path);
    save("apfs-empty", &empty.expect("Git tracks this fixture"));
    save("bitlocker", &bitlocker::encrypt(&ntfs));
    save("btrfs", &unpack("fsmnt/testdata/btrfs/zstd.img.gz"));
    save("exfat", &read("formats/fs-exfat/testdata/testfs1"));
    save("bitlocker-empty", &bitlocker::encrypt(&exfat.build()));
    save("exfat-empty", &exfat.build());
    for name in ["ext2", "ext4"] {
        let image = unpack(&format!("fsmnt/testdata/ext/{name}.img.gz"));
        save(&format!("{name}-empty"), &image);
    }
    save("ext", &read("formats/fs-ext/testdata/ext4-fscrypt.img"));
    for (name, file) in [
        ("f2fs-hctr2", "hctr2"),
        ("f2fs-lz4", "read-only"),
        ("f2fs-unclean", "unclean"),
    ] {
        let path = format!("../formats/fs-f2fs/testdata/{file}.img.zst");
        println!("cargo::rerun-if-changed={path}");
        let image = read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path);
        save(name, &image.expect("Git tracks this fixture"));
    }
    save("fat-empty", &fat.build());
    save("ntfs", &ntfs);
    let empty = unpack("formats/fs-ntfs/testdata/empty-512.gz");
    save("ntfs-empty", &empty);
    save("qnx6", &qnx6::image(FixtureByteOrder::Little, 1, 2));
    save("qnx6-empty", &qnx6.build());
    for number in 1..=3 {
        let disk = unpack(&format!("fsmnt/testdata/lvm-on-raid5/disk{number}.img.gz"));
        save(&format!("raid-{number}"), &disk);
    }
    for (number, disk) in (1..).zip(cached_parity(&ntfs)) {
        let blocks = disk.pages().map(|(offset, page)| {
            let index = offset / BLOCK as u64;
            (u32::try_from(index).expect("a small disk"), &page[..])
        });
        save_blocks(&format!("pool-{number}"), disk.length(), blocks);
    }
}

/// Reads a file of another crate.
fn read(path: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path);
    println!("cargo::rerun-if-changed={}", path.display());
    fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn unpack(path: &str) -> Vec<u8> {
    let mut image = Vec::new();
    GzDecoder::new(read(path).as_slice())
        .read_to_end(&mut image)
        .expect("unpack an image");
    image
}

fn save(name: &str, image: &[u8]) {
    save_blocks(name, image.len() as u64, (0..).zip(image.chunks(BLOCK)));
}

/// Writes an image without its empty blocks: the length, the number of blocks, the
/// index of each block, and then the blocks.
fn save_blocks<'a>(name: &str, length: u64, image: impl Iterator<Item = (u32, &'a [u8])>) {
    assert!(length.is_multiple_of(512), "{name}: a part of a sector");
    let mut indexes = Vec::new();
    let mut blocks = Vec::new();
    for (index, block) in image {
        if block.iter().any(|&byte| byte != 0) {
            indexes.extend(index.to_le_bytes());
            blocks.extend(block);
            blocks.resize(blocks.len().next_multiple_of(BLOCK), 0);
        }
    }
    let lengths = [length, indexes.len() as u64 / 4].map(u64::to_le_bytes);
    let bytes = [lengths.as_flattened(), &indexes, &blocks].concat();
    fs::write(output(&format!("{name}.img")), bytes).expect("write an image");
}

fn output(name: &str) -> PathBuf {
    Path::new(&env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR")).join(name)
}
