//! Behavior without memory and with a small stack.

use fs_f2fs::io::NoProgress;
use fs_f2fs::{F2fs, F2fsError};
use fsmnt_testkit::{FailingAllocator, count_allocations, fail_each_allocation, stack_depth};

use crate::fixture;

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// A build without optimization needs much more stack.
const FACTOR: usize = if cfg!(debug_assertions) { 20 } else { 1 };
const REQUEST_STACK: usize = 4 * 1024 * FACTOR;
const OPEN_STACK: usize = 6 * 1024 * FACTOR;
/// The derivation of a key, Adiantum and the decoder of zstd need up to 4 KiB alone. They
/// are in other crates.
const CODEC_STACK: usize = 7 * 1024 * FACTOR;

/// Files with each kind of layout.
const FILES: &[&str] = &[
    "inline",
    "direct-nodes",
    "compressed-lzo/cluster-2",
    "compressed-lzo-rle/cluster-4",
    "compressed-lz4/cluster-4",
    #[cfg(feature = "zstd")]
    "compressed-zstd/cluster-4",
    "crypt-v1/Large",
    "crypt-v2/Large",
    "crypt-v2-iv64/Large",
    "crypt-v2-iv32/Large",
    "crypt-v2-adiantum/Large",
    "crypt-v2-essiv/Large",
];

const fn is_out_of_memory(error: &F2fsError) -> bool {
    matches!(error, F2fsError::OutOfMemory)
}

fn resolve(volume: &F2fs<&[u8]>, path: &str) -> Result<u32, F2fsError> {
    volume.resolve_path(path.split('/').map(str::as_bytes))
}

#[test]
fn a_volume_without_memory_is_an_error() {
    for image in [fixture::features(), fixture::unclean()] {
        let count = fail_each_allocation(|| image, F2fs::new, is_out_of_memory);
        assert!(count > 5, "{count}");
    }
}

#[test]
fn a_directory_without_memory_is_an_error() {
    fail_each_allocation(
        || fixture::open(fixture::features()),
        |volume| {
            volume.read_dir(resolve(&volume, "attributes")?)?;
            volume.read_dir(resolve(&volume, "crypt-v2")?)?;
            volume.read_link(resolve(&volume, "crypt-v2/link")?)?;
            volume.xattrs(resolve(&volume, "attributes/node")?)?;
            resolve(&volume, "crypt-v2-casefold/LARGE")
        },
        is_out_of_memory,
    );
}

#[test]
fn a_directory_without_key_and_memory_is_an_error() {
    fail_each_allocation(
        || F2fs::new(fixture::features()).expect("open the image"),
        |volume| volume.read_dir(resolve(&volume, "crypt-v2-essiv")?),
        is_out_of_memory,
    );
}

#[test]
fn a_file_without_memory_is_an_error() {
    fail_each_allocation(
        || fixture::open(fixture::features()),
        |volume| {
            for path in FILES {
                let file = volume.open_file(resolve(&volume, path)?)?;
                file.read_at(&volume, 3000, &mut [0; 1100])?;
            }
            Ok(())
        },
        is_out_of_memory,
    );
}

#[test]
fn a_scan_without_memory_is_an_error() {
    fail_each_allocation(
        || {
            let image = fixture::image("unclean").expect("Git tracks this fixture");
            F2fs::new(image).expect("open the image")
        },
        |volume| volume.scan(&mut NoProgress, |_| {}),
        is_out_of_memory,
    );
}

#[test]
fn the_next_read_needs_no_allocation() {
    let volume = fixture::open(fixture::features());
    for path in FILES {
        let inode = resolve(&volume, path).expect("the file exists");
        let file = volume.open_file(inode).expect("open the file");
        let mut buffer = [0; 1000];
        file.read_at(&volume, 0, &mut buffer).expect("read");
        let (count, allocations) = count_allocations(|| file.read_at(&volume, 1000, &mut buffer));
        count.expect("read the next bytes");
        assert_eq!(allocations, 0, "{path}");
    }
}

#[test]
fn a_request_needs_a_small_stack() {
    for image in [fixture::features(), fixture::unclean()] {
        let (volume, depth) = stack_depth(|| F2fs::new(image));
        volume.expect("open the image");
        assert!(depth < OPEN_STACK, "open: {depth}");
    }
    let volume = fixture::open(fixture::features());
    let check = |name: &str, result: Result<(), F2fsError>, depth: usize| {
        result.expect(name);
        let has_codec = ["crypt", "zstd", "scan"]
            .iter()
            .any(|word| name.contains(word));
        let limit = if has_codec {
            CODEC_STACK
        } else {
            REQUEST_STACK
        };
        assert!(depth < limit, "{name}: {depth}");
    };
    for path in FILES {
        let (inode, depth) = stack_depth(|| resolve(&volume, path));
        let inode = inode.expect("the file exists");
        check(&format!("resolve {path}"), Ok(()), depth);
        let (file, depth) = stack_depth(|| volume.open_file(inode));
        check(&format!("open {path}"), Ok(()), depth);
        let file = file.expect("open the file");
        let mut buffer = vec![0; 300_000];
        let (result, depth) = stack_depth(|| file.read_at(&volume, 5, &mut buffer));
        check(&format!("read {path}"), result.map(drop), depth);
    }
    for path in ["names", "crypt-v2", "crypt-v2-casefold", "casefold"] {
        let inode = resolve(&volume, path).expect("the directory exists");
        let (result, depth) = stack_depth(|| volume.read_dir(inode));
        check(&format!("list {path}"), result.map(drop), depth);
    }
    let inode = resolve(&volume, "attributes/node").expect("the file exists");
    let (result, depth) = stack_depth(|| volume.xattrs(inode));
    check("attributes", result.map(drop), depth);
    let (result, depth) = stack_depth(|| volume.scan(&mut NoProgress, |_| {}));
    check("scan", result.map(drop), depth);
}
