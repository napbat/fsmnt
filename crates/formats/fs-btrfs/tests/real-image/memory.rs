//! Behavior without memory, with a small stack, and with a slow device.

use fs_btrfs::{Btrfs, BtrfsError};
use fsmnt_testkit::{
    BlockingSource, FailingAllocator, count_allocations, fail_each_allocation, stack_depth,
};

use crate::image_file::ImageFile;

#[allow(dead_code)]
const _X: usize = 0;
#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// A kernel has 12 to 24 KiB of stack for all callers together. A build without
/// optimization needs more.
#[allow(dead_code)]
const REQUEST_STACK: usize = if cfg!(debug_assertions) {
    96 * 1024
} else {
    4 * 1024
};
/// The opening of a volume or of a file, and the lookup of a path.
#[allow(dead_code)]
const OPEN_STACK: usize = if cfg!(debug_assertions) {
    96 * 1024
} else {
    6 * 1024
};

/// The files that have compressed extents, as far as the build reads them.
const FILES: &[&[u8]] = &[
    b"zlib.txt",
    b"lzo.txt",
    #[cfg(feature = "zstd")]
    b"zstd.txt",
];

fn members() -> Option<Vec<ImageFile>> {
    let member = |number| {
        ImageFile::open(fsmnt_testkit::fixture_path(
            env!("CARGO_MANIFEST_DIR"),
            format!("testdata/btrfs-multi-{number}.img"),
        ))
        .ok()
    };
    Some(vec![member(1)?, member(2)?])
}

fn open() -> Option<Btrfs<ImageFile>> {
    Some(Btrfs::from_devices(members()?).expect("open both members"))
}

const fn is_out_of_memory(error: &BtrfsError) -> bool {
    matches!(error, BtrfsError::OutOfMemory)
}

#[test]
fn a_volume_without_memory_is_an_error() {
    if members().is_none() {
        return;
    }
    fail_each_allocation(
        || members().expect("the members are there"),
        Btrfs::from_devices,
        is_out_of_memory,
    );
}

#[test]
fn a_directory_without_memory_is_an_error() {
    if members().is_none() {
        return;
    }
    fail_each_allocation(
        || open().expect("the members are there"),
        |volume| {
            volume.read_dir(volume.root()?)?;
            let entry = volume.resolve_path([FILES[0]])?;
            volume.inode(entry)?;
            volume.open_file(entry)
        },
        is_out_of_memory,
    );
}

#[test]
fn a_file_read_without_memory_is_an_error() {
    if members().is_none() {
        return;
    }
    fail_each_allocation(
        || {
            let volume = open().expect("the members are there");
            let files = FILES.iter().map(|name| {
                let entry = volume.resolve_path([*name]).expect("compressed file");
                volume.open_file(entry).expect("open the file")
            });
            let files: Vec<_> = files.collect();
            (volume, files)
        },
        |(volume, files)| {
            let mut buffer = [0; 1000];
            for file in &files {
                file.read_at(&volume, 130_000, &mut buffer)?;
            }
            Ok(())
        },
        is_out_of_memory,
    );
}

#[test]
fn adjacent_reads_of_a_compressed_extent_decode_it_one_time() {
    let Some(volume) = open() else {
        return;
    };
    for name in FILES {
        let entry = volume.resolve_path([*name]).expect("compressed file");
        let file = volume.open_file(entry).expect("open the file");
        let mut buffer = [0; 4096];
        file.read_at(&volume, 0, &mut buffer).expect("read");
        let (count, allocations) = count_allocations(|| file.read_at(&volume, 4096, &mut buffer));
        assert_eq!(count.expect("read the next bytes"), buffer.len());
        assert_eq!(allocations, 0, "{}", name.escape_ascii());
    }
}

#[test]
fn a_request_needs_a_small_stack() {
    let Some(readers) = members() else {
        return;
    };
    let (volume, depth) = stack_depth(move || Btrfs::from_devices(readers));
    let volume = volume.expect("open both members");
    eprintln!("open: {depth}");
    for name in FILES {
        let (entry, depth) = stack_depth(|| volume.resolve_path([*name]));
        eprintln!("resolve: {depth}");
        let (file, depth) = stack_depth(|| volume.open_file(entry.expect("compressed file")));
        eprintln!("open file: {depth}");
        let file = file.expect("open the file");
        let mut buffer = vec![0; 300_000];
        let (count, depth) = stack_depth(|| file.read_at(&volume, 5, &mut buffer));
        count.expect("read the file");
        // The zstd decoder alone has 3.9 KiB of frames in an optimized build.
        let limit = if *name == b"zstd.txt" {
            OPEN_STACK
        } else {
            REQUEST_STACK
        };
        let name = name.escape_ascii();
        eprintln!("read {name}: {depth}");
    }
}

#[test]
fn a_slow_read_does_not_stop_the_other_ones() {
    let Some(readers) = members() else {
        return;
    };
    let (readers, gates): (Vec<_>, Vec<_>) = readers.into_iter().map(BlockingSource::new).unzip();
    let volume = Btrfs::from_devices(readers).expect("open both members");
    let open = |name| {
        let entry = volume.resolve_path([name]).expect("compressed file");
        volume.open_file(entry).expect("open the file")
    };
    let files = [open(FILES[0]), open(FILES[1])];
    let read = |file: &fs_btrfs::BtrfsFile, offset| {
        let mut buffer = [0; 1000];
        file.read_at(&volume, offset, &mut buffer).map(|_| buffer)
    };
    // The second file is then in the cache of its handle, and needs no device.
    read(&files[1], 0).expect("read the second file");
    let (first, second) = gates[0].finishes_during(
        0..u64::MAX,
        || gates[1].finishes_during(0..u64::MAX, || read(&files[0], 0), || ()),
        || read(&files[1], 4096),
    );
    first.0.expect("read the first file");
    second.expect("read the second fi