//! Containers of `mkapfs`, and what the tests put into them.

use fs_apfs::io::ReadAt;
use fs_apfs::{ApfsNewObject, ApfsTimes, ApfsWriter};
use fsmnt_testkit::{SharedImage, checked_locks, read_zstd_fixture};

pub(crate) const TIME: u64 = 1_700_000_000_000_000_000;
pub(crate) const NEW: ApfsNewObject = ApfsNewObject {
    permissions: 0o644,
    uid: 7,
    gid: 8,
    time: TIME,
    times: ApfsTimes {
        created: None,
        modified: None,
        accessed: None,
    },
};

/// 1 MiB, and names with another case are the same.
pub(crate) const SMALL: &str = "empty-small";
/// 2 MiB, and each case is another name.
pub(crate) const SENSITIVE: &str = "empty-sensitive";
/// 16 MiB, and each case is another name.
pub(crate) const MEDIUM: &str = "empty-medium";
/// 300 MiB, so the space manager has several chunks.
pub(crate) const LARGE: &str = "empty-large";

/// Containers that the kernel module of Linux filled. The tests change what is in `adopt`.
/// The last one has a snapshot.
pub(crate) const FILLED: [&str; 3] = ["filled-sensitive", "filled-insensitive", "filled-snapshot"];

/// The content of an image in `testdata`.
pub(crate) fn container(name: &str) -> Option<Vec<u8>> {
    read_zstd_fixture(
        env!("CARGO_MANIFEST_DIR"),
        format!("testdata/{name}.img.zst"),
    )
}

pub(crate) fn empty(name: &str) -> Vec<u8> {
    container(name).expect("Git has this image")
}

pub(crate) fn open(image: &SharedImage) -> ApfsWriter<SharedImage> {
    ApfsWriter::new(image.clone(), 0, false, checked_locks()).expect("open for writes")
}

/// A copy of the image.
pub(crate) fn bytes(image: &SharedImage) -> Vec<u8> {
    let size = image.size().expect("size");
    let mut bytes = vec![0; usize::try_from(size).expect("a small image")];
    image.read_exact_at(0, &mut bytes).expect("read the image");
    bytes
}

/// Bytes that differ at each place, and with each `seed`.
pub(crate) fn pattern(seed: u8, length: usize) -> Vec<u8> {
    let mut value = u32::from(seed);
    (0..length)
        .map(|_| {
            value = value.wrapping_mul(0x0019_660D).wrapping_add(0x3C6E_F35F);
            value.to_be_bytes()[0]
        })
        .collect()
}
