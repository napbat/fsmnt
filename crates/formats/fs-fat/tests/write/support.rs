//! Test volumes, and a checker that compares the FAT with the directories.

use std::collections::{BTreeMap, BTreeSet};

use fs_fat::{Fat, FatTime, FatType};
use fsmnt_parser_core::io::FsReadSeek;
use fsmnt_testkit::Cursor;
use fsmnt_testkit::fat::EmptyFat;

/// 2024-05-06 07:08:10.
pub(crate) const TIME: FatTime = FatTime::new(44 << 9 | 5 << 5 | 6, 7 << 11 | 8 << 5 | 5, 0);

pub(crate) const FAT12: EmptyFat = EmptyFat {
    bits: 12,
    sector_size: 512,
    sectors_per_cluster: 1,
    clusters: 400,
    root_entries: 64,
};

pub(crate) const FAT16: EmptyFat = EmptyFat {
    bits: 16,
    sector_size: 512,
    sectors_per_cluster: 2,
    clusters: 4200,
    root_entries: 64,
};

/// The specification wants more clusters, but tools make such volumes too.
pub(crate) const FAT32: EmptyFat = EmptyFat {
    bits: 32,
    sector_size: 512,
    sectors_per_cluster: 1,
    clusters: 400,
    root_entries: 0,
};

/// What [`check`] found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Contents {
    /// The content of each file, by its path.
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) directories: BTreeSet<String>,
    /// The clusters in use that no entry leads to.
    pub(crate) lost: u32,
}

/// Reads the whole volume, and panics if two objects share a cluster, if a
/// chain leads to a free cluster, or if a chain is too short.
pub(crate) fn check(image: &[u8]) -> Contents {
    let mut fs = Cursor::new(image.to_vec());
    let fat = Fat::new(&mut fs).expect("open the volume");
    let mut found = Contents::default();
    let mut used = BTreeSet::new();
    if fat.fat_type() == FatType::Fat32 {
        claim(&fat, &mut fs, fat.root_cluster(), &mut used, "/");
    }
    walk(&fat, &mut fs, "", 0, &mut used, &mut found);

    let free = fat.free_clusters(&mut fs).expect("count the free clusters");
    let used = u32::try_from(used.len()).expect("a small volume");
    found.lost = fat.total_clusters() - free - used;
    found
}

/// Takes all clusters of a chain, and returns their number.
fn claim(
    fat: &Fat,
    fs: &mut Cursor<Vec<u8>>,
    first: u32,
    used: &mut BTreeSet<u32>,
    path: &str,
) -> u64 {
    let mut next = Some(first);
    let mut count = 0;
    while let Some(cluster) = next {
        assert!(cluster >= 2, "{path}: the chain leads to a free cluster");
        assert!(
            used.insert(cluster),
            "{path}: cluster {cluster} has two users"
        );
        next = fat
            .next_cluster(fs, cluster)
            .unwrap_or_else(|error| panic!("{path}: {error}"));
        count += 1;
    }
    count
}

fn walk(
    fat: &Fat,
    fs: &mut Cursor<Vec<u8>>,
    path: &str,
    own_cluster: u32,
    used: &mut BTreeSet<u32>,
    found: &mut Contents,
) {
    let directory = fat.open(fs, path).expect("open a directory");
    let mut entries = directory.dir_entries().expect("list a directory");
    let mut short_names = BTreeSet::new();
    while let Some(entry) = entries.next(fs) {
        let entry = entry.expect("read an entry");
        if entry.is_volume_id() {
            continue;
        }
        let name = entry.name().expect("memory");
        assert!(short_names.insert(*entry.short_name()), "{path}/{name}");
        let first = entry.first_cluster();
        if name == "." {
            assert_eq!(first, own_cluster, "{path}/.");
        }
        if entry.is_dot_or_dotdot() {
            continue;
        }
        let child = format!("{path}/{name}");
        let clusters = match first {
            0 => 0,
            first => claim(fat, fs, first, used, &child),
        };
        if entry.is_directory() {
            walk(fat, fs, &child, first, used, found);
            let parent = fat
                .open(fs, &format!("{child}/.."))
                .expect("open the parent");
            let expected = if path.is_empty() {
                fat.root_cluster()
            } else {
                own_cluster
            };
            assert_eq!(parent.first_cluster().unwrap_or(0), expected, "{child}/..");
            found.directories.insert(child);
        } else {
            let size = u64::from(entry.file_size());
            assert!(clusters * u64::from(fat.cluster_size()) >= size, "{child}");
            let file = fat.open(fs, &child).expect("open a file");
            let mut content = vec![0; usize::try_from(size).expect("a small file")];
            file.data()
                .expect("a file has data")
                .read_exact(fs, &mut content)
                .expect("read a file");
            found.files.insert(child, content);
        }
    }
}

/// Bytes that differ from zeros and from the bytes of another seed.
pub(crate) fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (1..=251_u8)
        .cycle()
        .map(|byte| byte ^ seed.wrapping_mul(31))
        .take(length)
        .collect()
}
