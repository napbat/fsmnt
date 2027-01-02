//! Test volumes, and a checker that compares the bitmap with the directories.

use std::collections::{BTreeMap, BTreeSet};

use fs_exfat::{ExFat, ExFatDirEntries, ExFatDirItem, ExFatEntrySet, ExFatFile, ExFatTimestamp};
use fsmnt_parser_core::io::FsReadSeek;
use fsmnt_testkit::Cursor;
use fsmnt_testkit::exfat::EmptyExFat;

/// 2024-05-06 07:08:10 UTC.
pub(crate) const TIME: ExFatTimestamp =
    ExFatTimestamp::new(44 << 9 | 5 << 5 | 6, 7 << 11 | 8 << 5 | 5, 0, 0x80);

/// The offset of the volume flags. Bit 1 marks a dirty volume.
pub(crate) const FLAGS: usize = 106;

/// The smallest clusters: a long name does not fit in one.
pub(crate) const SMALL: EmptyExFat = EmptyExFat {
    sector_size: 512,
    sectors_per_cluster: 1,
    clusters: 600,
};

pub(crate) const MEDIUM: EmptyExFat = EmptyExFat {
    sector_size: 512,
    sectors_per_cluster: 4,
    clusters: 400,
};

pub(crate) const LARGE: EmptyExFat = EmptyExFat {
    sector_size: 4096,
    sectors_per_cluster: 1,
    clusters: 200,
};

pub(crate) const LAYOUTS: [EmptyExFat; 3] = [SMALL, MEDIUM, LARGE];

/// What [`check`] found.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Contents {
    /// The content of each file, by its path.
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) directories: BTreeSet<String>,
    /// The clusters in use that no entry set leads to.
    pub(crate) lost: u32,
}

struct Checker {
    exfat: ExFat,
    fs: Cursor<Vec<u8>>,
    used: BTreeSet<u32>,
    found: Contents,
}

/// Reads the whole volume, and panics if two objects share a cluster, if an
/// object uses a free cluster, or if an entry set is wrong.
pub(crate) fn check(image: &[u8]) -> Contents {
    let mut fs = Cursor::new(image.to_vec());
    let mut exfat = ExFat::new(&mut fs).expect("open the volume");
    exfat.load_metadata(&mut fs).expect("load the metadata");
    assert!(exfat.boot_checksum_valid());
    let root = exfat.root_directory_cluster();
    // The bitmap and the up-case table are before the root directory.
    let mut used: BTreeSet<_> = (2..root).collect();
    let mut chain = exfat.cluster_iter(root);
    while let Some(cluster) = chain.next(&mut fs) {
        assert!(used.insert(cluster.expect("read the FAT")));
    }
    let mut checker = Checker {
        exfat: exfat.clone(),
        fs,
        used,
        found: Contents::default(),
    };
    checker.walk(exfat.root_dir_entries(), "");
    let bitmap = exfat.bitmap().expect("the bitmap is loaded");
    for &cluster in &checker.used {
        assert!(bitmap.is_allocated(cluster).expect("a valid cluster"));
    }
    let used = u32::try_from(checker.used.len()).expect("a small volume");
    checker.found.lost = bitmap.allocated_count() - used;
    checker.found
}

impl Checker {
    fn walk(&mut self, mut entries: ExFatDirEntries<'_>, path: &str) {
        let exfat = self.exfat.clone();
        let upcase = exfat.upcase_table().expect("the table is loaded");
        let mut names = BTreeSet::new();
        while let Some(item) = entries.next(&mut self.fs) {
            let ExFatDirItem::FileEntry(entry) = item.expect("read an entry set") else {
                continue;
            };
            let child = format!("{path}/{}", entry.name_string().expect("memory"));
            assert!(entry.checksum_valid(), "{child}");
            let hash = upcase.name_hash_for_name(entry.name());
            assert_eq!(entry.name_hash(), hash, "{child}");
            let upper: Vec<_> = entry.name().iter().map(|&c| upcase.upcase(c)).collect();
            assert!(names.insert(upper), "{child} exists twice");
            assert!(entry.valid_data_length() <= entry.data_length(), "{child}");
            self.claim(&entry, &child);
            if entry.is_directory() {
                let size = u64::from(exfat.cluster_size());
                assert!(entry.data_length().is_multiple_of(size) && entry.data_length() > 0);
                assert_eq!(entry.valid_data_length(), entry.data_length(), "{child}");
                self.walk(exfat.dir_entries_of(&entry), &child);
                self.found.directories.insert(child);
            } else {
                let size = usize::try_from(entry.data_length()).expect("a small file");
                let mut content = vec![0; size];
                ExFatFile::from_entry(&exfat, &mut self.fs, &entry)
                    .and_then(|mut file| file.read_exact(&mut self.fs, &mut content))
                    .expect("read a file");
                self.found.files.insert(child, content);
            }
        }
    }

    /// Takes all clusters of an object.
    fn claim(&mut self, entry: &ExFatEntrySet, path: &str) {
        let size = u64::from(self.exfat.cluster_size());
        let count = entry.data_length().div_ceil(size);
        let mut cluster = entry.first_cluster();
        assert_eq!(cluster == 0, count == 0, "{path}");
        for index in 0..count {
            if index > 0 {
                cluster = if entry.no_fat_chain() {
                    cluster + 1
                } else {
                    self.exfat
                        .next_cluster(&mut self.fs, cluster)
                        .expect("read the FAT")
                        .unwrap_or_else(|| panic!("{path}: the chain is too short"))
                };
            }
            assert!(
                self.used.insert(cluster),
                "{path}: cluster {cluster} has two users"
            );
        }
    }
}

/// Returns the entry set of a path.
pub(crate) fn entry(fs: &mut Cursor<Vec<u8>>, path: &str) -> ExFatEntrySet {
    let mut exfat = ExFat::new(fs).expect("open the volume");
    exfat.load_metadata(fs).expect("load the metadata");
    exfat.open(fs, path).expect("find the path")
}

/// Bytes that differ from zeros and from the bytes of another seed.
pub(crate) fn pattern(seed: u8, length: usize) -> Vec<u8> {
    (1..=251_u8)
        .cycle()
        .map(|byte| byte ^ seed.wrapping_mul(31))
        .take(length)
        .collect()
}

/// Stores the checksum of a changed main boot region.
pub(crate) fn seal_boot_region(image: &mut [u8], sector: usize) {
    let sum = image[..11 * sector]
        .iter()
        .enumerate()
        .filter(|(index, _)| !matches!(index, 106 | 107 | 112))
        .fold(0_u32, |sum, (_, &byte)| {
            sum.rotate_right(1).wrapping_add(u32::from(byte))
        });
    for bytes in image[11 * sector..12 * sector].as_chunks_mut::<4>().0 {
        *bytes = sum.to_le_bytes();
    }
}
