//! Deleted files of volumes that the driver of Linux wrote. `testdata/gen-deleted.sh` makes
//! them, with a list of what it did.

mod hostile;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use fs_fat::{ClusterState, Fat, FatDeletedFile, FatError};
use fsmnt_testkit::{Cursor, FailingAllocator};
use sha2::{Digest as _, Sha256};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// What the crate tells about a file: the state, whether it is a guess, and the content.
type Recovered = (ClusterState, bool, Option<String>);

struct Volume {
    image: Cursor<Vec<u8>>,
    fat: Fat,
    /// What the script did with each deleted file, and the hash of its content.
    deleted: BTreeMap<String, (String, String)>,
}

fn image(name: &str) -> Vec<u8> {
    let path = format!("testdata/deleted-{name}.img.zst");
    let image = fsmnt_testkit::read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path);
    image.expect("Git tracks this fixture")
}

fn mount(image: &mut Cursor<Vec<u8>>) -> Result<Fat, FatError> {
    Fat::new(image)
}

fn read(fat: &Fat, image: &mut Cursor<Vec<u8>>, offset: u64) -> Result<Vec<u8>, FatError> {
    let (entry, file) = fat.open_deleted(image, offset)?;
    let length = usize::try_from(entry.file_size()).expect("a small file");
    // A damaged entry can state any length.
    let mut content = vec![0; length.min(1 << 20)];
    let count = file.read_at(image, 0, &mut content)?;
    content.truncate(count);
    Ok(content)
}

fn open(name: &str) -> Volume {
    let root = env!("CARGO_MANIFEST_DIR");
    let mut image = Cursor::new(image(name));
    let list = std::fs::read_to_string(format!("{root}/testdata/deleted-{name}.tsv"));
    let list = list.expect("Git tracks this list");
    let deleted = list.lines().filter_map(|line| {
        let fields: Vec<_> = line.split('\t').map(str::to_owned).collect();
        let [what, path, _, hash] = <[String; 4]>::try_from(fields).expect("four values");
        (what != "live").then_some((path, (what, hash)))
    });
    Volume {
        fat: mount(&mut image).expect("a volume"),
        image,
        deleted: deleted.collect(),
    }
}

impl Volume {
    fn find(&mut self) -> Vec<FatDeletedFile> {
        let found = self.fat.deleted_files(&mut self.image, &mut |_, _| true);
        found.expect("the deleted files")
    }

    /// Finds the files, which all have another path, and the directories.
    fn named(&mut self) -> (BTreeMap<String, Recovered>, Vec<FatDeletedFile>) {
        let (directories, files): (Vec<_>, Vec<_>) =
            self.find().into_iter().partition(|file| file.is_directory);
        let mut named = BTreeMap::new();
        for file in files {
            let content = read(&self.fat, &mut self.image, file.offset).ok();
            let hash = content.map(|content| {
                let digest = Sha256::digest(&content);
                digest.iter().fold(String::new(), |mut text, byte| {
                    write!(text, "{byte:02x}").expect("a text");
                    text
                })
            });
            let values = (file.state, file.is_guess, hash);
            let old = named.insert(file.path, values);
            assert_eq!(old, None, "one path for two files");
        }
        (named, directories)
    }
}

/// Takes a file from the list, also if only the end of its path is known.
fn take(files: &mut BTreeMap<String, Recovered>, path: &str) -> Option<Recovered> {
    let mut end = path;
    loop {
        if let Some(file) = files.remove(end) {
            return Some(file);
        }
        end = end.split_once('/')?.1;
    }
}

#[test]
fn all_deleted_files_have_their_content() {
    for name in ["fat12", "fat16", "fat32"] {
        let mut volume = open(name);
        let (mut files, directories) = volume.named();
        check(name, &volume.deleted, &mut files);
        // The old name of a file that got another name, and then went.
        let old = files.remove("docs/temporary.txt").expect("the old name");
        assert_eq!((old.0, old.1), (ClusterState::Free, true), "{name}");
        assert!(files.is_empty(), "{name}: {files:?}");

        let paths = directories.iter().map(|directory| directory.path.as_str());
        let mut paths: Vec<_> = paths.collect();
        paths.sort_unstable();
        assert_eq!(paths, ["gone", "gone/below", "moved-directory"], "{name}");
    }
}

fn check(
    name: &str,
    deleted: &BTreeMap<String, (String, String)>,
    files: &mut BTreeMap<String, Recovered>,
) {
    for (path, (what, hash)) in deleted {
        let found = if path == "docs/old/SHORT.TXT" {
            // Without a long name, nothing tells the first character.
            "docs/old/_HORT.TXT"
        } else {
            path
        };
        let file = take(files, found).unwrap_or_else(|| panic!("{name}: {path} {files:?}"));
        if what == "parts" {
            // The clusters of the other file are between the ones of this file.
            let is_unknown = name == "fat32";
            let state = if is_unknown {
                ClusterState::Unknown
            } else {
                ClusterState::PartlyReused
            };
            assert_eq!((file.0, file.1), (state, true), "{name}: {path}");
            continue;
        }
        assert_eq!(file.0, ClusterState::Free, "{name}: {path}");
        assert_eq!(file.2.as_ref(), Some(hash), "{name}: {path}");
    }
}

/// Nothing tells where all clusters of the large file were.
#[test]
fn no_file_with_other_content_is_certain() {
    let (files, _) = open("fat16-full").named();
    assert_eq!(files.len(), 11, "{files:?}");
    for (path, (state, is_guess, _)) in files {
        assert!(state != ClusterState::Free || is_guess, "{path}");
    }
}

/// The place of the entry of a cluster in the first table.
fn table_entry(image: &[u8], name: &str, cluster: u32) -> usize {
    let reserved = usize::from(u16::from_le_bytes([image[14], image[15]]));
    let size = if name == "fat32" { 4 } else { 2 };
    reserved * 512 + usize::try_from(cluster).expect("a small volume") * size
}

/// Windows clears the high half of the first cluster, so a used cluster does not tell that
/// this file had it. The volume with FAT32 has more clusters than the low half can tell.
#[test]
fn half_of_a_cluster_number_tells_nothing_about_used_clusters() {
    for (name, state) in [
        ("fat16", ClusterState::Reused),
        ("fat32", ClusterState::Unknown),
    ] {
        let mut volume = open(name);
        let path = "docs/old/one-cluster.txt";
        let find = |volume: &mut Volume| {
            let files = volume.find();
            files
                .into_iter()
                .find(|file| file.path == path)
                .expect("the file")
        };
        let file = find(&mut volume);
        assert_eq!(
            (file.state, file.is_guess),
            (ClusterState::Free, name == "fat32")
        );
        let place = table_entry(volume.image.get_ref(), name, file.first_cluster);
        volume.image.get_mut()[place] = 0xFF;
        assert_eq!(find(&mut volume).state, state, "{name}");
    }
}
