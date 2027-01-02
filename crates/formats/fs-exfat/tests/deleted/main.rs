//! Deleted files of volumes that the driver of Linux wrote. `testdata/gen-deleted.sh` makes
//! them, with a list of what it did.

mod hostile;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use fs_exfat::{ClusterState, ExFat, ExFatDeletedFile, ExFatError};
use fsmnt_testkit::{Cursor, FailingAllocator};
use sha2::{Digest as _, Sha256};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

/// What the crate tells about a file: the state, whether it is a guess, and the content.
type Recovered = (ClusterState, bool, Option<String>);

struct Volume {
    image: Cursor<Vec<u8>>,
    exfat: ExFat,
    /// What the script did with each deleted file, and the hash of its content.
    deleted: BTreeMap<String, (String, String)>,
}

fn image(name: &str) -> Vec<u8> {
    let path = format!("testdata/deleted-{name}.img.zst");
    let image = fsmnt_testkit::read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path);
    image.expect("Git tracks this fixture")
}

fn mount(image: &mut Cursor<Vec<u8>>) -> Result<ExFat, ExFatError> {
    let mut exfat = ExFat::new(image)?;
    exfat.load_metadata(image)?;
    Ok(exfat)
}

fn read(exfat: &ExFat, image: &mut Cursor<Vec<u8>>, offset: u64) -> Result<Vec<u8>, ExFatError> {
    let (entry, file) = exfat.open_deleted(image, offset)?;
    let length = usize::try_from(entry.data_length()).expect("a small file");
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
        exfat: mount(&mut image).expect("a volume"),
        image,
        deleted: deleted.collect(),
    }
}

impl Volume {
    fn find(&mut self) -> Vec<ExFatDeletedFile> {
        let found = self.exfat.deleted_files(&mut self.image, &mut |_, _| true);
        found.expect("the deleted files")
    }

    /// Finds the files, which all have another path, and the directories.
    fn named(&mut self) -> (BTreeMap<String, Recovered>, Vec<ExFatDeletedFile>) {
        let (directories, files): (Vec<_>, Vec<_>) =
            self.find().into_iter().partition(|file| file.is_directory);
        let mut named = BTreeMap::new();
        for file in files {
            let content = read(&self.exfat, &mut self.image, file.offset).ok();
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
    for name in ["exfat", "exfat-512"] {
        let mut volume = open(name);
        let (mut files, directories) = volume.named();
        check(name, &volume.deleted, &mut files);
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
        let found = path;
        let file = take(files, found).unwrap_or_else(|| panic!("{name}: {path} {files:?}"));
        if what == "parts" {
            // The table still has the chain.
            assert!(!file.1, "{name}: {path}");
        }
        assert_eq!(file.0, ClusterState::Free, "{name}: {path}");
        assert_eq!(file.2.as_ref(), Some(hash), "{name}: {path}");
    }
}

/// Nothing tells where all clusters of the large file were.
#[test]
fn no_file_with_other_content_is_certain() {
    let (files, _) = open("exfat-full").named();
    assert_eq!(files.len(), 11, "{files:?}");
    for (path, (state, is_guess, _)) in files {
        assert!(state != ClusterState::Free || is_guess, "{path}");
    }
}

/// Another driver can clear the chain of a deleted file. Then only its start is known.
#[test]
fn a_chain_that_is_not_complete_is_a_guess() {
    let mut volume = open("exfat");
    let path = "docs/fragmented.bin";
    let (files, _) = volume.named();
    assert_eq!((files[path].0, files[path].1), (ClusterState::Free, false));

    let file = volume.find().into_iter().find(|file| file.path == path);
    let file = file.expect("the file");
    assert!(!file.details.is_contiguous);
    let place = volume.exfat.fat_offset() + u64::from(file.first_cluster) * 4;
    let place = usize::try_from(place).expect("a small volume");
    volume.image.get_mut()[place..place + 4].fill(0);
    let (files, _) = volume.named();
    // The other file is between its parts.
    assert_eq!(
        (files[path].0, files[path].1),
        (ClusterState::PartlyReused, true)
    );
}
