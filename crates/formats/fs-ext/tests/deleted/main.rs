//! Deleted files of volumes that the drivers of Linux wrote. `testdata/gen-deleted.sh`
//! makes them, with a list of what it did.

mod hostile;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use fs_ext::{DeletedEvidence, DeletedSpace, Ext, ExtDeletedFile, ExtDeletedFiles, ExtError};
use fsmnt_testkit::{Cursor, FailingAllocator};
use sha2::{Digest as _, Sha256};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

struct Volume {
    image: Cursor<Vec<u8>>,
    ext: Ext,
    /// What the script did with each deleted file, and the hash of its content.
    deleted: BTreeMap<String, (String, String)>,
}

fn image(name: &str) -> Vec<u8> {
    let path = format!("testdata/deleted-{name}.img.zst");
    let image = fsmnt_testkit::read_zstd_fixture(env!("CARGO_MANIFEST_DIR"), path);
    image.expect("Git tracks this fixture")
}

fn find(ext: &Ext, image: &mut Cursor<Vec<u8>>) -> Result<ExtDeletedFiles, ExtError> {
    let length = image.get_ref().len() as u64;
    ext.deleted_files(image, length, &mut |_, _| true)
}

fn read(
    ext: &Ext,
    image: &mut Cursor<Vec<u8>>,
    file: &ExtDeletedFile,
) -> Result<Vec<u8>, ExtError> {
    let opened = file.open(ext)?;
    let mut content = vec![0; usize::try_from(opened.len()).expect("a small file")];
    let count = opened.read_at(ext, image, 0, &mut content)?;
    assert_eq!(count, content.len());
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
        ext: Ext::new(&mut image).expect("a clean volume"),
        image,
        deleted: deleted.collect(),
    }
}

/// What the crate tells about a file, and the hash of its content.
type Recovered = (DeletedSpace, DeletedEvidence, Option<String>);

impl Volume {
    fn find(&mut self) -> ExtDeletedFiles {
        find(&self.ext, &mut self.image).expect("the deleted files")
    }

    fn hash(&mut self, file: &ExtDeletedFile) -> Option<String> {
        let content = read(&self.ext, &mut self.image, file).ok()?;
        let digest = Sha256::digest(&content);
        Some(digest.iter().fold(String::new(), |mut text, byte| {
            write!(text, "{byte:02x}").expect("a text");
            text
        }))
    }

    /// Finds the files, which all have another path.
    fn named(&mut self) -> BTreeMap<String, Recovered> {
        let found = self.find();
        let mut named = BTreeMap::new();
        for file in found.files() {
            let path = String::from_utf8(file.path.clone()).expect("UTF-8");
            let values = (file.space, file.evidence, self.hash(file));
            assert_eq!(
                named.insert(path.clone(), values),
                None,
                "two times: {path}"
            );
        }
        named
    }
}

/// The driver of ext4 clears the inode, but the journal has all files of these volumes.
#[test]
fn the_journal_has_the_files_of_ext3_and_ext4() {
    for name in ["ext3", "ext4", "ext4-1k"] {
        let mut volume = open(name);
        let mut files = volume.named();
        for directory in ["gone", "gone/below"] {
            assert!(files.remove(directory).is_some(), "{name}: {directory}");
        }
        for (path, (what, hash)) in &volume.deleted {
            let (space, evidence, content) = files.remove(path).expect("a deleted file");
            assert_eq!(evidence, DeletedEvidence::Journal, "{name}: {path}");
            if what == "was-reused" && space != DeletedSpace::Free {
                continue;
            }
            assert_eq!(space, DeletedSpace::Free, "{name}: {path}");
            // The last change of this one is not in the journal, so this is an older state.
            let is_right = content.as_ref() == Some(hash);
            assert_eq!(is_right, what != "late", "{name}: {path}");
        }
        // A file that has another name now is not a deleted one.
        assert!(files.is_empty(), "{name}: {files:?}");
    }
}

#[test]
fn only_the_last_transactions_are_in_the_journal() {
    let mut volume = open("ext4-wrapped");
    let files = volume.named();
    let wanted: Vec<_> = (0..20)
        .map(|number| format!("last/new-{number:02}"))
        .collect();
    assert!(files.keys().eq(&wanted), "{files:?}");
    for (path, (space, _, content)) in files {
        assert_eq!(space, DeletedSpace::Free);
        assert_eq!(content.as_ref(), Some(&volume.deleted[&path].1), "{path}");
    }
}

/// The driver of ext2 keeps the inode, but it clears the number in the directory.
#[test]
fn ext2_has_the_content_and_the_names_apart() {
    let mut volume = open("ext2");
    let found = volume.find();
    let hashes: BTreeSet<_> = volume
        .deleted
        .values()
        .map(|(_, hash)| hash.clone())
        .collect();
    let mut names = BTreeSet::new();
    let mut recovered = BTreeSet::new();
    for file in found.files() {
        if file.path.is_empty() {
            assert_eq!(file.evidence, DeletedEvidence::Inode);
            assert!(file.deleted.is_some() && file.is_orphan);
            if file.space == DeletedSpace::Free {
                let hash = volume.hash(file).expect("the content");
                assert!(hashes.contains(&hash), "inode {}", file.inode_number);
                recovered.insert(hash);
            }
        } else {
            assert_eq!(file.evidence, DeletedEvidence::Name);
            assert_eq!(file.space, DeletedSpace::Unknown);
            assert!(matches!(file.open(&volume.ext), Err(ExtError::NotFound)));
            names.insert(String::from_utf8(file.path.clone()).expect("UTF-8"));
        }
    }
    assert!(recovered.len() >= 82, "{}", recovered.len());
    let missing: Vec<_> = volume
        .deleted
        .keys()
        .filter(|path| !names.contains(*path))
        .collect();
    // The new owner of an inode also has the place of the name. The entries of a directory
    // that is gone have no directory.
    let is_expected = |path: &&&String| path.starts_with("gone/") || path.contains("reused-inode");
    assert!(missing.iter().all(|path| is_expected(&path)), "{missing:?}");
}

/// The blocks that another file had later are not the content, also if they are free.
#[test]
fn space_that_another_file_had_is_reused() {
    for name in ["ext2-full", "ext4-full"] {
        let mut volume = open(name);
        let found = volume.find();
        let mut states = Vec::new();
        for file in found.files() {
            if file.space == DeletedSpace::Free {
                let hash = volume.hash(file);
                let is_known = volume
                    .deleted
                    .values()
                    .any(|(_, known)| Some(known) == hash.as_ref());
                assert!(is_known, "{name}: inode {}", file.inode_number);
            }
            if file.evidence != DeletedEvidence::Name {
                states.push((file.size, file.space));
            }
        }
        states.sort_by_key(|(size, _)| *size);
        let (_, large) = states.pop().expect("the large file");
        println!("{name}: {large:?} {states:?}");
    }
}

/// Before version 5.13, Linux kept the bytes of a removed name.
#[test]
fn a_removed_name_of_an_inode_in_use_tells_nothing_about_the_content() {
    let mut volume = open("ext4-1k");
    let many = volume
        .ext
        .root_directory()
        .lookup(&mut volume.image, b"many");
    let many = many.expect("a directory").inode_number;
    let name = b"kept-fragmented.bin";
    // The directory, and its copies in the journal.
    for block in volume.image.get_mut().as_chunks_mut::<1024>().0 {
        let is_directory = block[8..12] == *b".\0\0\0" && block[20..22] == *b"..";
        if !is_directory || !block.windows(name.len()).any(|part| part == name) {
            continue;
        }
        let mut last = 0;
        loop {
            let length = usize::from(u16::from_le_bytes([block[last + 4], block[last + 5]]));
            if last + length >= block.len() {
                break;
            }
            last += length;
        }
        // The last entry covers the rest of the block.
        let end = last + 8 + usize::from(block[last + 6]).next_multiple_of(4);
        block[end..end + 4].copy_from_slice(&many.to_le_bytes());
        block[end + 4..end + 8].copy_from_slice(&[20, 0, 9, 1]);
        block[end + 8..end + 17].copy_from_slice(b"older.txt");
    }
    let files = volume.named();
    let (space, evidence, content) = &files["docs/older.txt"];
    assert_eq!(*space, DeletedSpace::InodeInUse);
    assert_eq!(*evidence, DeletedEvidence::Name);
    assert_eq!(*content, None);
}
