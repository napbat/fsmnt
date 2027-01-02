//! Names, directories and moves.

use fs_exfat::{
    ExFat, ExFatAttributeChange, ExFatError, ExFatFileAttributes, ExFatTimestamp, ExFatWriter,
};
use fsmnt_testkit::{Cursor, checked_locks};

use crate::support::{LARGE, LAYOUTS, MEDIUM, SMALL, TIME, check, entry, pattern};

#[test]
fn names_ignore_the_case_as_the_volume_says() {
    let mut fs = Cursor::new(MEDIUM.build());
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    for name in ["Größe 日本.txt", ".profile", "a", "ß"] {
        volume
            .create_file(&mut fs, name, TIME)
            .expect("create a file");
    }
    for taken in ["GRÖßE 日本.TXT", "A", ".PROFILE"] {
        let result = volume.create_file(&mut fs, taken, TIME);
        assert!(matches!(result, Err(ExFatError::AlreadyExists)), "{taken}");
    }
    volume.flush(&mut fs).expect("flush");
    let found = check(fs.get_ref());
    assert!(found.files.contains_key("/Größe 日本.txt"));
    assert_eq!(found.files.len(), 4);
}

#[test]
fn a_name_that_exfat_cannot_store_is_an_error() {
    let mut fs = Cursor::new(SMALL.build());
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let long = "x".repeat(256);
    for name in ["a:b", "a*", "tab\t", "dot.", "space ", &long] {
        let result = volume.create_file(&mut fs, name, TIME);
        assert!(matches!(result, Err(ExFatError::InvalidName)), "{name:?}");
    }
    let longest = "x".repeat(255);
    volume
        .create_file(&mut fs, &longest, TIME)
        .expect("create a file");
    volume.flush(&mut fs).expect("flush");
    assert!(
        check(fs.get_ref())
            .files
            .contains_key(&format!("/{longest}"))
    );
}

#[test]
fn directories_grow_and_give_their_slots_back() {
    for layout in LAYOUTS {
        let mut fs = Cursor::new(layout.build());
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        volume
            .create_directory(&mut fs, "sub", TIME)
            .expect("create a directory");
        for number in 0..60 {
            for parent in ["", "sub/"] {
                let name = format!("{parent}{number} {}", "long ".repeat(number % 20 + 1) + "x");
                volume
                    .create_file(&mut fs, &name, TIME)
                    .expect("create a file");
            }
        }
        // The two directories took turns, so neither is contiguous.
        if layout.cluster_size() == 512 {
            volume.flush(&mut fs).expect("flush");
            assert!(!entry(&mut fs, "sub").no_fat_chain());
        }
        volume.flush(&mut fs).expect("flush");
        let size = entry(&mut fs, "sub").data_length();
        for number in 0..60 {
            let name = format!("sub/{number} {}", "long ".repeat(number % 20 + 1) + "x");
            volume.remove_file(&mut fs, &name).expect("remove a file");
        }
        for number in 0..60 {
            volume
                .create_file(&mut fs, &format!("sub/again {number}"), TIME)
                .expect("create a file");
        }
        volume.flush(&mut fs).expect("flush");
        assert_eq!(entry(&mut fs, "sub").data_length(), size);
        volume.finish(&mut fs).expect("finish");
        volume.flush(&mut fs).expect("flush");
        let found = check(fs.get_ref());
        assert_eq!((found.files.len(), found.lost), (120, 0), "{layout:?}");
    }
}

#[test]
fn slots_after_the_end_of_a_directory_stay_hidden() {
    let mut fs = Cursor::new(LARGE.build());
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    for name in ["one", "two", "three"] {
        volume
            .create_file(&mut fs, name, TIME)
            .expect("create a file");
    }
    // A tool ended the directory with one 0, and left the old entries after it.
    let root = volume.exfat().root_directory_cluster();
    let root = volume
        .exfat()
        .cluster_offset(root)
        .expect("a valid cluster");
    let first = usize::try_from(root).expect("a small volume") + 2 * 32;
    let mut image = fs.into_inner();
    image[first] = 0;
    let mut fs = Cursor::new(image);
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    for (count, name) in (1..).zip(["new", "a name with more than fifteen letters"]) {
        volume
            .create_file(&mut fs, name, TIME)
            .expect("create a file");
        volume.flush(&mut fs).expect("flush");
        assert_eq!(check(fs.get_ref()).files.len(), count);
    }
}

#[test]
fn rename_moves_replaces_and_changes_the_case() {
    for layout in LAYOUTS {
        let mut fs = Cursor::new(layout.build());
        let mut volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        for path in ["one", "one/two", "three", "empty"] {
            volume
                .create_directory(&mut fs, path, TIME)
                .expect("create a directory");
        }
        for (seed, path) in (1..).zip(["one/two/file", "three/Other file", "three/b"]) {
            let file = volume
                .create_file(&mut fs, path, TIME)
                .expect("create a file");
            volume
                .write(&mut fs, &file, 0, &pattern(seed, 3000), TIME)
                .expect("write a file");
        }
        let fs = &mut fs;
        let result = volume.rename(fs, "one", "one/two/below", false);
        assert!(matches!(result, Err(ExFatError::MoveIntoItself)));
        let result = volume.rename(fs, "one/two/file", "three/b", false);
        assert!(matches!(result, Err(ExFatError::AlreadyExists)));
        let result = volume.rename(fs, "three/b", "three/missing/b", false);
        assert!(matches!(result, Err(ExFatError::NotFound)));
        let result = volume.rename(fs, "one", "three", true);
        assert!(matches!(result, Err(ExFatError::DirectoryNotEmpty)));
        let result = volume.rename(fs, "three/b", "empty", true);
        assert!(matches!(result, Err(ExFatError::IsADirectory)));
        let result = volume.rename(fs, "empty", "three/b", true);
        assert!(matches!(result, Err(ExFatError::NotADirectory)));

        volume
            .rename(fs, "one/two", "three/Two", false)
            .expect("move a directory");
        volume
            .rename(fs, "one", "empty", true)
            .expect("replace an empty directory");
        volume
            .rename(fs, "three/Two/file", "three/B", true)
            .expect("replace a file, and change the case of its name");
        volume
            .rename(fs, "three/OTHER FILE", "three/other FILE", false)
            .expect("change the case");
        volume.finish(fs).expect("finish");

        volume.flush(fs).expect("flush");
        let found = check(fs.get_ref());
        assert_eq!(found.lost, 0);
        let directories: Vec<_> = found.directories.iter().map(String::as_str).collect();
        assert_eq!(directories, ["/empty", "/three", "/three/Two"]);
        assert_eq!(found.files.len(), 2);
        assert_eq!(found.files["/three/B"], pattern(1, 3000));
        assert_eq!(found.files["/three/other FILE"], pattern(2, 3000));
    }
}

#[test]
fn a_directory_goes_only_when_it_is_empty() {
    let mut fs = Cursor::new(SMALL.build());
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let free = volume.free_clusters();
    volume
        .create_directory(&mut fs, "sub", TIME)
        .expect("create a directory");
    volume
        .create_file(&mut fs, "sub/file", TIME)
        .expect("create a file");
    let result = volume.remove_directory(&mut fs, "sub");
    assert!(matches!(result, Err(ExFatError::DirectoryNotEmpty)));
    let result = volume.remove_directory(&mut fs, "sub/file");
    assert!(matches!(result, Err(ExFatError::NotADirectory)));
    let result = volume.remove_file(&mut fs, "sub");
    assert!(matches!(result, Err(ExFatError::IsADirectory)));
    let result = volume.remove_directory(&mut fs, "/");
    assert!(matches!(result, Err(ExFatError::InvalidName)));
    volume
        .remove_file(&mut fs, "sub/file")
        .expect("remove the file");
    volume
        .remove_directory(&mut fs, "sub")
        .expect("remove the directory");
    assert_eq!(volume.free_clusters(), free);
}

#[test]
fn attributes_and_times_change_alone() {
    let mut fs = Cursor::new(MEDIUM.build());
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    volume
        .create_file(&mut fs, "file", TIME)
        .expect("create a file");
    let created = ExFatTimestamp::new(0x1234, 0x4321, 150, 0x84);
    let change = ExFatAttributeChange {
        created: Some(created),
        set: ExFatFileAttributes::HIDDEN
            | ExFatFileAttributes::READ_ONLY
            | ExFatFileAttributes::DIRECTORY,
        clear: ExFatFileAttributes::ARCHIVE,
        ..ExFatAttributeChange::default()
    };
    volume
        .set_attributes(&mut fs, "file", &change)
        .expect("change the attributes");
    volume
        .set_attributes(&mut fs, "/", &change)
        .expect("the root ignores the change");
    volume.flush(&mut fs).expect("flush");
    check(fs.get_ref());
    volume.flush(&mut fs).expect("flush");
    let entry = entry(&mut fs, "file");
    assert_eq!(
        entry.file_attributes(),
        ExFatFileAttributes::HIDDEN | ExFatFileAttributes::READ_ONLY
    );
    assert_eq!(entry.create_timestamp(), created);
    assert_eq!(entry.modify_timestamp(), TIME);
}

/// The specification permits entries of a vendor after the name. They can have
/// clusters of their own.
#[test]
fn vendor_entries_move_and_go_with_their_file() {
    let mut fs = Cursor::new(MEDIUM.build());
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let free = volume.free_clusters();
    volume
        .create_file(&mut fs, "file", TIME)
        .expect("create a file");
    let data = volume
        .create_file(&mut fs, "data", TIME)
        .expect("create a file");
    volume
        .write(&mut fs, &data, 0, &pattern(1, 3000), TIME)
        .expect("write a file");
    drop(data);

    // Give the clusters of the second file to the first one.
    volume.flush(&mut fs).expect("flush");
    let cluster = entry(&mut fs, "data").first_cluster();
    let root = volume.exfat().root_directory_cluster();
    let root = volume
        .exfat()
        .cluster_offset(root)
        .expect("a valid cluster");
    let file = usize::try_from(root).expect("a small volume") + 2 * 32;
    let mut image = fs.into_inner();
    image[file + 3 * 32..file + 7 * 32].fill(0);
    let vendor = file + 3 * 32;
    image[vendor..vendor + 2].copy_from_slice(&[0xE1, 0x03]);
    image[vendor + 20..vendor + 24].copy_from_slice(&cluster.to_le_bytes());
    image[vendor + 24..vendor + 32].copy_from_slice(&3000_u64.to_le_bytes());
    image[file + 1] = 3;
    let sum = image[file..file + 4 * 32]
        .iter()
        .enumerate()
        .filter(|(index, _)| !matches!(index, 2 | 3))
        .fold(0_u16, |sum, (_, &byte)| {
            sum.rotate_right(1).wrapping_add(u16::from(byte))
        });
    image[file + 2..file + 4].copy_from_slice(&sum.to_le_bytes());

    let mut fs = Cursor::new(image);
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    volume
        .rename(&mut fs, "file", "a longer name for the file", false)
        .expect("rename");
    volume.flush(&mut fs).expect("flush");
    let moved = entry(&mut fs, "a longer name for the file");
    assert!(moved.checksum_valid());
    assert_eq!(moved.secondary_count(), 4);
    volume
        .remove_file(&mut fs, "a longer name for the file")
        .expect("remove");
    assert_eq!(volume.free_clusters(), free);
}

/// The FAT does not describe a contiguous directory, so the reader must take
/// its clusters from its entry set.
#[test]
fn a_contiguous_directory_has_all_its_files() {
    let mut fs = Cursor::new(SMALL.build());
    let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    volume
        .create_directory(&mut fs, "sub", TIME)
        .expect("create a directory");
    for number in 0..40 {
        volume
            .create_file(&mut fs, &format!("sub/{number}"), TIME)
            .expect("create a file");
    }
    volume.flush(&mut fs).expect("flush");
    let directory = entry(&mut fs, "sub");
    assert!(directory.no_fat_chain());
    assert!(directory.data_length() > 512);
    volume.flush(&mut fs).expect("flush");
    assert_eq!(check(fs.get_ref()).files.len(), 40);
}

#[test]
fn a_label_changes_in_the_root_directory() {
    for layout in LAYOUTS {
        let mut fs = Cursor::new(layout.build());
        let volume = ExFatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        for label in [
            "",
            "My Label",
            "gr\u{F6}\u{DF}e \u{1F4BE}",
            "",
            "12345678901",
        ] {
            volume.set_label(&mut fs, label).expect("set");
            volume.flush(&mut fs).expect("flush");
            let exfat = ExFat::new(&mut fs).expect("open the volume");
            let name = exfat.volume_name(&mut fs).expect("read the label");
            assert_eq!(name.unwrap_or_default(), label);
        }
        for label in ["123456789012", "a/b", "a\n"] {
            let result = volume.set_label(&mut fs, label);
            assert!(matches!(result, Err(ExFatError::InvalidName)), "{label:?}");
        }
    }
}
