//! Names, directories and moves.

use fs_fat::{Fat, FatAttributeChange, FatAttributes, FatError, FatTime, FatWriter};
use fsmnt_testkit::{Cursor, checked_locks};

use crate::support::{FAT12, FAT16, FAT32, TIME, check, pattern};

fn names(fs: &mut Cursor<Vec<u8>>, path: &str) -> Vec<(String, String)> {
    let fat = Fat::new(fs).expect("open the volume");
    let mut entries = fat
        .open(fs, path)
        .and_then(|directory| directory.dir_entries())
        .expect("list the directory");
    let mut names = Vec::new();
    while let Some(entry) = entries.next(fs) {
        let entry = entry.expect("read an entry");
        if !entry.is_dot_or_dotdot() {
            let short = String::from_utf8_lossy(entry.short_name()).into_owned();
            names.push((entry.name().expect("memory"), short));
        }
    }
    names
}

#[test]
fn a_new_name_gets_a_unique_short_name() {
    let mut fs = Cursor::new(FAT16.build());
    let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    volume
        .create_directory(&mut fs, "names", TIME)
        .expect("create a directory");
    let expected = [
        ("README.TXT", "README  TXT"),
        ("lower.txt", "LOWER   TXT"),
        ("Mixed.Txt", "MIXED   TXT"),
        ("A long name.text", "ALONGN~1TEX"),
        ("A long name 2.text", "ALONGN~2TEX"),
        (".profile", "PROFIL~1   "),
        ("a.b.c", "AB~1    C  "),
        ("a+b.c", "A_B~1   C  "),
        ("größe", "GR__E~1    "),
        ("日本", "__~1       "),
        ("exactly13char", "EXACTL~1   "),
        ("ends in number~7", "ENDSIN~1   "),
    ];
    for (name, _) in expected {
        volume
            .create_file(&mut fs, &format!("names/{name}"), TIME)
            .expect("create a file");
    }
    volume.flush(&mut fs).expect("flush");
    let found = names(&mut fs, "names");
    let found: Vec<_> = found
        .iter()
        .map(|(name, short)| (name.as_str(), short.as_str()))
        .collect();
    assert_eq!(found, expected);

    // A short name is a name of the file too, and the case does not matter.
    for taken in ["readme.txt", "alongn~1.tex", "GRÖSSE", "GRÖßE"] {
        let result = volume.create_file(&mut fs, &format!("names/{taken}"), TIME);
        if taken == "GRÖSSE" {
            result.expect("this is another name");
        } else {
            assert!(matches!(result, Err(FatError::AlreadyExists)), "{taken}");
        }
    }
}

#[test]
fn a_short_name_number_grows_into_the_base() {
    let mut fs = Cursor::new(FAT32.build());
    let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    for number in 0..120 {
        volume
            .create_file(&mut fs, &format!("/document number {number}"), TIME)
            .expect("create a file");
    }
    volume.flush(&mut fs).expect("flush");
    let found = names(&mut fs, "/");
    assert_eq!(found[0].1, "DOCUME~1   ");
    assert_eq!(found[9].1, "DOCUM~10   ");
    assert_eq!(found[119].1, "DOCU~120   ");
    volume
        .remove_file(&mut fs, "document number 9")
        .expect("remove a file");
    volume
        .create_file(&mut fs, "document again", TIME)
        .expect("create a file");
    volume.flush(&mut fs).expect("flush");
    let again = names(&mut fs, "/");
    assert!(again.contains(&("document again".into(), "DOCUM~10   ".into())));
}

#[test]
fn a_name_that_fat_cannot_store_is_an_error() {
    let mut fs = Cursor::new(FAT12.build());
    let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let long = "x".repeat(256);
    for name in ["a:b", "a*", "tab\t", "dot.", "space ", &long] {
        let result = volume.create_file(&mut fs, name, TIME);
        assert!(matches!(result, Err(FatError::InvalidName)), "{name:?}");
    }
    let longest = "x".repeat(255);
    volume
        .create_file(&mut fs, &longest, TIME)
        .expect("create a file");
    volume.flush(&mut fs).expect("flush");
    assert_eq!(names(&mut fs, "/")[0].0, longest);
}

#[test]
fn a_volume_label_is_not_a_file() {
    let mut image = FAT16.build();
    let root = {
        let fat = Fat::new(&mut Cursor::new(image.clone())).expect("open the volume");
        usize::try_from(fat.root_dir_offset()).expect("a small volume")
    };
    image[root..root + 12].copy_from_slice(b"DATA       \x08");
    let mut fs = Cursor::new(image);
    let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    volume
        .create_directory(&mut fs, "DATA", TIME)
        .expect("create a directory with the name of the volume");
    volume.flush(&mut fs).expect("flush");
    let fat = Fat::new(&mut fs).expect("open the volume");
    assert!(fat.open(&mut fs, "/data").expect("open it").is_directory());
}

#[test]
fn a_fixed_root_gets_full_but_still_renames() {
    let mut fs = Cursor::new(FAT12.build());
    let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    for number in 0..64 {
        volume
            .create_file(&mut fs, &format!("F{number}"), TIME)
            .expect("create a file");
    }
    for name in ["ONE", "MORE"] {
        let result = volume.create_file(&mut fs, name, TIME);
        assert!(matches!(result, Err(FatError::DirectoryFull)));
        let result = volume.create_directory(&mut fs, name, TIME);
        assert!(matches!(result, Err(FatError::DirectoryFull)));
    }
    volume
        .rename(&mut fs, "F63", "OTHER", false)
        .expect("a rename needs no new slot");
    let result = volume.rename(&mut fs, "OTHER", "needs a long name", false);
    assert!(matches!(result, Err(FatError::DirectoryFull)));
    volume.finish(&mut fs).expect("finish");
    volume.flush(&mut fs).expect("flush");
    let found = check(fs.get_ref());
    assert_eq!((found.files.len(), found.lost), (64, 0));
    assert!(found.files.contains_key("/OTHER"));
}

#[test]
fn a_subdirectory_grows() {
    for layout in [FAT12, FAT16, FAT32] {
        let mut fs = Cursor::new(layout.build());
        let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        volume
            .create_directory(&mut fs, "sub", TIME)
            .expect("create a directory");
        for number in 0..100 {
            volume
                .create_file(&mut fs, &format!("sub/a file with number {number}"), TIME)
                .expect("create a file");
        }
        volume.finish(&mut fs).expect("finish");
        volume.flush(&mut fs).expect("flush");
        let found = check(fs.get_ref());
        assert_eq!((found.files.len(), found.lost), (100, 0), "{layout:?}");
    }
}

#[test]
fn slots_after_the_end_of_a_directory_stay_hidden() {
    let mut image = FAT16.build();
    let fat = Fat::new(&mut Cursor::new(image.clone())).expect("open the volume");
    let root = usize::try_from(fat.root_dir_offset()).expect("a small volume");
    // A tool ended the directory with one 0, and left an old entry after it.
    image[root + 32..root + 44].copy_from_slice(b"OLD     TXT\x20");
    let mut fs = Cursor::new(image);
    let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    volume
        .create_file(&mut fs, "NEW", TIME)
        .expect("create a file");
    volume.flush(&mut fs).expect("flush");
    assert_eq!(names(&mut fs, "/").len(), 1);
}

#[test]
fn rename_moves_replaces_and_changes_the_case() {
    for layout in [FAT12, FAT16, FAT32] {
        let mut fs = Cursor::new(layout.build());
        let mut volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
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
        assert!(matches!(result, Err(FatError::MoveIntoItself)));
        let result = volume.rename(fs, "one/two/file", "three/b", false);
        assert!(matches!(result, Err(FatError::AlreadyExists)));
        let result = volume.rename(fs, "three/b", "three/missing/b", false);
        assert!(matches!(result, Err(FatError::NotFound)));
        let result = volume.rename(fs, "one", "three", true);
        assert!(matches!(result, Err(FatError::DirectoryNotEmpty)));
        let result = volume.rename(fs, "three/b", "empty", true);
        assert!(matches!(result, Err(FatError::IsADirectory)));
        let result = volume.rename(fs, "empty", "three/b", true);
        assert!(matches!(result, Err(FatError::NotADirectory)));

        volume
            .rename(fs, "one/two", "three/Two", false)
            .expect("move a directory");
        volume
            .rename(fs, "one", "empty", true)
            .expect("replace an empty directory");
        volume
            .rename(fs, "three/Two/file", "three/b", true)
            .expect("replace a file");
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
        assert_eq!(found.files["/three/b"], pattern(1, 3000));
        assert_eq!(found.files["/three/other FILE"], pattern(2, 3000));
    }
}

#[test]
fn a_directory_goes_only_when_it_is_empty() {
    let mut fs = Cursor::new(FAT32.build());
    let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    let free = volume.free_clusters();
    volume
        .create_directory(&mut fs, "sub", TIME)
        .expect("create a directory");
    volume
        .create_file(&mut fs, "sub/file", TIME)
        .expect("create a file");
    let result = volume.remove_directory(&mut fs, "sub");
    assert!(matches!(result, Err(FatError::DirectoryNotEmpty)));
    let result = volume.remove_directory(&mut fs, "sub/file");
    assert!(matches!(result, Err(FatError::NotADirectory)));
    let result = volume.remove_file(&mut fs, "sub");
    assert!(matches!(result, Err(FatError::IsADirectory)));
    let result = volume.remove_directory(&mut fs, "/");
    assert!(matches!(result, Err(FatError::InvalidName)));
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
    let mut fs = Cursor::new(FAT16.build());
    let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
    volume
        .create_file(&mut fs, "file", TIME)
        .expect("create a file");
    let created = FatTime::new(0x1234, 0x4321, 150);
    let change = FatAttributeChange {
        created: Some(created),
        set: FatAttributes::HIDDEN | FatAttributes::READ_ONLY | FatAttributes::DIRECTORY,
        clear: FatAttributes::ARCHIVE,
        ..FatAttributeChange::default()
    };
    volume
        .set_attributes(&mut fs, "file", &change)
        .expect("change the attributes");
    volume
        .set_attributes(&mut fs, "/", &change)
        .expect("the root ignores the change");
    volume.flush(&mut fs).expect("flush");
    let fat = Fat::new(&mut fs).expect("open the volume");
    let entry = fat
        .root_dir_entries()
        .find_by_name(&mut fs, "file")
        .expect("the file is there")
        .expect("read the entry");
    assert_eq!(
        entry.attributes(),
        FatAttributes::HIDDEN | FatAttributes::READ_ONLY
    );
    assert_eq!(entry.creation_time(), created);
    assert_eq!(entry.modification_time(), TIME);
}

#[test]
fn a_label_changes_in_the_root_directory_and_in_the_boot_sectors() {
    for layout in [FAT12, FAT16, FAT32] {
        let mut fs = Cursor::new(layout.build());
        let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        // A file can have the same short name.
        volume
            .create_file(&mut fs, "MYLABEL", TIME)
            .expect("create");
        let place = if layout.bits == 32 { 0x47 } else { 0x2B };
        for (label, stored) in [
            ("MyLabel", "MYLABEL"),
            ("a longer 1", "A LONGER 1"),
            ("", "NO NAME"),
            ("12345678901", "12345678901"),
        ] {
            volume.set_label(&mut fs, label, TIME).expect("set");
            volume.flush(&mut fs).expect("flush");
            let fat = Fat::new(&mut fs).expect("open the volume");
            let name = fat.volume_name(&mut fs).expect("read the label");
            let expected = (!label.is_empty()).then_some(stored);
            assert_eq!(name.as_deref(), expected);
            let boot = &fs.get_ref()[place..place + 11];
            assert_eq!(boot, format!("{stored:11}").as_bytes());
            if let Some(copy) = fat.backup_boot_sector() {
                let start = usize::from(copy) * usize::from(fat.sector_size()) + place;
                assert_eq!(
                    &fs.get_ref()[start..start + 11],
                    format!("{stored:11}").as_bytes()
                );
            }
        }
        for label in ["123456789012", "a.b", "\u{E4}", " a", "a\n"] {
            let result = volume.set_label(&mut fs, label, TIME);
            assert!(matches!(result, Err(FatError::InvalidName)), "{label:?}");
        }
        assert!(volume.open(&mut fs, "MYLABEL").is_ok());
    }
}

#[test]
fn a_listing_starts_at_the_slot_after_an_entry() {
    for layout in [FAT12, FAT32] {
        let mut fs = Cursor::new(layout.build());
        let volume = FatWriter::new(&mut fs, checked_locks()).expect("open for writes");
        let root = volume.open(&mut fs, "/").expect("open");
        let create = |fs: &mut Cursor<Vec<u8>>, name: &str| {
            volume.create_file(fs, name, TIME).expect("create");
        };
        for name in ["A", "a middle name of two slots", "B", "C"] {
            create(&mut fs, name);
        }
        let list = |fs: &mut Cursor<Vec<u8>>, from: u32| {
            let found = volume.list(fs, &root, |mut entries, fs| {
                entries.start_at(fs, from).expect("find the slot");
                let mut found = Vec::new();
                while let Some(entry) = entries.next(fs) {
                    let name = entry.expect("an entry").name().expect("memory");
                    found.push((name, entries.position()));
                }
                found
            });
            found.expect("list")
        };
        let all = list(&mut fs, 0);
        for (index, (_, next)) in all.iter().enumerate() {
            assert_eq!(list(&mut fs, *next), all[index + 1..]);
        }
        // The new name is over the slots of four entries, and over two positions. It
        // must not appear there with its short name.
        for (name, _) in &all {
            volume.remove_file(&mut fs, name).expect("remove");
        }
        let long = "a name that needs all of the slots before it and some more of them";
        create(&mut fs, long);
        for (_, next) in &all {
            assert_eq!(list(&mut fs, *next), []);
        }
        assert_eq!(list(&mut fs, 0)[0].0, long);
        assert_eq!(list(&mut fs, u32::MAX), []);
    }
}
