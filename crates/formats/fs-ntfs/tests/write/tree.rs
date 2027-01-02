//! Files and directories: creation, removal, moves and links.

use crate::support::{CLUSTER_SIZES, Open, contents, empty, pattern, time};

#[test]
fn the_empty_volumes_are_in_order() {
    for size in CLUSTER_SIZES {
        fsmnt_testkit::ntfs::check(&empty(size));
    }
}

#[test]
fn files_and_directories_appear_in_the_reader() {
    for size in CLUSTER_SIZES {
        let open = Open::empty(size);
        let fs = &mut open.fs();
        open.writer
            .create_directory(fs, "docs", time(1))
            .expect("create");
        drop(open.create("docs/small", b"small"));
        drop(open.create("docs/large", &pattern(1, 300_000)));
        drop(open.create("docs/empty", b""));
        let found = contents(&open.close());
        assert_eq!(found.files["/docs/small"], b"small");
        assert!(found.files["/docs/large"] == pattern(1, 300_000));
        assert_eq!(found.files["/docs/empty"], b"");
        assert!(found.directories.contains("/docs"));
    }
}

#[test]
fn a_directory_grows_and_shrinks() {
    for size in CLUSTER_SIZES {
        let open = Open::empty(size);
        let fs = &mut open.fs();
        open.writer
            .create_directory(fs, "d", time(1))
            .expect("create");
        let name =
            |index: usize| format!("d/{}{}", index * 7919 % 1000, "x".repeat(index * 31 % 200));
        for index in 0..600 {
            drop(open.create(&name(index), b"1"));
        }
        open.writer.flush(fs).expect("flush");
        let image = open.image();
        fsmnt_testkit::ntfs::check(&image);
        assert_eq!(contents(&image).files.len(), 600);
        for index in 0..600 {
            open.writer
                .remove_file(fs, &name(index * 7 % 600), time(3))
                .expect("remove");
            if index % 100 == 0 {
                fsmnt_testkit::ntfs::check(&open.image());
            }
        }
        open.writer
            .remove_directory(fs, "d", time(4))
            .expect("remove");
        let found = contents(&open.close());
        assert!(found.files.is_empty() && found.directories.is_empty());
    }
}
