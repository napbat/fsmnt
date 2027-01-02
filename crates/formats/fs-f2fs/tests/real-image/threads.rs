//! Requests of many threads at the same time.

use fs_f2fs::{F2fs, F2fsFile};
use fsmnt_testkit::BlockingSource;

use crate::fixture;

fn open_file(volume: &F2fs<impl fs_f2fs::io::ReadAt>, path: &str) -> F2fsFile {
    let inode = volume.resolve_path(path.split('/').map(str::as_bytes));
    volume
        .open_file(inode.expect("the file exists"))
        .expect("open the file")
}

#[test]
fn many_threads_read_the_same_bytes() {
    let volume = fixture::open(fixture::features());
    let paths = ["direct-nodes", "compressed-lz4/cluster-4", "crypt-v2/Large"];
    for path in paths {
        let file = open_file(&volume, path);
        let expected = file.read_all(&volume).expect("read the file");
        let root = volume.read_dir(fs_f2fs::F2FS_ROOT_INODE).expect("list");
        std::thread::scope(|scope| {
            for thread in 0..8 {
                let (volume, file, expected, root) = (&volume, &file, &expected, &root);
                scope.spawn(move || {
                    let mut buffer = vec![0; 30_011];
                    for step in 0..60 {
                        let offset = (step * 7919 + thread * 104_729) % expected.len();
                        let count = file
                            .read_at(volume, offset as u64, &mut buffer)
                            .expect("read the file");
                        assert!(
                            buffer[..count] == expected[offset..offset + count],
                            "{path}"
                        );
                        if step % 20 == 0 {
                            let names = volume.read_dir(fs_f2fs::F2FS_ROOT_INODE);
                            assert_eq!(&names.expect("list"), root);
                        }
                    }
                });
            }
        });
    }
}

#[test]
fn a_slow_read_does_not_stop_the_other_ones() {
    let (source, gate) = BlockingSource::new(fixture::features());
    let volume = F2fs::new(source).expect("open the image");
    let [slow, fast] = ["direct-nodes", "compressed-lz4/cluster-4"].map(|path| {
        let file = open_file(&volume, path);
        // The nodes of the file are then in the memory of its handle.
        file.read_at(&volume, 0, &mut [0; 100]).expect("read");
        file
    });
    // The cluster is in the memory of the second file, which needs no device.
    let (first, second) = gate.finishes_during(
        0..u64::MAX,
        || slow.read_at(&volume, 1_000_000, &mut [0; 100]),
        || fast.read_at(&volume, 5000, &mut [0; 100]),
    );
    first.expect("read the first file");
    second.expect("read the second file");

    // A directory at another place of the device is readable too.
    let names = volume
        .resolve_path([&b"names"[..]])
        .expect("the directory exists");
    volume.read_dir(names).expect("list");
}
