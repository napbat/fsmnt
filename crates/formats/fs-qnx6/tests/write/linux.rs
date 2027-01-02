//! Volumes for the Linux driver. `testdata/check-with-linux.sh` mounts them.

use std::fmt::Write as _;
use std::path::PathBuf;

use fs_qnx6::{Qnx6AttributeChange, Qnx6Writer};
use fsmnt_testkit::{Random, SharedImage, checked_locks};
use sha2::{Digest, Sha256};

use crate::support::{LAYOUTS, NEW, TIME, check, newest, pattern};
use crate::volume::bytes;

#[test]
#[ignore = "only for check-with-linux.sh"]
fn makes_volumes_for_linux() {
    let directory = std::env::var_os("FSMNT_QNX6_IMAGES").expect("the directory for the volumes");
    let directory = PathBuf::from(directory);
    for (number, layout) in LAYOUTS.into_iter().enumerate() {
        let image = SharedImage::new(layout.build());
        let volume = Qnx6Writer::new(image.clone(), checked_locks()).expect("open");
        let mut random = Random::new(number as u64);
        volume.create_directory(b"directory", &NEW).expect("create");
        for index in 0..40 {
            let path = match index % 3 {
                0 => format!("file {index}"),
                1 => format!("directory/file {index}"),
                _ => format!("directory/{index} a name with more than 27 bytes: \u{e9}\u{e8}"),
            };
            let file = volume.create_file(path.as_bytes(), &NEW).expect("create");
            // Without an indirect block, with one, and with two levels at 512 bytes.
            let length = random.below([300, 9000, 40_000][index % 3]);
            volume
                .write(&file, 0, &pattern(1, length), TIME + 5)
                .expect("write");
            volume
                .write(&file, random.below(9000) as u64, b"more", TIME + 6)
                .expect("write");
            if index % 5 == 0 {
                volume.flush().expect("flush");
            }
            if index % 7 == 0 {
                volume.remove_file(path.as_bytes(), TIME).expect("remove");
            } else if index % 11 == 10 {
                let to = format!("moved {index} to a name with more than 27 bytes");
                volume
                    .rename(path.as_bytes(), to.as_bytes(), false, TIME + 9)
                    .expect("move");
            }
        }
        let big = volume.create_file(b"big", &NEW).expect("create");
        let size = volume.free_blocks() as usize * layout.block_size as usize / 4;
        volume
            .write(&big, 0, &pattern(2, size), TIME)
            .expect("write");
        volume
            .create_link(b"big", b"directory/big", TIME + 7)
            .expect("link");
        volume
            .create_symbolic_link(b"link", b"directory/big", &NEW)
            .expect("link");
        volume.flush().expect("flush");
        // Linux 6.12 finds the newest superblock, but takes the trees from the first one.
        // So the first one must be the newest here.
        while newest(&bytes(&image)).0 != 0x2000 {
            let change = Qnx6AttributeChange::default();
            volume
                .set_attributes(b"big", &change, TIME + 8)
                .expect("change");
            volume.flush().expect("flush");
        }

        let image = bytes(&image);
        let mut list = String::new();
        for (path, content) in check(&image) {
            let inode = volume.inode(path.as_bytes()).expect("inode");
            let digest = Sha256::digest(content.unwrap_or_default());
            let times = format!("{} {}", inode.modified_time(), inode.changed_time());
            let (mode, uid, gid) = (inode.mode(), inode.uid(), inode.gid());
            writeln!(list, "{mode:o} {uid} {gid} {times} {digest:x} {path}").expect("write");
        }
        std::fs::write(directory.join(format!("{number}.img")), image).expect("write the image");
        std::fs::write(directory.join(format!("{number}.txt")), list).expect("write the list");
    }
}
