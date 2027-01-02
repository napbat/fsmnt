//! Containers for the programs of Linux, which `testdata/check-with-linux.sh` checks.

use std::fmt::Write as _;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::check::{Object, check};
use crate::support::{FILLED, LARGE, SENSITIVE, SMALL};
use crate::volume::random_changes;

#[test]
#[ignore = "only for check-with-linux.sh"]
fn makes_containers_for_linux() {
    let directory = std::env::var_os("FSMNT_APFS_IMAGES").expect("the directory for them");
    for name in [SMALL, SENSITIVE, LARGE].into_iter().chain(FILLED) {
        let mut count = 0;
        random_changes(name, 100, 1500, |image| {
            // The module is slow on the large one.
            let step = if name == LARGE { 24 } else { 4 };
            if count % step == 0 {
                let path = Path::new(&directory).join(format!("{name}-{count}.img"));
                std::fs::write(&path, image).expect("write the image");
                std::fs::write(path.with_extension("txt"), list(image)).expect("write the list");
            }
            count += 1;
        });
    }
}

/// A line for each object: its path, and the hash of its content or its target.
fn list(image: &[u8]) -> String {
    let mut text = String::new();
    for (path, (object, _)) in check(image) {
        let content = match &object {
            Object::File(content) => format!("{:x}", Sha256::digest(content)),
            Object::Link(target) => format!("{:x}", Sha256::digest(target)),
            Object::Directory => "directory".to_owned(),
            Object::Other => "other".to_owned(),
        };
        writeln!(text, "{content} {path}").expect("write to a string");
    }
    text
}
