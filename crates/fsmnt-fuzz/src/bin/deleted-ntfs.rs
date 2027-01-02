//! Reads damaged NTFS volumes, and looks for deleted files.

#![no_main]

use std::sync::LazyLock;

use fsmnt_fuzz::{Target, fixtures, volume};

static TARGET: LazyLock<Target> =
    LazyLock::new(|| Target::new(volume::read, fixtures::deleted_ntfs()));

libfuzzer_sys::fuzz_target!(init: LazyLock::force(&TARGET), |data: &[u8]| {
    TARGET.run(data);
});
