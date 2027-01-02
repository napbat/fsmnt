//! Changes damaged exFAT volumes.

#![no_main]

use std::sync::LazyLock;

use fsmnt_fuzz::{Target, fixtures, volume};

static TARGET: LazyLock<Target> =
    LazyLock::new(|| Target::new(volume::change, fixtures::write_exfat()));

libfuzzer_sys::fuzz_target!(init: LazyLock::force(&TARGET), |data: &[u8]| {
    TARGET.run(data);
});
