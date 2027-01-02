//! Reads and changes damaged VHDX files.

#![no_main]

use std::sync::LazyLock;

use fsmnt_fuzz::{Target, container, fixtures};

static TARGET: LazyLock<Target> =
    LazyLock::new(|| Target::new(container::change, fixtures::vhdx()));

libfuzzer_sys::fuzz_target!(init: LazyLock::force(&TARGET), |data: &[u8]| {
    TARGET.run(data);
});
