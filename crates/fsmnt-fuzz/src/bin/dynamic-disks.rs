//! Puts together damaged dynamic disks of Windows.

#![no_main]

use std::sync::LazyLock;

use fsmnt_fuzz::{Target, fixtures, managed};

static TARGET: LazyLock<Target> =
    LazyLock::new(|| Target::new(managed::read, fixtures::dynamic_disks()));

libfuzzer_sys::fuzz_target!(init: LazyLock::force(&TARGET), |data: &[u8]| {
    TARGET.run(data);
});
