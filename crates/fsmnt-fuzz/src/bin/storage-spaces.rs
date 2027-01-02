//! Puts together damaged disks of a storage pool.

#![no_main]

use std::sync::LazyLock;

use fsmnt_fuzz::{Target, fixtures, managed};

static TARGET: LazyLock<Target> =
    LazyLock::new(|| Target::new(managed::read, fixtures::storage_spaces()));

libfuzzer_sys::fuzz_target!(init: LazyLock::force(&TARGET), |data: &[u8]| {
    TARGET.run(data);
});
