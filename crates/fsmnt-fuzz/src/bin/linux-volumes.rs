//! Puts together damaged disks of Linux software RAID and of LVM.

#![no_main]

use std::sync::LazyLock;

use fsmnt_fuzz::{Target, fixtures, managed};

static TARGET: LazyLock<Target> =
    LazyLock::new(|| Target::new(managed::read, fixtures::linux_volumes()));

libfuzzer_sys::fuzz_target!(init: LazyLock::force(&TARGET), |data: &[u8]| {
    TARGET.run(data);
});
