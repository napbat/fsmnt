//! Unit tests for the messages of the unmount helpers.

use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Output};

use super::helper_failure;

/// A failed helper run: `0x100` is the wait status of exit code 1.
fn failed_run(stderr: &str) -> Output {
    Output {
        status: ExitStatus::from_raw(0x100),
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

#[test]
fn a_failure_is_described_by_the_helpers_own_message() {
    let failure = failed_run("fusermount3: entry for /mnt/evidence not found in /etc/mtab\n");
    assert_eq!(
        helper_failure(&failure),
        "fusermount3: entry for /mnt/evidence not found in /etc/mtab"
    );
}

#[test]
fn a_silent_failure_falls_back_to_the_exit_status() {
    let failure = helper_failure(&failed_run("   \n"));
    assert!(failure.contains('1'), "unexpected description: {failure}");
}
