//! Unit tests for the messages of the unmount helpers.

use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Output};

use super::{helper_failure, mount_error, unmount};
use crate::MountError;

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

#[test]
fn a_mount_point_must_be_a_directory() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let file = directory.path().join("file");
    std::fs::write(&file, b"").expect("write a file");
    for path in [file, directory.path().join("missing")] {
        let path = path.to_str().expect("a UTF-8 path");
        let error = mount_error(path, std::io::ErrorKind::Other.into());
        assert!(
            matches!(error, MountError::InvalidMountPoint { .. }),
            "{error:?}"
        );
    }
}

#[test]
fn an_ordinary_directory_is_not_mounted() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let error = unmount(directory.path().to_str().expect("a UTF-8 path"));
    assert!(
        matches!(error, Err(MountError::NotMounted { .. })),
        "{error:?}"
    );
}
