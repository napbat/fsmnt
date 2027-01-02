//! Unit tests for the socket and for the checks around an open.

use std::cell::Cell;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};

use super::{bind, open_allowed};
use crate::ProxyError;

/// The path of the endpoint in a new directory.
fn endpoint() -> (tempfile::TempDir, String) {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let endpoint = directory.path().join("proxy.sock");
    let endpoint = endpoint.to_str().expect("a UTF-8 path").to_string();
    (directory, endpoint)
}

#[test]
fn a_stale_socket_is_replaced_by_one_that_each_user_can_reach() {
    let (_directory, endpoint) = endpoint();
    drop(UnixListener::bind(&endpoint).expect("leave a stale socket"));

    let _listener = bind(&endpoint).expect("replace the stale socket");
    let metadata = fs::symlink_metadata(&endpoint).expect("read the socket");
    assert_eq!(metadata.mode() & 0o222, 0o222);
    UnixStream::connect(&endpoint).expect("reach the new socket");
}

#[test]
fn a_file_at_the_endpoint_survives() {
    let (_directory, endpoint) = endpoint();
    fs::write(&endpoint, b"data").expect("write a regular file");

    let error = bind(&endpoint).expect_err("the endpoint is a file");
    assert_eq!(error.kind(), ErrorKind::AddrInUse);
    assert_eq!(fs::read(&endpoint).expect("read the file"), b"data");
}

#[test]
fn a_symlink_at_the_endpoint_is_not_followed() {
    let (directory, endpoint) = endpoint();
    let target = directory.path().join("other.sock");
    let _other = UnixListener::bind(&target).expect("bind another socket");
    let mode = fs::metadata(&target).expect("read the target").mode();
    symlink(&target, &endpoint).expect("create a symlink");

    let error = bind(&endpoint).expect_err("the endpoint is a symlink");
    assert_eq!(error.kind(), ErrorKind::AddrInUse);
    let after = fs::metadata(&target).expect("the target still exists");
    assert_eq!(after.mode(), mode);
}

/// Another user can replace the path between the first check and the open.
#[test]
fn the_check_of_the_opened_file_decides() {
    let (directory, _) = endpoint();
    let path = directory.path().join("device");
    let secret = directory.path().join("secret");
    fs::write(&path, b"device").expect("write the first file");
    fs::write(&secret, b"secret").expect("write the second file");
    let device = fs::metadata(&path).expect("read the first file").ino();

    let checks = Cell::new(0);
    let error = open_allowed(path.to_str().expect("a UTF-8 path"), |_, metadata| {
        if checks.replace(checks.get() + 1) == 0 {
            fs::rename(&secret, &path).expect("replace the file");
        }
        metadata.ino() == device
    })
    .expect_err("the opened file is not the device");

    assert_eq!(checks.get(), 2);
    assert!(matches!(error, ProxyError::NotADevice { .. }), "{error:?}");
}
