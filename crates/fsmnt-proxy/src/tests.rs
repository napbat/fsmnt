//! Tests of a client and a server together, and of the direct open.

use std::fs::File;
use std::path::{Path, PathBuf};

use fsmnt_hostfile::HostFile;
use fsmnt_parser_core::io::{ReadAt as _, WriteAt as _};
use tempfile::TempDir;

use crate::{ProxyClient, open_with_proxy_fallback};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use self::unix as platform;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use self::windows as platform;
#[cfg(windows)]
pub(crate) use self::windows::endpoint;

/// The files that a test server hands out.
#[derive(Clone, Copy)]
enum Access {
    /// The rule of the real server.
    StorageDevices,
    /// Regular files too, because a test cannot open a storage device.
    AnyFile,
}

fn test_file(directory: &TempDir, name: &str, content: &[u8]) -> PathBuf {
    let path = directory.path().join(name);
    std::fs::write(&path, content).expect("write test device");
    path
}

fn path_text(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[test]
fn a_client_reads_the_device_and_cannot_write() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let endpoint = platform::endpoint(directory.path());
    let server = platform::start_test_server(&endpoint, Access::AnyFile);
    let data = b"0123456789ABCDEF";
    let path = test_file(&directory, "device.bin", data);

    let mut client = platform::connect(&endpoint).expect("connect proxy client");
    let opened = client
        .open(&path_text(&path))
        .expect("open file through proxy");

    assert_eq!(
        opened.size,
        u64::try_from(data.len()).expect("test data length fits u64")
    );

    let file = HostFile::from(File::from(opened.handle));
    let mut buffer = [0_u8; 4];
    file.read_exact_at(10, &mut buffer)
        .expect("read proxy file");
    assert_eq!(&buffer, b"ABCD");

    let written = file.write_at(0, b"x");
    assert!(written.is_err(), "the server opens files read-only");
    assert_eq!(std::fs::read(&path).expect("read the file"), data);

    drop(client);
    server.join().expect("join test proxy server");
}

/// The one connection also shows that a refusal does not end it.
#[test]
fn the_server_refuses_existing_and_missing_files_alike() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let endpoint = platform::endpoint(directory.path());
    let server = platform::start_test_server(&endpoint, Access::StorageDevices);
    let existing = test_file(&directory, "secret.bin", b"secret");
    let missing = directory.path().join("missing.bin");

    let mut client = platform::connect(&endpoint).expect("connect proxy client");
    for path in [existing.as_path(), missing.as_path(), directory.path()] {
        let path = path_text(path);
        let error = client.open(&path).expect_err("not a storage device");
        assert_eq!(
            error.to_string(),
            format!("\"{path}\" is not a storage device")
        );
    }

    drop(client);
    server.join().expect("join test proxy server");
}

#[test]
fn proxy_client_reports_missing_file() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let endpoint = platform::endpoint(directory.path());
    let server = platform::start_test_server(&endpoint, Access::AnyFile);
    let missing = directory.path().join("missing-device.bin");

    let mut client = platform::connect(&endpoint).expect("connect proxy client");
    let result = client.open(&path_text(&missing));
    assert!(result.is_err(), "missing file should fail: {result:?}");

    drop(client);
    server.join().expect("join test proxy server");
}

#[test]
fn proxy_client_reports_missing_endpoint() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let endpoint = platform::endpoint(directory.path());

    let result = ProxyClient::connect(endpoint);
    assert!(result.is_err());
}

#[test]
fn fallback_opens_accessible_file_directly() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let data = b"direct access";
    let path = test_file(&directory, "direct.bin", data);
    let handle =
        open_with_proxy_fallback(&path_text(&path)).expect("open accessible file directly");

    let mut buffer = [0; 13];
    HostFile::from(File::from(handle))
        .read_exact_at(0, &mut buffer)
        .expect("read direct file");
    assert_eq!(&buffer, data);
}
