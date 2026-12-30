//! Unit tests for proxy handle passing and direct-open fallback.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use tempfile::TempDir;

use crate::{OpenMode, ProxyClient, open_with_proxy_fallback};

#[cfg(unix)]
mod platform {
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::thread;

    use super::JoinHandle;
    use crate::ProxyClient;
    use crate::server::handle_client;

    pub(super) fn endpoint(directory: &Path) -> String {
        directory.join("proxy.sock").to_string_lossy().into_owned()
    }

    pub(super) fn start_test_server(endpoint: &str) -> JoinHandle<()> {
        let listener = UnixListener::bind(endpoint).expect("bind test proxy socket");

        thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept test proxy client");
            handle_client(stream).expect("serve test proxy client");
        })
    }

    pub(super) fn connect(endpoint: &str) -> std::io::Result<ProxyClient> {
        ProxyClient::connect(endpoint)
    }
}

#[cfg(windows)]
mod platform {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;

    use super::JoinHandle;
    use crate::ProxyClient;
    use crate::windows::security::PipeSecurity;
    use crate::windows::server::{PipeStream, connect_pipe, create_pipe_instance, handle_client};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn endpoint(_directory: &Path) -> String {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let process = std::process::id();
        format!(r"\\.\pipe\fsmnt-test-{process}-{id}")
    }

    #[expect(
        unsafe_code,
        reason = "the test owns a raw pipe handle until `PipeStream` takes it"
    )]
    pub(super) fn start_test_server(endpoint: &str) -> JoinHandle<()> {
        let endpoint = endpoint.to_string();
        let (ready_sender, ready_receiver) = std::sync::mpsc::sync_channel(0);

        let server = thread::spawn(move || {
            let security = PipeSecurity::local_interactive(None).expect("describe test pipe");
            let handle =
                create_pipe_instance(&endpoint, true, &security).expect("create test proxy pipe");
            ready_sender.send(()).expect("signal test proxy readiness");
            connect_pipe(handle).expect("connect test proxy pipe");
            // SAFETY: `handle` is a connected pipe instance owned by this
            // thread, and `PipeStream` assumes responsibility for closing it.
            let stream = unsafe { PipeStream::from_raw(handle) };
            handle_client(&stream).expect("serve test proxy client");
        });

        ready_receiver
            .recv()
            .expect("wait for test proxy readiness");
        server
    }

    /// The test server is not elevated, so `ProxyClient::connect` refuses it.
    pub(super) fn connect(endpoint: &str) -> std::io::Result<ProxyClient> {
        ProxyClient::connect_unverified(endpoint)
    }

    mod trust {
        //! The rules that keep a hostile local process from acting as the server.

        use std::io::ErrorKind;
        use std::os::windows::io::{FromRawHandle, OwnedHandle};
        use std::path::Path;
        use std::process::Command;

        use super::{ProxyClient, create_pipe_instance, endpoint};
        use crate::windows::security::PipeSecurity;

        /// Create a pipe instance that belongs to `owner`.
        #[expect(unsafe_code, reason = "the server API returns a raw pipe handle")]
        fn pipe(endpoint: &str, first: bool, owner: &str) -> std::io::Result<OwnedHandle> {
            let security = PipeSecurity::local_interactive(Some(owner)).expect("describe pipe");
            let handle = create_pipe_instance(endpoint, first, &security)?;
            // SAFETY: The call returned a new open handle, and nothing else
            // owns it.
            Ok(unsafe { OwnedHandle::from_raw_handle(handle.0) })
        }

        /// The SID of the user that runs the test.
        fn user_sid() -> String {
            let root = std::env::var("SystemRoot").expect("Windows sets SystemRoot");
            let output = Command::new(Path::new(&root).join(r"System32\whoami.exe"))
                .args(["/user", "/fo", "csv", "/nh"])
                .output()
                .expect("run whoami");
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            let sid = text.trim().rsplit('"').nth(1).expect("a quoted SID");
            assert!(sid.starts_with("S-1-"), "whoami printed {text:?}");
            sid.to_string()
        }

        #[test]
        fn client_refuses_the_pipe_of_a_normal_user() {
            let endpoint = endpoint(Path::new(""));
            let _pipe = pipe(&endpoint, true, &user_sid()).expect("create the pipe");

            let error = ProxyClient::connect(&endpoint).expect_err("a normal user owns the pipe");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
            assert!(error.to_string().contains("elevated"), "{error}");
        }

        /// An elevated run checks the accepted case, and a normal run checks
        /// that no normal process can create the pipe that a client accepts.
        #[test]
        fn only_an_elevated_server_creates_a_trusted_pipe() {
            let endpoint = endpoint(Path::new(""));
            match pipe(&endpoint, true, "BA") {
                Ok(_pipe) => {
                    ProxyClient::connect(&endpoint).expect("Administrators own the pipe");
                }
                Err(error) => assert_eq!(error.kind(), ErrorKind::PermissionDenied),
            }
        }

        #[test]
        fn a_normal_user_cannot_add_an_instance() {
            if pipe(&endpoint(Path::new("")), true, "BA").is_ok() {
                eprintln!("skipped: an elevated process may add an instance");
                return;
            }
            let endpoint = endpoint(Path::new(""));
            let user = user_sid();
            let _pipe = pipe(&endpoint, true, &user).expect("create the pipe");

            let error = pipe(&endpoint, false, &user).expect_err("the DACL gives no create right");
            assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        }
    }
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
fn proxy_client_opens_reads_and_seeks() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let endpoint = platform::endpoint(directory.path());
    let server = platform::start_test_server(&endpoint);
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

    let mut file = opened.file;
    assert_eq!(file.seek(SeekFrom::Start(10)).expect("seek proxy file"), 10);

    let mut buffer = [0_u8; 4];
    file.read_exact(&mut buffer).expect("read proxy file");
    assert_eq!(&buffer, b"ABCD");

    drop(client);
    server.join().expect("join test proxy server");
}

#[test]
fn proxy_client_reports_missing_file() {
    let directory = tempfile::tempdir().expect("create temporary directory");
    let endpoint = platform::endpoint(directory.path());
    let server = platform::start_test_server(&endpoint);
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
    let mut file = open_with_proxy_fallback(&path_text(&path), OpenMode::ReadOnly, 0)
        .expect("open accessible file directly");

    let mut buffer = Vec::new();
    file.read_to_end(&mut buffer).expect("read direct file");
    assert_eq!(buffer, data);
}
