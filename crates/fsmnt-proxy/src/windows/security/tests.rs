//! The rules that keep a hostile local process from acting as the server.

use std::io::ErrorKind;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;
use std::process::Command;

use super::PipeSecurity;
use crate::tests::endpoint;
use crate::windows::server::create_pipe_instance;
use crate::{ProxyClient, ProxyError};

/// Create a pipe instance that belongs to `owner`.
#[expect(unsafe_code, reason = "the server API returns a raw pipe handle")]
fn pipe(endpoint: &str, first: bool, owner: &str) -> Result<OwnedHandle, ProxyError> {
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
    assert!(matches!(error, ProxyError::UntrustedServer), "{error:?}");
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
        Err(error) => assert!(matches!(error, ProxyError::NotElevated), "{error:?}"),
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
    assert!(
        matches!(&error, ProxyError::System { source, .. }
            if source.kind() == ErrorKind::PermissionDenied),
        "{error:?}"
    );
}
