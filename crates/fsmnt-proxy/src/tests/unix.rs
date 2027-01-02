//! A test server on a Unix socket.

use std::os::unix::net::UnixListener;
use std::path::Path;
use std::thread::{self, JoinHandle};

use super::Access;
use crate::server::{handle_client, serve};
use crate::{ProxyClient, ProxyError};

pub(super) fn endpoint(directory: &Path) -> String {
    directory.join("proxy.sock").to_string_lossy().into_owned()
}

pub(super) fn start_test_server(endpoint: &str, access: Access) -> JoinHandle<()> {
    let listener = UnixListener::bind(endpoint).expect("bind test proxy socket");

    thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept test proxy client");
        match access {
            Access::StorageDevices => handle_client(stream),
            Access::AnyFile => serve(stream, |_, _| true),
        }
        .expect("serve test proxy client");
    })
}

pub(super) fn connect(endpoint: &str) -> Result<ProxyClient, ProxyError> {
    ProxyClient::connect(endpoint)
}
