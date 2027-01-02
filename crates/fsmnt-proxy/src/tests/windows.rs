//! A test server on a named pipe.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};

use super::Access;
use crate::windows::security::PipeSecurity;
use crate::windows::server::{
    PipeStream, connect_pipe, create_pipe_instance, handle_client, serve,
};
use crate::{ProxyClient, ProxyError};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn endpoint(_directory: &Path) -> String {
    let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let process = std::process::id();
    format!(r"\\.\pipe\fsmnt-test-{process}-{id}")
}

#[expect(
    unsafe_code,
    reason = "the test owns a raw pipe handle until `PipeStream` takes it"
)]
pub(super) fn start_test_server(endpoint: &str, access: Access) -> JoinHandle<()> {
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
        match access {
            Access::StorageDevices => handle_client(&stream),
            Access::AnyFile => serve(&stream, |_| true),
        }
        .expect("serve test proxy client");
    });

    ready_receiver
        .recv()
        .expect("wait for test proxy readiness");
    server
}

/// The test server is not elevated, so `ProxyClient::connect` refuses it.
pub(super) fn connect(endpoint: &str) -> Result<ProxyClient, ProxyError> {
    ProxyClient::connect_unverified(endpoint)
}
