//! Unit tests for the client limit.

use std::sync::Arc;
use std::sync::mpsc::{RecvError, channel};
use std::thread;

use super::Clients;

#[test]
fn a_client_over_the_limit_is_disconnected_until_a_slot_is_free() {
    let clients = Clients::with_limit(1);

    let (release, wait) = channel::<()>();
    clients.spawn(move || {
        let _ = wait.recv();
        Ok(())
    });

    // The sender stands for the connection. `spawn` drops it without a call.
    let (connection, served) = channel();
    clients.spawn(move || {
        connection.send(()).expect("report the call");
        Ok(())
    });
    assert_eq!(served.recv(), Err(RecvError));

    drop(release);
    while Arc::strong_count(&clients.slot) > 1 {
        thread::yield_now();
    }
    let (connection, served) = channel();
    clients.spawn(move || {
        connection.send(()).expect("report the call");
        Ok(())
    });
    assert_eq!(served.recv(), Ok(()));
}
