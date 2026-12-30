//! Unit tests for the trust in the server.

use std::os::unix::net::UnixStream;

use super::{effective_uid, is_trusted, peer_uid};

#[test]
fn only_root_and_the_same_user_are_trusted() {
    for (peer, own, trusted) in [
        (0, 1000, true),
        (1000, 1000, true),
        (0, 0, true),
        (1001, 1000, false),
        (1000, 0, false),
        (libc::uid_t::MAX, 1000, false),
    ] {
        assert_eq!(is_trusted(peer, own), trusted, "peer {peer}, own {own}");
    }
}

#[test]
fn the_kernel_reports_the_user_of_the_peer() {
    let (client, _server) = UnixStream::pair().expect("create a socket pair");
    assert_eq!(peer_uid(&client).expect("read the peer"), effective_uid());
}
