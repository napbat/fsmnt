//! Unit tests for the wire protocol.

use std::io::{self, Cursor, Read, Write};

use super::{MAX_PATH_LEN, read_request, read_status, write_request};
use crate::ProxyError;

/// The server side of a connection whose client already sent `input`.
struct Connection {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Connection {
    fn new(input: Vec<u8>) -> Self {
        Self {
            input: Cursor::new(input),
            output: Vec::new(),
        }
    }
}

impl Read for Connection {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for Connection {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn the_server_reads_each_request_until_the_client_disconnects() {
    let mut input = Vec::new();
    write_request(&mut input, "/dev/sda").expect("encode the first request");
    write_request(&mut input, "").expect("encode the second request");

    let mut connection = Connection::new(input);
    for expected in [Some("/dev/sda"), Some(""), None] {
        let path = read_request(&mut connection).expect("read a request");
        assert_eq!(path.as_deref(), expected);
    }
    assert!(connection.output.is_empty(), "{:?}", connection.output);
}

/// An older client reads the same error format, so it reports the message.
#[test]
fn the_server_rejects_the_request_of_an_older_release() {
    // Opcode, read-write mode, `O_TRUNC`, path length and path.
    let input = b"\x05\x01\x00\x02\x00\x00\x04\x00/etc".to_vec();
    let mut connection = Connection::new(input);

    let path = read_request(&mut connection).expect("answer the old request");
    assert_eq!(path, None);
    let error = read_status(&mut connection.output.as_slice()).expect_err("an error reply");
    assert!(error.to_string().contains("same release"), "{error}");
}

#[test]
fn both_sides_reject_a_path_that_is_too_long() {
    let too_long = MAX_PATH_LEN + 1;

    let error = write_request(&mut Vec::new(), &"x".repeat(usize::from(too_long)))
        .expect_err("the client checks the length");
    assert!(matches!(error, ProxyError::PathTooLong), "{error:?}");

    let [low, high] = too_long.to_le_bytes();
    let mut connection = Connection::new(vec![super::OP_OPEN, low, high]);
    let path = read_request(&mut connection).expect("answer the long request");
    assert_eq!(path, None);
    let error = read_status(&mut connection.output.as_slice()).expect_err("an error reply");
    assert!(error.to_string().contains("too long"), "{error}");
}
