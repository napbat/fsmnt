//! The wire protocol that both platforms share.
//!
//! A request is `OP_OPEN + u16 path_len + path`. An error reply is
//! `STATUS_ERR + u32 len + message`. A success reply starts with `STATUS_OK`,
//! and the rest of it depends on the platform. Integers are little-endian.

use std::io::{self, Read, Write};

/// Opcode: open a storage device read-only and receive its handle.
///
/// `0x05` was the request of older releases, which also carried a mode and
/// flags. Do not use it again.
const OP_OPEN: u8 = 0x06;

/// The server opened the device.
pub(crate) const STATUS_OK: u8 = 0x00;
const STATUS_ERR: u8 = 0x01;

/// Maximum path length (4 KiB).
const MAX_PATH_LEN: u16 = 4096;

/// Maximum length of an error message that a client reads.
const MAX_ERROR_LEN: usize = 4096;

/// Send the request to open `path`.
pub(crate) fn write_request(stream: &mut impl Write, path: &str) -> io::Result<()> {
    let path_len = u16::try_from(path.len())
        .ok()
        .filter(|&len| len <= MAX_PATH_LEN)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path too long"))?;

    let mut message = Vec::with_capacity(3 + path.len());
    message.push(OP_OPEN);
    message.extend_from_slice(&path_len.to_le_bytes());
    message.extend_from_slice(path.as_bytes());
    stream.write_all(&message)?;
    stream.flush()
}

/// Read the status of a reply, and turn an error reply into an error.
///
/// After `Ok`, the platform part of the success reply follows in the stream.
pub(crate) fn read_status(stream: &mut impl Read) -> io::Result<()> {
    let mut status = [0u8; 1];
    stream.read_exact(&mut status)?;
    if status[0] == STATUS_OK {
        return Ok(());
    }

    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = usize::try_from(u32::from_le_bytes(len))
        .map_err(|_| io::Error::other("error response is too large"))?;
    let mut message = vec![0u8; len.min(MAX_ERROR_LEN)];
    stream.read_exact(&mut message)?;
    Err(io::Error::other(
        String::from_utf8_lossy(&message).into_owned(),
    ))
}

/// Read the next request and return its path.
///
/// Returns `None` if the connection must end: the client disconnected, or it
/// sent something that is not a valid request. In the second case, this first
/// sends an error reply.
pub(crate) fn read_request(stream: &mut (impl Read + Write)) -> io::Result<Option<String>> {
    let mut opcode = [0u8; 1];
    if stream.read_exact(&mut opcode).is_err() {
        return Ok(None); // Client disconnected
    }
    if opcode[0] != OP_OPEN {
        write_error(
            stream,
            "unsupported request, the client and the server must come from the same release",
        )?;
        return Ok(None);
    }

    let mut path_len = [0u8; 2];
    stream.read_exact(&mut path_len)?;
    let path_len = u16::from_le_bytes(path_len);
    if path_len > MAX_PATH_LEN {
        write_error(stream, "path too long")?;
        return Ok(None);
    }

    let mut path = vec![0u8; usize::from(path_len)];
    stream.read_exact(&mut path)?;
    Ok(Some(String::from_utf8_lossy(&path).into_owned()))
}

/// Send an error reply.
pub(crate) fn write_error(stream: &mut impl Write, message: &str) -> io::Result<()> {
    let len = u32::try_from(message.len())
        .map_err(|_| io::Error::other("error response is too large"))?;
    stream.write_all(&[STATUS_ERR])?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(message.as_bytes())?;
    stream.flush()
}

/// The error for each path that is not a storage device.
///
/// A missing file and a refused file get the same text, so that the reply does
/// not show which files exist.
pub(crate) fn refused(path: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("\"{path}\" is not a storage device"),
    )
}

#[cfg(test)]
mod tests;
