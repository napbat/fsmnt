//! The wire protocol that both platforms share.
//!
//! A request is `OP_OPEN + u16 path_len + path`. An error reply is
//! `STATUS_ERR + u32 len + message`. A success reply starts with `STATUS_OK`,
//! and the rest of it depends on the platform. Integers are little-endian.

use std::io::{Read, Write};

use crate::ProxyError;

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
pub(crate) fn write_request(stream: &mut impl Write, path: &str) -> Result<(), ProxyError> {
    let path_len = u16::try_from(path.len())
        .ok()
        .filter(|&len| len <= MAX_PATH_LEN)
        .ok_or(ProxyError::PathTooLong)?;

    let mut message = Vec::with_capacity(3 + path.len());
    message.push(OP_OPEN);
    message.extend_from_slice(&path_len.to_le_bytes());
    message.extend_from_slice(path.as_bytes());
    stream.write_all(&message)?;
    stream.flush()?;
    Ok(())
}

/// Read the status of a reply, and turn an error reply into an error.
///
/// After `Ok`, the platform part of the success reply follows in the stream.
pub(crate) fn read_status(stream: &mut impl Read) -> Result<(), ProxyError> {
    let mut status = [0u8; 1];
    stream.read_exact(&mut status)?;
    if status[0] == STATUS_OK {
        return Ok(());
    }

    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let len = usize::try_from(u32::from_le_bytes(len)).unwrap_or(usize::MAX);
    let mut message = vec![0u8; len.min(MAX_ERROR_LEN)];
    stream.read_exact(&mut message)?;
    Err(ProxyError::Refused(
        String::from_utf8_lossy(&message).into_owned(),
    ))
}

/// Read the next request and return its path.
///
/// Returns `None` if the connection must end: the client disconnected, or it
/// sent something that is not a valid request. In the second case, this first
/// sends an error reply.
pub(crate) fn read_request(stream: &mut (impl Read + Write)) -> Result<Option<String>, ProxyError> {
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

/// Send an error reply. The client reads no more than [`MAX_ERROR_LEN`] bytes of
/// `message`.
pub(crate) fn write_error(stream: &mut impl Write, message: &str) -> Result<(), ProxyError> {
    let message = &message.as_bytes()[..message.len().min(MAX_ERROR_LEN)];
    let len = u32::try_from(message.len()).expect("a limited message fits u32");
    stream.write_all(&[STATUS_ERR])?;
    stream.write_all(&len.to_le_bytes())?;
    stream.write_all(message)?;
    stream.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests;
