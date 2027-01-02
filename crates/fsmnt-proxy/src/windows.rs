//! Windows implementation — `DuplicateHandle` over named pipes.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, OwnedHandle};
use std::path::Path;

use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE, SECURITY_IDENTIFICATION,
};

use crate::{OpenedFile, ProxyError, protocol};

mod pipe;
mod policy;
pub(crate) mod security;
pub mod server;

/// A client connection to the privileged proxy server.
///
/// Holds an open named pipe to the server.  Call [`open`](Self::open) to
/// request device handles — each one comes back as an
/// [`OwnedHandle`].
#[derive(Debug)]
pub struct ProxyClient {
    pipe: File,
}

impl ProxyClient {
    /// Connect to the proxy server at the given named-pipe path.
    ///
    /// The default endpoint is [`crate::DEFAULT_ENDPOINT`]
    /// (`\\.\pipe\fsmnt-proxy`).
    ///
    /// Each process can create a pipe with this name while no server runs, and
    /// [`open`](Self::open) must trust the handle value that the server sends.
    /// So this accepts only a pipe that the Administrators group owns, which
    /// is the pipe of an elevated server.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Connect`] if the named pipe does not exist or cannot
    /// be opened for reading and writing, and [`ProxyError::UntrustedServer`] if
    /// it does not belong to an elevated server.
    pub fn connect<P: AsRef<Path>>(pipe_path: P) -> Result<Self, ProxyError> {
        let pipe = open_pipe(pipe_path.as_ref())?;
        if security::is_owned_by_administrators(&pipe)? {
            Ok(Self { pipe })
        } else {
            Err(ProxyError::UntrustedServer)
        }
    }

    /// Connect without the owner check, for a server in the test process.
    #[cfg(test)]
    pub(crate) fn connect_unverified(pipe_path: &str) -> Result<Self, ProxyError> {
        open_pipe(Path::new(pipe_path)).map(|pipe| Self { pipe })
    }

    /// Open a storage device read-only.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyError::Refused`] if the server cannot open the path, or if it
    /// is not a storage device. Returns another error if `path` is too long, or
    /// if the request or the response cannot be transferred or is not valid.
    #[expect(
        unsafe_code,
        reason = "the server sends the duplicated handle as a raw value"
    )]
    pub fn open(&mut self, path: &str) -> Result<OpenedFile, ProxyError> {
        protocol::write_request(&mut self.pipe, path)?;
        protocol::read_status(&mut self.pipe)?;

        let mut size = [0u8; 8];
        self.pipe.read_exact(&mut size)?;
        let size = u64::from_le_bytes(size);
        let mut handle = [0u8; 8];
        self.pipe.read_exact(&mut handle)?;
        let handle_address = usize::try_from(u64::from_le_bytes(handle))
            .map_err(|_| ProxyError::InvalidResponse("the handle does not fit this process"))?;
        let raw_handle = std::ptr::without_provenance_mut::<std::ffi::c_void>(handle_address);

        // SAFETY: On `STATUS_OK` the protocol makes the server duplicate the
        // file handle into this process and give up ownership of the
        // duplicate, so this `OwnedHandle` is the only owner. The client cannot
        // verify the value, so it trusts the server. `connect` checked that
        // an elevated process created the pipe, and the DACL of that pipe
        // lets no other user add an instance.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw_handle) };
        Ok(OpenedFile { handle, size })
    }
}

/// Open the client end of a named pipe.
///
/// `SECURITY_IDENTIFICATION` keeps a hostile server from acting as this user.
fn open_pipe(path: &Path) -> Result<File, ProxyError> {
    OpenOptions::new()
        .access_mode(security::CLIENT_ACCESS)
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(path)
        .map_err(ProxyError::Connect)
}

/// Open a path directly, read-only and with Windows-compatible sharing.
///
/// Without `FILE_FLAG_OVERLAPPED`, the system runs the reads of a handle one after
/// the other. The flag belongs to the handle, so a client cannot add it later.
pub(crate) fn open_direct(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .custom_flags(FILE_FLAG_OVERLAPPED.0)
        .open(path)
}
