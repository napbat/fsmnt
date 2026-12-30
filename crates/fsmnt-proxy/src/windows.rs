//! Windows implementation — `DuplicateHandle` over named pipes.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;

use windows::Win32::Storage::FileSystem::{
    FILE_SHARE_READ, FILE_SHARE_WRITE, SECURITY_IDENTIFICATION,
};

use crate::{OpenedFile, protocol};

mod pipe;
mod policy;
pub(crate) mod security;
pub mod server;

/// A client connection to the privileged proxy server.
///
/// Holds an open named pipe to the server.  Call [`open`](Self::open) to
/// request device handles — each one comes back as a standard [`File`].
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
    /// Returns an I/O error if the named pipe does not exist or cannot be
    /// opened for reading and writing. The error is
    /// [`io::ErrorKind::PermissionDenied`] if the pipe does not belong to an
    /// elevated server.
    pub fn connect<P: AsRef<Path>>(pipe_path: P) -> io::Result<Self> {
        let pipe = open_pipe(pipe_path.as_ref())?;
        if !security::is_owned_by_administrators(&pipe)? {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the pipe does not belong to an elevated fsmnt-proxy-server",
            ));
        }
        Ok(Self { pipe })
    }

    /// Connect without the owner check, for a server in the test process.
    #[cfg(test)]
    pub(crate) fn connect_unverified(pipe_path: &str) -> io::Result<Self> {
        open_pipe(Path::new(pipe_path)).map(|pipe| Self { pipe })
    }

    /// Open a storage device read-only.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if `path` exceeds the protocol limit, the request
    /// or response cannot be transferred, the response is invalid, or the
    /// server cannot open the path. The server refuses each path that is not a
    /// storage device.
    #[expect(
        unsafe_code,
        reason = "the server sends the duplicated handle as a raw value"
    )]
    pub fn open(&mut self, path: &str) -> io::Result<OpenedFile> {
        protocol::write_request(&mut self.pipe, path)?;
        protocol::read_status(&mut self.pipe)?;

        let mut payload = [0u8; 16]; // size(8) + handle(8)
        self.pipe.read_exact(&mut payload)?;

        let size_bytes: [u8; 8] = payload[..8]
            .try_into()
            .map_err(|_| io::Error::other("invalid size response"))?;
        let handle_bytes: [u8; 8] = payload[8..]
            .try_into()
            .map_err(|_| io::Error::other("invalid handle response"))?;
        let size = u64::from_le_bytes(size_bytes);
        let handle_address = usize::try_from(u64::from_le_bytes(handle_bytes))
            .map_err(|_| io::Error::other("server returned an invalid handle"))?;
        let raw_handle = std::ptr::without_provenance_mut::<std::ffi::c_void>(handle_address);

        // SAFETY: On `STATUS_OK` the protocol makes the server duplicate the
        // file handle into this process and give up ownership of the
        // duplicate, so this `File` is the only owner. The client cannot
        // verify the value, so it trusts the server. `connect` checked that
        // an elevated process created the pipe, and the DACL of that pipe
        // lets no other user add an instance.
        let file = unsafe { File::from_raw_handle(raw_handle) };
        Ok(OpenedFile { file, size })
    }
}

/// Open the client end of a named pipe.
///
/// `SECURITY_IDENTIFICATION` keeps a hostile server from acting as this user.
fn open_pipe(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(security::CLIENT_ACCESS)
        .security_qos_flags(SECURITY_IDENTIFICATION.0)
        .open(path)
}

/// Open a path directly, read-only and with Windows-compatible sharing.
pub(crate) fn open_direct(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0 | FILE_SHARE_WRITE.0)
        .open(path)
}
