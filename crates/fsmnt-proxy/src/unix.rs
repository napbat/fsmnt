//! Unix implementation — `SCM_RIGHTS` fd-passing over Unix sockets.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::{OpenedFile, protocol};

mod peer;
mod policy;
mod scm;
pub mod server;

/// A client connection to the privileged proxy server.
///
/// Holds an open Unix socket to the server.  Call [`open`](Self::open) to
/// request file descriptors — each one comes back as a standard [`File`]
/// via `SCM_RIGHTS`.
#[derive(Debug)]
pub struct ProxyClient {
    stream: UnixStream,
}

impl ProxyClient {
    /// Connect to the proxy server at the given socket/endpoint path.
    ///
    /// Each user can create the default endpoint while no server runs. So this
    /// accepts only a peer that runs as root or as the effective user of this
    /// process.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the Unix socket does not exist or cannot be
    /// connected. The error is [`io::ErrorKind::PermissionDenied`] if another
    /// user runs the server.
    pub fn connect<P: AsRef<Path>>(path: P) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        peer::verify(&stream)?;
        Ok(Self { stream })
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
        reason = "`SCM_RIGHTS` delivers the file descriptor as a raw value"
    )]
    pub fn open(&mut self, path: &str) -> io::Result<OpenedFile> {
        protocol::write_request(&mut self.stream, path)?;
        protocol::read_status(&mut self.stream)?;

        // Success path — receive the fd + size via SCM_RIGHTS.
        let mut size_buf = [0u8; 8];
        let (bytes_read, fd) = scm::recv_fd(&self.stream, &mut size_buf)?;
        // SAFETY: `recv_fd` returns only a descriptor that the kernel
        // installed in this process for this message. Nothing else owns it.
        // Construct the owner before validating the payload so an error still
        // closes it.
        let file = unsafe { File::from_raw_fd(fd) };
        if bytes_read != size_buf.len() {
            return Err(io::Error::other("invalid size response"));
        }
        let size = u64::from_le_bytes(size_buf);

        Ok(OpenedFile { file, size })
    }
}

/// Open a path directly, read-only and without waiting for a medium.
pub(crate) fn open_direct(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
}
