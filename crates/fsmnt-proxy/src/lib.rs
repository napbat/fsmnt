//! `fsmnt-proxy` — privileged handle-passing proxy for storage devices.
//!
//! A small server runs with elevated privileges and opens devices on behalf
//! of unprivileged clients, passing the raw OS handle back so subsequent I/O
//! goes directly through the kernel with zero proxy overhead.
//!
//! | Platform | IPC              | Handle passing          |
//! |----------|------------------|-------------------------|
//! | Unix     | Unix socket      | `SCM_RIGHTS` fd-passing |
//! | Windows  | Named pipe       | `DuplicateHandle`       |
//!
//! The two sides must come from the same release. A server rejects the request
//! of a client that speaks another version of the protocol.
//!
//! # Access rules
//!
//! The server serves each local user, so it limits what a request can do:
//!
//! - It opens each path read-only. A client cannot choose the mode or flags.
//! - It hands out only storage devices. On Unix it checks the opened file: a
//!   block device, or a raw disk node (`/dev/rdiskN`) on macOS. On Windows it
//!   accepts only `\\.\PhysicalDriveN`, `\\.\C:` and `\\?\Volume{GUID}`.
//! - It answers each other path with the same error, so a client does not learn
//!   which files exist.
//!
//! **Each local user can read each storage device while the server runs.** That
//! includes the files of other users on a mounted volume. Do not run the
//! server on a host with users that you do not trust.
//!
//! A client also checks the server. On Unix, the peer must run as root or as
//! the user of the client. On Windows, the Administrators group must own the
//! pipe.
//!
//! # Usage
//!
//! Start the server with privileges:
//! ```bash
//! # Unix
//! sudo fsmnt-proxy-server
//! # Windows (run as Administrator)
//! fsmnt-proxy-server.exe
//! ```
//!
//! Then from unprivileged code:
//! ```rust,no_run
//! # #[cfg(any(unix, windows))]
//! # {
//! use fsmnt_proxy::ProxyClient;
//!
//! let mut client = ProxyClient::connect(fsmnt_proxy::DEFAULT_ENDPOINT).unwrap();
//! let opened = client.open("/dev/rdisk10s3").unwrap(); // or r"\\.\PhysicalDrive1"
//! // `opened.handle` is the handle of the device itself, without proxy overhead.
//! // `opened.size` is the device size reported by the server.
//! # }
//! ```

#[cfg(any(unix, windows))]
use std::fs::File;
#[cfg(any(unix, windows))]
use std::io::{self, Seek, SeekFrom};
#[cfg(unix)]
use std::os::fd::OwnedFd as DeviceHandle;
#[cfg(windows)]
use std::os::windows::io::OwnedHandle as DeviceHandle;

#[cfg(any(unix, windows))]
use tracing::debug;

#[cfg(any(unix, windows))]
mod clients;
mod error;
#[cfg(any(unix, windows))]
mod protocol;

pub use error::ProxyError;

/// Default endpoint for the proxy server.
///
/// On Unix this is a socket path; on Windows a named pipe path.
#[cfg(unix)]
pub const DEFAULT_ENDPOINT: &str = "/tmp/fsmnt-proxy.sock";
/// Default endpoint for the proxy server.
#[cfg(windows)]
pub const DEFAULT_ENDPOINT: &str = r"\\.\pipe\fsmnt-proxy";
/// Default endpoint for the proxy server.
#[cfg(not(any(unix, windows)))]
pub const DEFAULT_ENDPOINT: &str = "";

/// A device that [`ProxyClient::open`] returned, along with its size.
///
/// On Windows, the server opens the device with `FILE_FLAG_OVERLAPPED`, so that it
/// gets the reads of many threads at the same time. Each read must then have an
/// `OVERLAPPED` structure, which [`File`] does not do reliably.
///
/// The `size` is the device size as reported by the server (via
/// `seek(End(0))`).  This is useful for block devices where the client
/// may not be able to determine the size itself.
#[cfg(any(unix, windows))]
#[derive(Debug)]
pub struct OpenedFile {
    /// The read-only handle of the device.
    pub handle: DeviceHandle,
    /// Size in bytes as reported by the server.
    pub size: u64,
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix::open_direct;
#[cfg(unix)]
pub use unix::{ProxyClient, server};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows::open_direct;
#[cfg(windows)]
pub use windows::{ProxyClient, server};

/// Returns the size of a device, and moves its position to the start. The client
/// gets the position with the handle.
#[cfg(any(unix, windows))]
fn measure(file: &mut File) -> u64 {
    let size = file.seek(SeekFrom::End(0)).unwrap_or(0);
    file.seek(SeekFrom::Start(0)).unwrap_or(0);
    size
}

/// Open a path read-only, falling back to the privileged proxy when access
/// is denied.
///
/// Successful direct opens never contact the proxy. If the direct open is
/// denied, this connects to [`DEFAULT_ENDPOINT`] and asks the server to open
/// the same path. The server opens only storage devices. If the proxy is
/// unavailable or rejects the request, the original direct-open error is
/// returned.
///
/// Both opens are read-only. On Windows, the handle needs overlapped reads: see
/// [`OpenedFile`]. On Unix they use `O_NONBLOCK`, so that the open
/// does not wait for a medium.
///
/// # Errors
///
/// Returns the direct I/O error when the path cannot be opened directly and
/// the proxy fallback is unavailable or unsuccessful.
#[cfg(any(unix, windows))]
pub fn open_with_proxy_fallback(path: &str) -> io::Result<DeviceHandle> {
    match open_direct(path) {
        Ok(file) => {
            debug!(path, "opened directly");
            Ok(file.into())
        }
        Err(direct_error) if direct_error.kind() == io::ErrorKind::PermissionDenied => {
            debug!(path, "direct open was denied, asking the privileged proxy");
            let proxy_result = ProxyClient::connect(DEFAULT_ENDPOINT)
                .and_then(|mut client| client.open(path))
                .map(|opened| opened.handle);
            proxy_result
                .inspect(|_| debug!(path, "opened through the privileged proxy"))
                .map_err(|proxy_error| {
                    // Enumeration probes every drive, so an absent proxy would
                    // otherwise warn once per inaccessible drive; the caller
                    // reports the access error it gets back.
                    debug!(
                        path,
                        error = %proxy_error,
                        "could not open through the privileged proxy, reporting the direct access error"
                    );
                    direct_error
                })
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
