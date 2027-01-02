//! Server-side logic for the device proxy (Unix).
//!
//! The server's only job is to open storage devices with elevated privileges
//! and pass the raw fd back to the client via `SCM_RIGHTS`.  After that,
//! all I/O goes directly through the kernel — the server is not involved.

use std::fs::{self, File, Metadata};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Mutex, PoisonError};

use tracing::{info, warn};

use super::{open_direct, policy, scm};
use crate::clients::Clients;
use crate::protocol::{self, STATUS_OK};

/// Takes no right from a new file. A client needs only the right to write to
/// the socket, but without the right to search, a directory that another thread
/// makes at the same time would be of no use.
const SOCKET_UMASK: libc::mode_t = 0;

/// The umask belongs to the whole process, so only one thread can change it.
static UMASK: Mutex<()> = Mutex::new(());

/// Listen for connections and handle them in threads.
///
/// Binds to `endpoint` so that each local user can connect, then loops
/// accepting clients.  Each client is handled in a new thread via
/// [`handle_client`].  The server disconnects a client that arrives while too
/// many others are connected.  This function never returns under normal
/// operation.
///
/// A socket that already exists at `endpoint` is replaced. Another type of
/// file is left alone.
///
/// This changes the umask of the process for a moment, so call it before you
/// start threads that create files.
///
/// # Errors
///
/// Returns an I/O error if the old socket cannot be removed or the new one
/// cannot be bound. The error is [`io::ErrorKind::AddrInUse`] if `endpoint` is
/// a file that is not a socket.
pub fn listen(endpoint: &str) -> io::Result<()> {
    let listener = bind(endpoint)?;

    info!(endpoint, "listening for proxy clients");
    info!("waiting for connections (Ctrl+C to stop)");

    let clients = Clients::new();
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => clients.spawn(move || handle_client(stream)),
            Err(e) => {
                warn!(error = %e, "could not accept a client connection");
            }
        }
    }

    Ok(())
}

/// Bind a socket that each local user can connect to.
///
/// The umask sets the mode when the kernel creates the socket. A `chmod` after
/// the bind would follow a path that another user could replace in between.
#[expect(unsafe_code, reason = "std has no API for the umask")]
fn bind(endpoint: &str) -> io::Result<UnixListener> {
    remove_stale_socket(endpoint)?;

    let _guard = UMASK.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: `umask` always succeeds and does not touch the memory of the
    // process.
    let previous = unsafe { libc::umask(SOCKET_UMASK) };
    let listener = UnixListener::bind(endpoint);
    // SAFETY: See above.
    unsafe { libc::umask(previous) };
    listener
}

/// Remove the socket that an earlier server left at `endpoint`.
///
/// Neither call follows a symlink at `endpoint`. For another type of file, this
/// does nothing and the bind fails.
fn remove_stale_socket(endpoint: &str) -> io::Result<()> {
    match fs::symlink_metadata(endpoint) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(endpoint),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Handle a single client connection.
///
/// The client sends open requests; the server opens the path read-only and
/// responds with a status byte followed by either the fd + size (on
/// success) or an error message (on failure).  A path that is not a storage
/// device gets an error message.  The connection stays open so the client can
/// request multiple devices.
///
/// # Errors
///
/// Returns an I/O error if a request or response cannot be transferred or a
/// request is malformed.
pub fn handle_client(stream: UnixStream) -> io::Result<()> {
    serve(stream, policy::is_storage_device)
}

/// Handle a client, and hand out each file that `is_allowed` accepts.
pub(crate) fn serve(
    mut stream: UnixStream,
    is_allowed: impl Fn(&str, &Metadata) -> bool,
) -> io::Result<()> {
    while let Some(path) = protocol::read_request(&mut stream)? {
        match open_allowed(&path, &is_allowed) {
            Ok(mut file) => {
                let size = file.seek(SeekFrom::End(0)).unwrap_or(0);
                // Seek back — the fd shares the file description
                // with the client, so the position carries over.
                file.seek(SeekFrom::Start(0)).unwrap_or(0);

                // Send STATUS_OK as plain data first so the client
                // can distinguish success from error before calling
                // recv_fd.
                stream.write_all(&[STATUS_OK])?;
                stream.flush()?;

                // Then send the size + fd via SCM_RIGHTS.
                scm::send_fd(&stream, file.as_raw_fd(), &size.to_le_bytes())?;
            }
            Err(e) => protocol::write_error(&mut stream, &e.to_string())?,
        }
    }
    Ok(())
}

/// Open `path` if `is_allowed` accepts it.
fn open_allowed(path: &str, is_allowed: impl Fn(&str, &Metadata) -> bool) -> io::Result<File> {
    // An open can have side effects, such as the start of a watchdog, so look
    // at the path first.
    if !fs::metadata(path).is_ok_and(|metadata| is_allowed(path, &metadata)) {
        return Err(protocol::refused(path));
    }
    let file =
        open_direct(path).map_err(|e| io::Error::new(e.kind(), format!("open \"{path}\": {e}")))?;
    // The path can lead to another file by now. Only this check decides.
    if !is_allowed(path, &file.metadata()?) {
        return Err(protocol::refused(path));
    }
    Ok(file)
}

#[cfg(test)]
mod tests;
