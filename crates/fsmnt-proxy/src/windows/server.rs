//! Server-side logic for the device proxy (Windows).
//!
//! Opens devices with elevated privileges and passes the raw handle to
//! the client via `DuplicateHandle` over a named pipe.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle};

use tracing::{info, warn};
use windows::Win32::Foundation::{CloseHandle, ERROR_INVALID_OWNER, ERROR_PIPE_CONNECTED, HANDLE};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::core::{HRESULT, HSTRING};

use super::security::PipeSecurity;
use super::{open_direct, pipe, policy};
use crate::clients::Clients;
use crate::protocol::{self, STATUS_OK};
use crate::{ProxyError, measure};

/// Owning wrapper providing `Read` + `Write` over a Windows named pipe.
///
/// Closes the pipe handle on drop.
#[derive(Debug)]
pub struct PipeStream {
    pipe: File,
}

impl PipeStream {
    /// Take ownership of an already-connected named pipe handle.
    ///
    /// # Safety
    /// `handle` must be a valid, connected named pipe handle.  The
    /// caller must not close it — `PipeStream` takes ownership.  The pipe
    /// must be open for synchronous I/O, without `FILE_FLAG_OVERLAPPED`.
    #[must_use]
    #[expect(
        unsafe_code,
        reason = "the function takes ownership of a raw handle that it cannot verify"
    )]
    pub unsafe fn from_raw(handle: HANDLE) -> Self {
        // SAFETY: The caller guarantees that `handle` is open and transfers
        // its ownership. `CloseHandle` is the correct release for a pipe, and
        // the pipe is synchronous, as a `File` needs it.
        let pipe = unsafe { File::from_raw_handle(handle.0) };
        Self { pipe }
    }

    /// The underlying pipe handle (borrowed).
    #[must_use]
    pub fn handle(&self) -> HANDLE {
        HANDLE(self.pipe.as_raw_handle())
    }
}

impl Read for &PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.pipe).read(buf)
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self).read(buf)
    }
}

impl Write for &PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&self.pipe).write(buf)
    }

    /// Waits until the other side has read all bytes.
    fn flush(&mut self) -> io::Result<()> {
        // `File::flush` does nothing. This calls `FlushFileBuffers`.
        self.pipe.sync_all()
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (&*self).write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (&*self).flush()
    }
}

/// Listen for connections on a named pipe and handle them in threads.
///
/// Creates pipe instances at `endpoint`, then loops accepting clients.
/// Each client is handled in a new thread via [`handle_client`].  The server
/// disconnects a client that arrives while too many others are connected.
/// This function never returns under normal operation.
///
/// # Errors
///
/// Returns [`ProxyError::NotElevated`] if the process is not elevated, because a
/// client refuses the pipe of such a server. Returns [`ProxyError::System`] if
/// Windows cannot create a named-pipe instance for another reason.
#[expect(
    unsafe_code,
    reason = "the loop owns a raw pipe handle until `PipeStream` takes it"
)]
pub fn listen(endpoint: &str) -> Result<(), ProxyError> {
    let mut first = true;
    let security = PipeSecurity::elevated_server()?;
    let clients = Clients::new();

    info!(endpoint, "listening for proxy clients");
    info!("waiting for connections (Ctrl+C to stop)");

    loop {
        let pipe_handle = create_pipe_instance(endpoint, first, &security)?;
        first = false;

        // Block until a client connects.
        if let Err(e) = connect_pipe(pipe_handle) {
            warn!(error = %e, "could not connect a named-pipe instance");
            // SAFETY: `create_pipe_instance` returned this open handle, and
            // this iteration owns it. The `continue` below prevents any use
            // after the close.
            unsafe {
                let _ = CloseHandle(pipe_handle);
            }
            continue;
        }

        // PipeStream takes ownership — no manual CloseHandle needed.
        // SAFETY: `create_pipe_instance` opened the handle without
        // `FILE_FLAG_OVERLAPPED`, and `connect_pipe` connected it. This
        // iteration owns the handle and does not use it again.
        let stream = unsafe { PipeStream::from_raw(pipe_handle) };

        // The closure owns the stream, so its end closes the handle.
        clients.spawn(move || handle_client(&stream));
    }
}

/// Create one named-pipe instance and return its owning raw handle.
#[expect(unsafe_code, reason = "`CreateNamedPipeW` is a raw Win32 call")]
pub(crate) fn create_pipe_instance(
    endpoint: &str,
    first: bool,
    security: &PipeSecurity,
) -> Result<HANDLE, ProxyError> {
    let pipe_name = HSTRING::from(endpoint);
    let open_mode = if first {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX
    };

    // SAFETY: `pipe_name` is a NUL-terminated UTF-16 string. `security` owns
    // the attributes and the descriptor that they point to. Both live until
    // this function returns.
    let pipe_handle = unsafe {
        CreateNamedPipeW(
            &pipe_name,
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            Some(security.as_ptr()),
        )
    };

    if pipe_handle.is_invalid() {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_INVALID_OWNER.0.cast_signed()) {
            return Err(ProxyError::NotElevated);
        }
        Err(ProxyError::system("CreateNamedPipeW")(error))
    } else {
        Ok(pipe_handle)
    }
}

/// Wait for a client to connect to a named-pipe instance.
#[expect(unsafe_code, reason = "`ConnectNamedPipe` is a raw Win32 call")]
pub(crate) fn connect_pipe(pipe_handle: HANDLE) -> Result<(), ProxyError> {
    // SAFETY: Each caller passes an open server instance that it got from
    // `create_pipe_instance`. That function does not set
    // `FILE_FLAG_OVERLAPPED`, so the call needs no `OVERLAPPED` structure.
    match unsafe { ConnectNamedPipe(pipe_handle, None) } {
        Ok(()) => Ok(()),
        // A client may connect between pipe creation and this call. Windows
        // reports that successful race as ERROR_PIPE_CONNECTED.
        Err(error) if error.code() == HRESULT::from_win32(ERROR_PIPE_CONNECTED.0) => Ok(()),
        Err(error) => Err(ProxyError::system("ConnectNamedPipe")(error)),
    }
}

/// Handle a single client connection over a named pipe.
///
/// The pipe must already be connected (i.e. after `ConnectNamedPipe`
/// succeeds).  Each request follows the same wire protocol as the Unix
/// server.  The server opens each path read-only.  A path that does not name
/// a storage device gets an error message.
///
/// # Errors
///
/// Returns an error if a request or response cannot be transferred or a
/// request is malformed.
pub fn handle_client(pipe: &PipeStream) -> Result<(), ProxyError> {
    serve(pipe, policy::is_storage_device)
}

/// Handle a client, and open each path that `is_allowed` accepts.
pub(crate) fn serve(
    pipe: &PipeStream,
    is_allowed: impl Fn(&str) -> bool,
) -> Result<(), ProxyError> {
    let mut stream = pipe;

    while let Some(path) = protocol::read_request(&mut stream)? {
        let opened = if is_allowed(&path) {
            open_for_client(pipe, &path)
        } else {
            Err(ProxyError::NotADevice { path })
        };
        match opened {
            Ok((size, client_handle)) => {
                // STATUS_OK + size(8) + handle(8) = 17 bytes
                let mut payload = [0u8; 17];
                payload[0] = STATUS_OK;
                payload[1..9].copy_from_slice(&size.to_le_bytes());
                payload[9..17].copy_from_slice(&client_handle.to_le_bytes());
                stream.write_all(&payload)?;
                stream.flush()?;
            }
            Err(e) => protocol::write_error(&mut stream, &e.to_string())?,
        }
    }
    Ok(())
}

/// Open `path` and duplicate the handle into the client.
///
/// Returns the size and the value of the client's handle. The handle of the
/// server closes when this returns.
fn open_for_client(pipe: &PipeStream, path: &str) -> Result<(u64, u64), ProxyError> {
    let mut file = open_direct(path).map_err(|source| ProxyError::Open {
        path: path.into(),
        source,
    })?;
    let size = measure(&mut file);
    let source = HANDLE(file.as_raw_handle());
    Ok((size, pipe::duplicate_to_pipe_client(pipe.handle(), source)?))
}
