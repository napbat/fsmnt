//! Why a client got no device, or a server could not hand one out.

use std::io;

/// Why a client or a server of the proxy failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyError {
    /// No server listens at the endpoint, or this process may not reach it.
    #[error("cannot connect to the proxy server: {0}")]
    Connect(#[source] io::Error),
    /// The connection to the other side failed.
    #[error("the connection of the proxy failed: {0}")]
    Connection(#[from] io::Error),
    /// Another user runs the server, so the client does not trust it.
    #[cfg(unix)]
    #[error("user {user} runs the proxy server, not root or the current user")]
    UntrustedServer {
        /// The effective user of the server.
        user: u32,
    },
    /// The Administrators group does not own the pipe, so the client does not
    /// trust the server.
    #[cfg(windows)]
    #[error("the pipe does not belong to an elevated fsmnt-proxy-server")]
    UntrustedServer,
    /// The path does not fit in a request.
    #[error("path too long")]
    PathTooLong,
    /// The server refused the request. The text is its reason, because an error
    /// of another process arrives only as text.
    #[error("{0}")]
    Refused(String),
    /// The other side does not keep to the protocol.
    #[error("invalid response of the proxy server: {0}")]
    InvalidResponse(&'static str),
    /// The process has no right to run a server that a client trusts.
    #[cfg(windows)]
    #[error("the proxy server must run as Administrator")]
    NotElevated,
    /// The path is not a storage device. A missing file and a refused file give the
    /// same error, so that the reply does not show which files exist.
    #[error("\"{path}\" is not a storage device")]
    NotADevice {
        /// The path of the request.
        path: String,
    },
    /// The server could not open a device.
    #[error("open \"{path}\": {source}")]
    Open {
        /// The path of the request.
        path: String,
        /// The error of the system.
        source: io::Error,
    },
    /// The system refused a call that the server or the client needs.
    #[error("{call}: {source}")]
    System {
        /// The name of the call.
        call: &'static str,
        /// The error of the system.
        source: io::Error,
    },
}

impl ProxyError {
    /// Makes a function for `map_err` that adds the name of a system call.
    pub(crate) fn system<E: Into<io::Error>>(call: &'static str) -> impl FnOnce(E) -> Self {
        move |error| Self::System {
            call,
            source: error.into(),
        }
    }
}
