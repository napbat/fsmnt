//! The check that lets a client trust the server behind a Unix socket.

use std::io;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;

/// Fail unless root or the effective user of this process runs the peer.
///
/// # Errors
///
/// Returns [`io::ErrorKind::PermissionDenied`] if another user runs the peer,
/// or the system error if the credentials cannot be read.
pub(super) fn verify(stream: &UnixStream) -> io::Result<()> {
    let peer = peer_uid(stream)?;
    if is_trusted(peer, effective_uid()) {
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("user {peer} runs the proxy server, not root or the current user"),
    ))
}

/// Return whether a client of user `own` can trust a server of user `peer`.
fn is_trusted(peer: libc::uid_t, own: libc::uid_t) -> bool {
    peer == 0 || peer == own
}

#[expect(unsafe_code, reason = "std has no API for the effective user ID")]
fn effective_uid() -> libc::uid_t {
    // SAFETY: `geteuid` takes no arguments, always succeeds, and does not
    // touch the memory of the process.
    unsafe { libc::geteuid() }
}

/// Return the effective user of the process that listens on the socket.
///
/// The kernel recorded it when that process called `listen`.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[expect(
    unsafe_code,
    reason = "std has no stable API for the credentials of a peer"
)]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: libc::uid_t::MAX,
        gid: libc::gid_t::MAX,
    };
    let expected = size_of::<libc::ucred>();
    let mut len = libc::socklen_t::try_from(expected)
        .map_err(|_| io::Error::other("credentials size does not fit socklen_t"))?;
    // SAFETY: `stream` keeps the socket open. `credentials` is a writable
    // `ucred`, which is the type that `SO_PEERCRED` writes, and `len` is its
    // size.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut credentials).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if usize::try_from(len) != Ok(expected) {
        return Err(io::Error::other("the kernel returned short credentials"));
    }
    Ok(credentials.uid)
}

/// Return the effective user of the process that listens on the socket.
///
/// The kernel recorded it when that process called `listen`.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
#[expect(
    unsafe_code,
    reason = "std has no stable API for the credentials of a peer"
)]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut uid = libc::uid_t::MAX;
    let mut gid = libc::gid_t::MAX;
    // SAFETY: `stream` keeps the socket open, and both out pointers refer to
    // live locals of the correct type.
    let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &raw mut uid, &raw mut gid) };
    if result == 0 {
        Ok(uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests;
