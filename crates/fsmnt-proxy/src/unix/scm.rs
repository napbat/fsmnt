//! `SCM_RIGHTS` helpers — send and receive raw file descriptors over Unix sockets.

use std::io::{self, IoSlice, IoSliceMut};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;

use crate::ProxyError;

/// Converts the size of a small structure into a field of a message header. The
/// type of each field depends on the platform.
fn field<T: TryFrom<usize>>(size: usize) -> T {
    let Ok(size) = T::try_from(size) else {
        panic!("a size of {size} bytes fits each field of a message header");
    };
    size
}

/// Returns the length and the buffer size of a control message with one
/// descriptor.
#[expect(unsafe_code, reason = "the size macros of libc are unsafe functions")]
fn message_sizes() -> (usize, usize) {
    let descriptor = field(size_of::<RawFd>());
    // SAFETY: Both functions only calculate a size.
    let (length, space) = unsafe { (libc::CMSG_LEN(descriptor), libc::CMSG_SPACE(descriptor)) };
    let to_usize = |size| usize::try_from(size).expect("the size of a small message fits usize");
    (to_usize(length), to_usize(space))
}

/// Allocate a zeroed control buffer of at least `size` bytes.
///
/// The `u64` elements give the buffer the alignment that `cmsghdr` needs.
fn control_buffer(size: usize) -> Vec<u64> {
    const {
        assert!(align_of::<libc::cmsghdr>() <= align_of::<u64>());
    }
    vec![0; size.div_ceil(size_of::<u64>())]
}

/// Send a file descriptor over a Unix socket using `SCM_RIGHTS`.
///
/// Also sends `payload` as the normal data portion of the message.
#[expect(
    unsafe_code,
    reason = "std has no stable API for `SCM_RIGHTS` messages"
)]
pub(crate) fn send_fd(stream: &UnixStream, fd: RawFd, payload: &[u8]) -> Result<(), ProxyError> {
    let iov = [IoSlice::new(payload)];
    let (message_length, ancillary_buf_size) = message_sizes();
    let mut ancillary_buf = control_buffer(ancillary_buf_size);

    // SAFETY: `msghdr` holds only integers and raw pointers, so all-zero
    // bytes are a valid value.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_ptr().cast_mut().cast::<libc::iovec>();
    msg.msg_iovlen = field(iov.len());
    msg.msg_control = ancillary_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = field(ancillary_buf_size);

    // SAFETY: `msg` names a live control buffer, and `msg_controllen` is its
    // `CMSG_SPACE` size.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    assert!(!cmsg.is_null(), "the control buffer has room for a header");
    // SAFETY: `cmsg` is the non-null start of `ancillary_buf`, which is
    // aligned for `cmsghdr`. `CMSG_SPACE` gives room for the header and one
    // `RawFd`, which is all that this block writes. `fd` is a separate local,
    // so the copy does not overlap.
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = field(message_length);
        std::ptr::copy_nonoverlapping(
            std::ptr::from_ref(&fd).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
    }

    // SAFETY: `msg` and all buffers it references remain live for the call.
    // `sendmsg` only reads them, so the shared `iov` is sound. `stream` keeps
    // the socket open.
    let ret = unsafe { libc::sendmsg(stream.as_raw_fd(), &raw const msg, 0) };
    if ret < 0 {
        Err(io::Error::last_os_error().into())
    } else {
        Ok(())
    }
}

/// Receive a file descriptor from a Unix socket via `SCM_RIGHTS`.
///
/// Returns `(bytes_read, fd)`. The caller owns the returned fd.
#[expect(
    unsafe_code,
    reason = "std has no stable API for `SCM_RIGHTS` messages"
)]
pub(crate) fn recv_fd(stream: &UnixStream, buf: &mut [u8]) -> Result<(usize, RawFd), ProxyError> {
    let mut iov = [IoSliceMut::new(buf)];
    let (message_length, ancillary_buf_size) = message_sizes();
    let mut ancillary_buf = control_buffer(ancillary_buf_size);

    // SAFETY: `msghdr` holds only integers and raw pointers, so all-zero
    // bytes are a valid value.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = iov.as_mut_ptr().cast::<libc::iovec>();
    msg.msg_iovlen = field(iov.len());
    msg.msg_control = ancillary_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = field(ancillary_buf_size);

    // SAFETY: `msg` and all buffers it references remain live and writable
    // for the call, and the length fields match them. `stream` keeps the
    // socket open.
    let ret = unsafe { libc::recvmsg(stream.as_raw_fd(), &raw mut msg, 0) };
    let Ok(bytes_read) = usize::try_from(ret) else {
        return Err(io::Error::last_os_error().into());
    };

    let mut fd: RawFd = -1;
    // SAFETY: `msg` was initialized by a successful `recvmsg` call and its
    // control buffer remains live.
    let cmsg = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    if !cmsg.is_null() {
        // SAFETY: `cmsg` is the non-null start of `ancillary_buf`, which is
        // aligned for `cmsghdr` and has room for the header and one `RawFd`.
        // The length check proves that the kernel wrote a whole descriptor.
        // `fd` is a separate local, so the copy does not overlap.
        unsafe {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET
                && (*cmsg).cmsg_type == libc::SCM_RIGHTS
                && (*cmsg).cmsg_len >= field(message_length)
            {
                std::ptr::copy_nonoverlapping(
                    libc::CMSG_DATA(cmsg),
                    (&raw mut fd).cast::<u8>(),
                    std::mem::size_of::<RawFd>(),
                );
            }
        }
    }

    if fd < 0 {
        return Err(ProxyError::InvalidResponse("it has no file descriptor"));
    }

    Ok((bytes_read, fd))
}
