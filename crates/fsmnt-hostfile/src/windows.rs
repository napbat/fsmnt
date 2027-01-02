//! Overlapped requests, each with an event of its own.

use std::cell::OnceCell;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::{process, ptr};

use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, ERROR_IO_PENDING, HANDLE, STATUS_PENDING};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::IO::{
    DeviceIoControl, GetOverlappedResult, OVERLAPPED, OVERLAPPED_0, OVERLAPPED_0_0,
};
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::core::BOOL;

use crate::HostFile;

pub(crate) use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;

/// The most bytes of one request. It is a multiple of each sector size.
const MAX_REQUEST: usize = 1 << 30;

thread_local! {
    /// A thread waits for its request before it starts another one, so one event is
    /// enough for it.
    static EVENT: OnceCell<OwnedHandle> = const { OnceCell::new() };
}

#[expect(unsafe_code, reason = "std has no overlapped reads")]
pub(crate) fn read_at(file: &File, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
    let length = request_length(buffer.len());
    // SAFETY: `complete` keeps the handle, the structure and the buffer alive until
    // the request ends, and the buffer has `length` writable bytes.
    let result = unsafe {
        complete(file, offset, |handle, overlapped| {
            ReadFile(
                handle,
                buffer.as_mut_ptr(),
                length,
                ptr::null_mut(),
                overlapped,
            )
        })
    };
    match result {
        Err(error) if error.raw_os_error() == Some(ERROR_HANDLE_EOF.cast_signed()) => Ok(0),
        result => result,
    }
}

#[expect(unsafe_code, reason = "std has no overlapped writes")]
pub(crate) fn write_at(file: &File, offset: u64, data: &[u8]) -> io::Result<usize> {
    let length = request_length(data.len());
    // SAFETY: as in `read_at`, and the system only reads the `length` bytes of
    // `data`.
    unsafe {
        complete(file, offset, |handle, overlapped| {
            WriteFile(handle, data.as_ptr(), length, ptr::null_mut(), overlapped)
        })
    }
}

impl HostFile {
    /// Sends a control request to the device or its driver (`DeviceIoControl`), and
    /// returns the number of bytes that it put into `output`.
    ///
    /// # Errors
    ///
    /// Returns an error if the device refuses the request, or if a buffer is too
    /// large.
    ///
    /// # Safety
    ///
    /// The request must access no memory except the two buffers: they hold no
    /// pointers. It must also take buffers without an alignment, as a request with
    /// `METHOD_BUFFERED` does.
    #[expect(unsafe_code, reason = "std has no API for `DeviceIoControl`")]
    pub unsafe fn control(
        &self,
        request: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> io::Result<usize> {
        let invalid = |_| io::Error::from(io::ErrorKind::InvalidInput);
        let input_length = u32::try_from(input.len()).map_err(invalid)?;
        let output_length = u32::try_from(output.len()).map_err(invalid)?;
        // SAFETY: `complete` keeps both buffers alive until the request ends. The
        // caller promises that the request uses no other memory.
        unsafe {
            complete(&self.file, 0, |handle, overlapped| {
                DeviceIoControl(
                    handle,
                    request,
                    input.as_ptr().cast(),
                    input_length,
                    output.as_mut_ptr().cast(),
                    output_length,
                    ptr::null_mut(),
                    overlapped,
                )
            })
        }
    }
}

fn request_length(length: usize) -> u32 {
    u32::try_from(length.min(MAX_REQUEST)).expect("the limit fits 32 bits")
}

/// Starts a request and waits for its end. Returns the number of bytes.
///
/// # Safety
///
/// `start` must start at most one request on the handle, with the structure that it
/// gets, and must return what the system function returned. The buffers of the
/// request must stay valid until this function returns.
#[expect(unsafe_code, reason = "the system functions are raw Win32 calls")]
unsafe fn complete(
    file: &File,
    offset: u64,
    start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> BOOL,
) -> io::Result<usize> {
    EVENT.with(|event| {
        let event = if let Some(event) = event.get() {
            event
        } else {
            let new = create_event()?;
            event.get_or_init(|| new)
        };
        let [b0, b1, b2, b3, b4, b5, b6, b7] = offset.to_le_bytes();
        let mut overlapped = OVERLAPPED {
            Internal: 0,
            InternalHigh: 0,
            Anonymous: OVERLAPPED_0 {
                Anonymous: OVERLAPPED_0_0 {
                    Offset: u32::from_le_bytes([b0, b1, b2, b3]),
                    OffsetHigh: u32::from_le_bytes([b4, b5, b6, b7]),
                },
            },
            hEvent: event.as_raw_handle(),
        };
        // The kernel writes to the structure while the request runs, so each access
        // goes through this one pointer.
        let overlapped = &raw mut overlapped;
        let handle = file.as_raw_handle();
        if start(handle, overlapped) == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_IO_PENDING.cast_signed()) {
                return Err(error);
            }
        }
        let mut count = 0;
        // SAFETY: The handle and the event are open, and both pointers are valid. The
        // call waits for the request, which is the only one with this event.
        let result = unsafe { GetOverlappedResult(handle, overlapped, &raw mut count, 1) };
        if result == 0 {
            let error = io::Error::last_os_error();
            // SAFETY: The structure is alive, and the kernel changes the field from
            // another thread, so the read is volatile.
            let status = unsafe { (&raw const (*overlapped).Internal).read_volatile() };
            if status == STATUS_PENDING.cast_unsigned() as usize {
                // The wait itself failed. The kernel still writes to the stack and to
                // the buffer, so this program cannot continue.
                process::abort();
            }
            return Err(error);
        }
        usize::try_from(count).map_err(io::Error::other)
    })
}

#[expect(unsafe_code, reason = "std has no events")]
fn create_event() -> io::Result<OwnedHandle> {
    // SAFETY: The call takes no pointers except two that are null, and makes an
    // event that only this program knows.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The handle is open, and nothing else owns it.
    Ok(unsafe { OwnedHandle::from_raw_handle(event) })
}
