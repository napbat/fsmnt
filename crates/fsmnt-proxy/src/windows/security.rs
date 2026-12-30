//! Security descriptor of the elevated named-pipe server, and the check that
//! lets a client trust it.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::AsRawHandle;

use windows::Win32::Foundation::{HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    WinBuiltinAdministratorsSid,
};
use windows::Win32::Storage::FileSystem::{
    FILE_CREATE_PIPE_INSTANCE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows::core::{HSTRING, Owned};

/// The SDDL name of the group that owns the pipe of an elevated server.
pub(super) const ADMINISTRATORS: &str = "BA";

/// The rights that a client opens the pipe with.
///
/// Generic write access contains `FILE_CREATE_PIPE_INSTANCE`. With that right,
/// each local user could add an instance to the pipe of the real server and
/// answer its clients.
pub(super) const CLIENT_ACCESS: u32 =
    (FILE_GENERIC_READ.0 | FILE_GENERIC_WRITE.0) & !FILE_CREATE_PIPE_INSTANCE.0;

/// Return whether the Administrators group owns the object behind `pipe`.
///
/// Windows lets a process give an object to this group only if its token has
/// the group enabled, so the creator of such a pipe is elevated. The owner
/// comes from the connected handle, so another process cannot change the
/// answer between the check and the use.
///
/// # Errors
///
/// Returns an I/O error if Windows cannot read the owner.
#[expect(
    unsafe_code,
    reason = "std has no API that reads the owner of a kernel object"
)]
pub(super) fn is_owned_by_administrators(pipe: &File) -> io::Result<bool> {
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `pipe` keeps its handle open for the whole call, and the two out
    // pointers refer to live locals of the correct type.
    unsafe {
        GetSecurityInfo(
            HANDLE(pipe.as_raw_handle()),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&raw mut owner),
            None,
            None,
            None,
            Some(&raw mut descriptor),
        )
    }
    .ok()
    .map_err(|error| io::Error::other(format!("GetSecurityInfo: {error}")))?;

    // SAFETY: The call succeeded and transferred ownership of its LocalAlloc
    // allocation through `descriptor`.
    let _descriptor = unsafe { Owned::new(HLOCAL(descriptor.0)) };
    // SAFETY: `owner` points into the descriptor, which `_descriptor` keeps
    // alive until the function returns.
    Ok(unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid) }.as_bool())
}

/// Pipe security owned for the duration of `CreateNamedPipeW`.
pub(crate) struct PipeSecurity {
    _descriptor: Owned<HLOCAL>,
    attributes: SECURITY_ATTRIBUTES,
}

impl PipeSecurity {
    /// Build the descriptor of an elevated server for local clients.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if Windows rejects the descriptor.
    pub(super) fn elevated_server() -> io::Result<Self> {
        Self::local_interactive(Some(ADMINISTRATORS))
    }

    /// Build a descriptor for server to local-client communication.
    ///
    /// The DACL denies network logons, grants full access to the system and
    /// administrators, and grants [`CLIENT_ACCESS`] to locally interactive
    /// users. The medium mandatory label permits a normal process to write to
    /// a pipe created by an elevated process. `owner` is an SDDL group name or
    /// a SID. Without it, Windows takes the default owner of the process.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if Windows rejects the SDDL descriptor or a
    /// structure size cannot be represented by the Windows API.
    #[expect(
        unsafe_code,
        reason = "only a Win32 call converts SDDL to a security descriptor"
    )]
    pub(crate) fn local_interactive(owner: Option<&str>) -> io::Result<Self> {
        let owner = owner.map_or_else(String::new, |owner| format!("O:{owner}"));
        let sddl = format!(
            "{owner}D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;{CLIENT_ACCESS:#x};;;IU)\
             S:(ML;;NW;;;ME)"
        );

        let sddl = HSTRING::from(sddl);
        let mut descriptor = PSECURITY_DESCRIPTOR::default();

        // SAFETY: `sddl` is a live, NUL-terminated Windows string and
        // `descriptor` is a valid out pointer. A successful call returns a
        // LocalAlloc allocation that `Owned<HLOCAL>` releases below.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &sddl,
                SDDL_REVISION_1,
                &raw mut descriptor,
                None,
            )
        }
        .map_err(|error| {
            io::Error::other(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW: {error}"
            ))
        })?;

        // SAFETY: The conversion call succeeded and transferred ownership of
        // its LocalAlloc allocation through `descriptor`.
        let descriptor = unsafe { Owned::new(HLOCAL(descriptor.0)) };
        let length = u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .map_err(|_| io::Error::other("SECURITY_ATTRIBUTES size does not fit u32"))?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: length,
            lpSecurityDescriptor: descriptor.0.cast::<c_void>(),
            bInheritHandle: false.into(),
        };

        Ok(Self {
            _descriptor: descriptor,
            attributes,
        })
    }

    /// Return the attributes pointer consumed by `CreateNamedPipeW`.
    pub(super) fn as_ptr(&self) -> *const SECURITY_ATTRIBUTES {
        &raw const self.attributes
    }
}

#[cfg(test)]
mod tests;
