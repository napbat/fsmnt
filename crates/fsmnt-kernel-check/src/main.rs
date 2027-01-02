//! A small kernel that uses the library as the driver of an operating system does.
//!
//! It opens a volume of each format through `fsmnt-drivers`, lists a directory and
//! reads a file. One volume is on LVM on a RAID 5. It also changes FAT, exFAT, ext2,
//! ext4, NTFS and QNX6 volumes. `build.rs` makes the images. The kernel has its own
//! allocator and panic handler, and links without a library of a host. So the link fails
//! if a crate needs one.
//!
//! When it runs, each allocation of each operation fails one time. The operation
//! must then return an error. The kernel also measures the stack, and runs a second
//! request while the first one waits for the source. A lock that the first one holds
//! would stop the kernel.
//!
//! `scripts/check_no_std.py` links the kernel, and runs it if QEMU is there:
//!
//! ```sh
//! python scripts/check_no_std.py --kernel
//! ```
//!
//! The target has soft floats, so the compiler cannot make SSE or AVX code for it.
//! The cipher crates have such code, and leave it out only with the settings
//! `aes_force_soft`, `chacha20_force_soft`, `poly1305_force_soft` and
//! `polyval_force_soft` in `RUSTFLAGS`, and the feature `force-soft` of `sha2`. A
//! driver for a target like this one needs them too.

#![cfg_attr(all(target_os = "none", target_arch = "x86_64"), no_std, no_main)]

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
extern crate alloc;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
mod kernel;

#[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
fn main() {
    eprintln!("this program is a kernel; build it for the target x86_64-unknown-none");
}
