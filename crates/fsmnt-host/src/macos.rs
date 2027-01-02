//! macOS: `ioctl` and `IOKit`.

mod drives;
mod iokit;
mod volumes;

pub use drives::HostDrives;
