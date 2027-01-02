//! macOS: `ioctl` and `IOKit`.

mod drives;
mod iokit;
mod volumes;

pub(crate) use drives::{device_length, request_rules};
