//! The commands. Each module has one, and its handler.
//!
//! A handler gathers a typed report and gives it to
//! [`Output::emit`](crate::output::Output::emit), which prints a table or JSON.
//! Nothing here writes to stdout itself. How a command got there is a `tracing`
//! event, so `-q`, `-v` and `--log-file` do not change what a pipeline reads.

pub(crate) mod deleted;
pub(crate) mod details;
pub(crate) mod extract;
pub(crate) mod image;
pub(crate) mod list;
pub(crate) mod mount;
pub(crate) mod partitions;
pub(crate) mod scan;
pub(crate) mod unmount;
pub(crate) mod volumes;

pub(crate) use deleted::handle_deleted;
pub(crate) use extract::handle_extract;
pub(crate) use image::handle_image;
pub(crate) use list::handle_list;
pub(crate) use mount::handle_mount;
pub(crate) use partitions::{handle_drives, handle_partitions};
pub(crate) use scan::handle_scan;
pub(crate) use unmount::handle_unmount;
pub(crate) use volumes::handle_volumes;
