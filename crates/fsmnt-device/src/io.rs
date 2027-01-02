//! The traits of the bytes that the other crates read and write.

use nostdio::{Read, Seek, Write};

/// Bytes that a program can read at any position, from any thread.
///
/// Blanket-implemented for every `Read + Seek + Send` type.
pub trait DeviceReader: Read + Seek + Send {}

impl<T: Read + Seek + Send + ?Sized> DeviceReader for T {}

/// A [`DeviceReader`] that can also change the source.
///
/// Blanket-implemented for every `DeviceReader + Write` type.
pub trait DeviceWriter: DeviceReader + Write {}

impl<T: DeviceReader + Write + ?Sized> DeviceWriter for T {}
