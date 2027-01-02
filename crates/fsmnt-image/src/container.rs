//! Shared decoded-media contract for disk-image containers.

use fsmnt_parser_core::io::ReadAt;

use crate::ImageFormat;

/// Decoded logical-media interface implemented by every image container.
///
/// Implementations expose the virtual disk's byte stream, not container
/// headers, compression chunks, allocation tables, or sparse-block storage.
/// Many threads can read one image at the same time.
/// The trait is object-safe so callers can pass a detected image through the
/// same device and filesystem layers as a raw block reader.
pub trait ImageContainer: ReadAt {
    /// Container format used by this image.
    #[must_use]
    fn format(&self) -> ImageFormat;

    /// Length of the decoded logical media in bytes.
    #[must_use]
    fn len(&self) -> u64;

    /// Whether the decoded logical media is empty.
    #[must_use]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
