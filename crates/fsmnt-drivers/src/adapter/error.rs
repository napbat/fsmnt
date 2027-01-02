//! The errors of the parsers, for a path.

use core::error::Error;

use fsmnt_vfs::{FsError, FsResult};

/// The error type of a parser.
pub trait FormatError: Error + Send + Sync + Sized + 'static {
    /// Returns the [`FsError`] for a failure at `path`.
    ///
    /// An error that says something about the path or about the source gets the
    /// variant for it. Each other one stays as it is in [`FsError::Format`].
    fn at(self, path: &str) -> FsError;
}

/// Names the path that an operation of a parser failed for.
pub(crate) trait AtPath<T> {
    /// Converts the error of the parser, as [`FormatError::at`] does.
    fn at(self, path: &str) -> FsResult<T>;
}

impl<T, E: FormatError> AtPath<T> for Result<T, E> {
    fn at(self, path: &str) -> FsResult<T> {
        self.map_err(|error| error.at(path))
    }
}
