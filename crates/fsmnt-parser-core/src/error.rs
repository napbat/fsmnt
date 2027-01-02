#[cfg(feature = "std")]
use alloc::format;
use core::fmt;

use crate::io;

/// The category of an I/O error, the same in `std` and `no_std` mode.
///
/// [`io_error_kind`] gives the category of an [`io::Error`]. The conversion
/// into [`io::Error`] makes an error of a category.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// Read was interrupted (retry-safe).
    Interrupted,
    /// Reached end-of-file before the expected amount of data was read.
    UnexpectedEof,
    /// The device took none of the bytes of a write.
    WriteZero,
    /// Data was syntactically or semantically invalid.
    InvalidData,
    /// A parameter was incorrect.
    InvalidInput,
    /// The system has no memory for an allocation.
    OutOfMemory,
    /// Any I/O error not covered by the other variants.
    Other,
}

impl ErrorKind {
    /// Makes an I/O error of this category that carries `error`.
    ///
    /// With `std`, `get_ref` of the I/O error gives `error` back. Without it,
    /// an I/O error has no place for a cause, so only the category stays.
    pub fn with_error(self, error: impl core::error::Error + Send + Sync + 'static) -> io::Error {
        #[cfg(feature = "std")]
        {
            io::Error::new(std_kind(self), error)
        }
        #[cfg(not(feature = "std"))]
        {
            drop(error);
            self.into()
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Makes an I/O error that has only a category.
impl From<ErrorKind> for io::Error {
    fn from(kind: ErrorKind) -> Self {
        #[cfg(feature = "std")]
        {
            std_kind(kind).into()
        }
        #[cfg(not(feature = "std"))]
        match kind {
            ErrorKind::Interrupted => Self::Interrupted,
            ErrorKind::UnexpectedEof => Self::UnexpectedEof,
            ErrorKind::WriteZero => Self::WriteZero,
            ErrorKind::InvalidInput => Self::InvalidSeek,
            ErrorKind::InvalidData => Self::InvalidData,
            ErrorKind::OutOfMemory => Self::OutOfMemory,
            ErrorKind::Other => Self::Other,
        }
    }
}

#[cfg(feature = "std")]
const fn std_kind(kind: ErrorKind) -> std::io::ErrorKind {
    match kind {
        ErrorKind::Interrupted => std::io::ErrorKind::Interrupted,
        ErrorKind::UnexpectedEof => std::io::ErrorKind::UnexpectedEof,
        ErrorKind::WriteZero => std::io::ErrorKind::WriteZero,
        ErrorKind::InvalidData => std::io::ErrorKind::InvalidData,
        ErrorKind::InvalidInput => std::io::ErrorKind::InvalidInput,
        ErrorKind::OutOfMemory => std::io::ErrorKind::OutOfMemory,
        ErrorKind::Other => std::io::ErrorKind::Other,
    }
}

/// Returns the [`ErrorKind`] of a stream error.
#[must_use]
pub fn io_error_kind(error: &io::Error) -> ErrorKind {
    #[cfg(feature = "std")]
    match error.kind() {
        std::io::ErrorKind::Interrupted => ErrorKind::Interrupted,
        std::io::ErrorKind::UnexpectedEof => ErrorKind::UnexpectedEof,
        std::io::ErrorKind::WriteZero => ErrorKind::WriteZero,
        std::io::ErrorKind::InvalidData => ErrorKind::InvalidData,
        std::io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
        std::io::ErrorKind::OutOfMemory => ErrorKind::OutOfMemory,
        _ => ErrorKind::Other,
    }
    #[cfg(not(feature = "std"))]
    match error {
        io::Error::Interrupted => ErrorKind::Interrupted,
        io::Error::UnexpectedEof => ErrorKind::UnexpectedEof,
        io::Error::InvalidData => ErrorKind::InvalidData,
        io::Error::InvalidSeek => ErrorKind::InvalidInput,
        io::Error::WriteZero => ErrorKind::WriteZero,
        io::Error::OutOfMemory => ErrorKind::OutOfMemory,
        // A code of the system, for example.
        _ => ErrorKind::Other,
    }
}

/// Common interface for filesystem error types.
///
/// Every fs crate's error enum implements this trait, enabling generic code
/// to inspect I/O category and byte-level provenance without knowing the
/// concrete error type.
pub trait ParserError: From<io::Error> + fmt::Debug {
    /// Returns the [`ErrorKind`] if this error originated from an I/O operation.
    fn io_kind(&self) -> Option<ErrorKind>;

    /// Returns the absolute byte offset (relative to the disk image) where the
    /// error occurred, if known.
    fn byte_offset(&self) -> Option<u64>;

    /// Converts this error into an [`io::Error`] of the same category.
    ///
    /// An error that has no I/O category becomes [`ErrorKind::Other`]. The
    /// structured context is lost. In `std` mode, the message is the `Debug`
    /// output of this error.
    fn into_io_error(self) -> io::Error {
        let kind = self.io_kind().unwrap_or(ErrorKind::Other);
        #[cfg(feature = "std")]
        {
            io::Error::new(std_kind(kind), format!("{self:?}"))
        }
        #[cfg(not(feature = "std"))]
        {
            kind.into()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Minimal test error that implements ParserError
    #[derive(Debug)]
    enum TestError {
        Io(io::Error),
        Parse { offset: u64 },
    }

    impl From<io::Error> for TestError {
        fn from(e: io::Error) -> Self {
            Self::Io(e)
        }
    }

    impl ParserError for TestError {
        fn io_kind(&self) -> Option<ErrorKind> {
            match self {
                Self::Io(e) => Some(io_error_kind(e)),
                Self::Parse { .. } => None,
            }
        }

        fn byte_offset(&self) -> Option<u64> {
            match self {
                Self::Io(_) => None,
                Self::Parse { offset } => Some(*offset),
            }
        }
    }

    #[test]
    fn an_io_error_carries_a_typed_error() {
        let error = ErrorKind::InvalidInput.with_error(io::Error::from(ErrorKind::Interrupted));
        assert_eq!(io_error_kind(&error), ErrorKind::InvalidInput);
        #[cfg(feature = "std")]
        assert!(matches!(error.get_ref(), Some(cause) if cause.is::<io::Error>()));
    }

    #[test]
    fn fs_error_io_kind() {
        let err = TestError::from(io::Error::from(ErrorKind::Interrupted));
        assert_eq!(err.io_kind(), Some(ErrorKind::Interrupted));
    }

    #[test]
    fn fs_error_parse_has_no_io_kind() {
        let err = TestError::Parse { offset: 0x1000 };
        assert_eq!(err.io_kind(), None);
    }

    #[test]
    fn fs_error_byte_offset() {
        let err = TestError::Parse { offset: 0x1000 };
        assert_eq!(err.byte_offset(), Some(0x1000));
    }

    #[test]
    fn error_kind_survives_the_io_error() {
        for kind in [
            ErrorKind::Interrupted,
            ErrorKind::UnexpectedEof,
            ErrorKind::WriteZero,
            ErrorKind::InvalidData,
            ErrorKind::InvalidInput,
            ErrorKind::OutOfMemory,
            ErrorKind::Other,
        ] {
            assert_eq!(io_error_kind(&kind.into()), kind);
        }
    }

    #[test]
    fn into_io_error_keeps_the_category() {
        let io = TestError::Io(ErrorKind::Interrupted.into()).into_io_error();
        assert_eq!(io_error_kind(&io), ErrorKind::Interrupted);

        let parse = TestError::Parse { offset: 7 }.into_io_error();
        assert_eq!(io_error_kind(&parse), ErrorKind::Other);
    }

    #[cfg(feature = "std")]
    #[test]
    fn unlisted_std_error_kind_maps_to_other() {
        let error = std::io::ErrorKind::NotFound.into();
        assert_eq!(io_error_kind(&error), ErrorKind::Other);
    }

    #[test]
    fn error_kind_display_writes_variant_name() {
        // The Display impl forwards to Debug, so each variant renders as
        // its identifier. A short-circuit `Ok(())` body would produce "".
        for (kind, name) in [
            (ErrorKind::Interrupted, "Interrupted"),
            (ErrorKind::UnexpectedEof, "UnexpectedEof"),
            (ErrorKind::InvalidData, "InvalidData"),
            (ErrorKind::InvalidInput, "InvalidInput"),
            (ErrorKind::Other, "Other"),
        ] {
            assert_eq!(std::string::ToString::to_string(&kind), name);
        }
    }
}
