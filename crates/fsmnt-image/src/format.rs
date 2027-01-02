//! The container formats, and how to tell them apart.

use core::fmt;

use fsmnt_parser_core::io::{self, ReadAt};

use crate::util::to_u64;
use crate::{vhd, vhdx};

const SIGNATURE_LENGTH: usize = 8;

/// The first bytes of a segment of EWF version 1 and 2, and of logical evidence
/// of version 2.
const EWF_SIGNATURES: [[u8; SIGNATURE_LENGTH]; 3] = [
    *b"EVF\x09\x0d\x0a\xff\x00",
    *b"EVF2\x0d\x0a\x81\x00",
    *b"LEF2\x0d\x0a\x81\x00",
];

/// Storage container backing a decoded disk-image reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum ImageFormat {
    /// A byte-for-byte raw image file.
    Raw,
    /// An Expert Witness Format segment set.
    Ewf,
    /// A legacy Microsoft Virtual Hard Disk container.
    Vhd,
    /// A Microsoft Virtual Hard Disk v2 container.
    Vhdx,
}

impl ImageFormat {
    /// Finds the format from the signatures in `source`. Bytes without a
    /// signature are [`Raw`](Self::Raw).
    ///
    /// # Errors
    ///
    /// Returns an error if the source cannot be read.
    pub fn detect(source: &(impl ReadAt + ?Sized)) -> io::Result<Self> {
        let length = source.size()?;
        let mut signature = [0; SIGNATURE_LENGTH];
        if length >= to_u64(SIGNATURE_LENGTH) {
            source.read_exact_at(0, &mut signature)?;
        }
        Ok(if EWF_SIGNATURES.contains(&signature) {
            Self::Ewf
        } else if signature == vhdx::SIGNATURE {
            Self::Vhdx
        } else if vhd::has_footer_signature(source, length)? {
            Self::Vhd
        } else {
            Self::Raw
        })
    }

    /// Returns the format that uses a file name extension, such as `vhdx`. For
    /// EWF, this knows only the first segment of a set.
    #[must_use]
    pub fn from_extension(extension: &str) -> Option<Self> {
        let is = |names: &[&str]| {
            names
                .iter()
                .any(|name| extension.eq_ignore_ascii_case(name))
        };
        if is(&["e01", "l01", "ex01", "lx01"]) {
            Some(Self::Ewf)
        } else if is(&["vhdx", "avhdx"]) {
            Some(Self::Vhdx)
        } else if is(&["vhd", "avhd"]) {
            Some(Self::Vhd)
        } else {
            None
        }
    }
}

impl fmt::Display for ImageFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Raw => "raw",
            Self::Ewf => "EWF",
            Self::Vhd => "VHD",
            Self::Vhdx => "VHDX",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_extension_names_the_first_file_of_an_image() {
        for (extension, format) in [
            ("E01", Some(ImageFormat::Ewf)),
            ("lx01", Some(ImageFormat::Ewf)),
            ("E02", None),
            ("exe", None),
            ("vhd", Some(ImageFormat::Vhd)),
            ("AVHD", Some(ImageFormat::Vhd)),
            ("vhds", None),
            ("vhdx", Some(ImageFormat::Vhdx)),
            ("AVHDX", Some(ImageFormat::Vhdx)),
            ("img", None),
            ("", None),
        ] {
            assert_eq!(
                ImageFormat::from_extension(extension),
                format,
                "{extension}"
            );
        }
    }

    #[test]
    fn a_signature_names_the_format() {
        #[cfg(feature = "std")]
        assert_eq!(EWF_SIGNATURES[0], ::ewf::EVF_SIGNATURE);
        for (bytes, format) in [
            (&b"EVF\x09\x0d\x0a\xff\x00 and more"[..], ImageFormat::Ewf),
            (b"LEF2\x0d\x0a\x81\x00", ImageFormat::Ewf),
            (b"vhdxfile", ImageFormat::Vhdx),
            (b"vhdxfil", ImageFormat::Raw),
            (b"", ImageFormat::Raw),
        ] {
            let detected = ImageFormat::detect(bytes).expect("detect");
            assert_eq!(detected, format, "{bytes:?}");
        }
    }
}
