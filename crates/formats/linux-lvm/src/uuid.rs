//! The identifiers of LVM.

use core::fmt;

/// The identifier of a physical volume, a volume group or a logical volume.
///
/// It has 32 letters and digits. [`Display`](fmt::Display) puts the hyphens of
/// the LVM tools between them.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Uuid([u8; Self::LENGTH]);

impl Uuid {
    /// The number of characters without the hyphens.
    pub const LENGTH: usize = 32;

    /// Takes the characters of the disk. `None` if one is not a letter, a digit,
    /// `!` or `#`.
    #[must_use]
    pub fn from_bytes(bytes: [u8; Self::LENGTH]) -> Option<Self> {
        let valid = |byte: &u8| byte.is_ascii_alphanumeric() || matches!(byte, b'!' | b'#');
        bytes.iter().all(valid).then_some(Self(bytes))
    }

    /// Reads the form of the metadata text. The hyphens are optional.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let mut bytes = [0; Self::LENGTH];
        let mut slots = bytes.iter_mut();
        for byte in text.bytes().filter(|&byte| byte != b'-') {
            *slots.next()? = byte;
        }
        if slots.next().is_some() {
            return None;
        }
        Self::from_bytes(bytes)
    }

    /// Returns the characters without hyphens.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; Self::LENGTH] {
        &self.0
    }

    /// Returns a hash of 128 bits (FNV-1a), because the identifier has 192.
    pub(crate) fn hash(&self) -> [u8; 16] {
        let hash = self.0.iter().fold(
            0x6c62_272e_07bb_0142_62b8_2175_6295_c58d_u128,
            |hash, &byte| {
                (hash ^ u128::from(byte)).wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b)
            },
        );
        hash.to_be_bytes()
    }

    /// Writes the characters without hyphens.
    pub(crate) fn push_to(&self, out: &mut alloc::string::String) {
        out.extend(self.0.iter().map(|&byte| char::from(byte)));
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, &byte) in self.0.iter().enumerate() {
            if matches!(index, 6 | 10 | 14 | 18 | 22 | 26) {
                f.write_str("-")?;
            }
            write!(f, "{}", char::from(byte))?;
        }
        Ok(())
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Uuid({self})")
    }
}
