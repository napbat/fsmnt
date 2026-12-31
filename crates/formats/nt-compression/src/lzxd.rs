mod decompress;

pub use decompress::{decompress, decompress_lenient};

/// LZXD window size, specified externally (not in the stream).
///
/// Must be a power of 2 from 2^17 (128 KB) to 2^25 (32 MB). The
/// window size should be the smallest power of two that is >= the
/// sum of the reference data length (rounded up to 32 KB) and the
/// subject (output) data length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowSize {
    /// 128 KiB window.
    KB128 = 17,
    /// 256 KiB window.
    KB256 = 18,
    /// 512 KiB window.
    KB512 = 19,
    /// 1 MiB window.
    MB1 = 20,
    /// 2 MiB window.
    MB2 = 21,
    /// 4 MiB window.
    MB4 = 22,
    /// 8 MiB window.
    MB8 = 23,
    /// 16 MiB window.
    MB16 = 24,
    /// 32 MiB window.
    MB32 = 25,
}

impl WindowSize {
    /// Window size in bytes.
    #[must_use]
    pub fn bytes(self) -> usize {
        1 << (self as u32)
    }

    /// Number of position slots for this window size.
    #[must_use]
    pub fn position_slots(self) -> usize {
        match self {
            Self::KB128 => 34,
            Self::KB256 => 36,
            _ => {
                let window_bytes = self.bytes();
                36 + (window_bytes - 262_144) / 131_072
            }
        }
    }

    /// The power-of-two exponent (17..=25).
    #[must_use]
    pub fn bits(self) -> u32 {
        self as u32
    }
}

impl TryFrom<u32> for WindowSize {
    type Error = crate::Error;

    /// Convert a power-of-two exponent (17..=25) into a `WindowSize`.
    fn try_from(bits: u32) -> crate::Result<Self> {
        match bits {
            17 => Ok(Self::KB128),
            18 => Ok(Self::KB256),
            19 => Ok(Self::KB512),
            20 => Ok(Self::MB1),
            21 => Ok(Self::MB2),
            22 => Ok(Self::MB4),
            23 => Ok(Self::MB8),
            24 => Ok(Self::MB16),
            25 => Ok(Self::MB32),
            _ => Err(crate::Error::InvalidData {
                offset: 0,
                reason: alloc::format!("LZXD window size exponent {bits} out of range 17..=25"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_size_bytes() {
        assert_eq!(WindowSize::KB128.bytes(), 131_072);
        assert_eq!(WindowSize::KB256.bytes(), 262_144);
        assert_eq!(WindowSize::MB1.bytes(), 1_048_576);
        assert_eq!(WindowSize::MB32.bytes(), 33_554_432);
    }

    #[test]
    fn position_slots_per_window() {
        assert_eq!(WindowSize::KB128.position_slots(), 34);
        assert_eq!(WindowSize::KB256.position_slots(), 36);
        assert_eq!(WindowSize::KB512.position_slots(), 38);
        assert_eq!(WindowSize::MB1.position_slots(), 42);
        assert_eq!(WindowSize::MB2.position_slots(), 50);
        assert_eq!(WindowSize::MB4.position_slots(), 66);
        assert_eq!(WindowSize::MB8.position_slots(), 98);
        assert_eq!(WindowSize::MB16.position_slots(), 162);
        assert_eq!(WindowSize::MB32.position_slots(), 290);
    }
}
