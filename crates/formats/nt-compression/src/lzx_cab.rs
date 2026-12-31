mod decompress;

pub use decompress::{decompress, decompress_lenient};

/// CAB LZX window size, specified in the CAB folder header.
///
/// Must be a power of 2 from 2^15 (32 KB) to 2^21 (2 MB).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowSize {
    /// 32 KiB window.
    KB32 = 15,
    /// 64 KiB window.
    KB64 = 16,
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
            Self::KB32 => 30,
            Self::KB64 => 32,
            Self::KB128 => 34,
            Self::KB256 => 36,
            Self::KB512 => 38,
            Self::MB1 => 42,
            Self::MB2 => 50,
        }
    }

    /// The power-of-two exponent (15..=21).
    #[must_use]
    pub fn bits(self) -> u32 {
        self as u32
    }
}

impl TryFrom<u32> for WindowSize {
    type Error = crate::Error;

    /// Convert a power-of-two exponent (15..=21) into a `WindowSize`.
    fn try_from(bits: u32) -> crate::Result<Self> {
        match bits {
            15 => Ok(Self::KB32),
            16 => Ok(Self::KB64),
            17 => Ok(Self::KB128),
            18 => Ok(Self::KB256),
            19 => Ok(Self::KB512),
            20 => Ok(Self::MB1),
            21 => Ok(Self::MB2),
            _ => Err(crate::Error::InvalidData {
                offset: 0,
                reason: alloc::format!("CAB LZX window size exponent {bits} out of range 15..=21"),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_size_bytes() {
        assert_eq!(WindowSize::KB32.bytes(), 32_768);
        assert_eq!(WindowSize::KB64.bytes(), 65_536);
        assert_eq!(WindowSize::KB128.bytes(), 131_072);
        assert_eq!(WindowSize::KB256.bytes(), 262_144);
        assert_eq!(WindowSize::KB512.bytes(), 524_288);
        assert_eq!(WindowSize::MB1.bytes(), 1_048_576);
        assert_eq!(WindowSize::MB2.bytes(), 2_097_152);
    }

    #[test]
    fn position_slots_per_window() {
        assert_eq!(WindowSize::KB32.position_slots(), 30);
        assert_eq!(WindowSize::KB64.position_slots(), 32);
        assert_eq!(WindowSize::KB128.position_slots(), 34);
        assert_eq!(WindowSize::KB256.position_slots(), 36);
        assert_eq!(WindowSize::KB512.position_slots(), 38);
        assert_eq!(WindowSize::MB1.position_slots(), 42);
        assert_eq!(WindowSize::MB2.position_slots(), 50);
    }

    #[test]
    fn window_size_try_from_valid() {
        for bits in 15u32..=21 {
            let ws = WindowSize::try_from(bits).expect("valid exponent");
            assert_eq!(ws.bits(), bits);
        }
    }

    #[test]
    fn window_size_try_from_invalid() {
        assert!(WindowSize::try_from(14).is_err());
        assert!(WindowSize::try_from(22).is_err());
    }
}
