//! Conventional filesystem-identity formatting.

use alloc::string::String;

use fsmnt_parser_core::memory::{OutOfMemory, try_format};

#[cfg(any(
    feature = "apfs",
    feature = "btrfs",
    feature = "ext",
    feature = "f2fs",
    feature = "qnx6"
))]
pub(crate) fn uuid(bytes: &[u8; 16]) -> Result<String, OutOfMemory> {
    let number = u128::from_be_bytes(*bytes);
    try_format(format_args!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        number >> 96,
        number >> 80 & 0xffff,
        number >> 64 & 0xffff,
        number >> 48 & 0xffff,
        number & 0xffff_ffff_ffff
    ))
}

#[cfg(any(feature = "exfat", feature = "fat"))]
pub(crate) fn fat_serial(serial: u32) -> Result<String, OutOfMemory> {
    try_format(format_args!("{:04X}-{:04X}", serial >> 16, serial & 0xffff))
}

#[cfg(feature = "ntfs")]
pub(crate) fn ntfs_serial(serial: u64) -> Result<String, OutOfMemory> {
    try_format(format_args!("{serial:016X}"))
}

#[cfg(all(test, feature = "all"))]
mod tests {
    use super::*;

    #[test]
    fn formats_rfc4122_uuid_without_reordering_parser_bytes() {
        assert_eq!(
            uuid(&[
                0xdf, 0x09, 0xcc, 0x9f, 0xa4, 0x63, 0x49, 0xea, 0x9f, 0xf7, 0xb7, 0xee, 0x9c, 0xb1,
                0x45, 0xf4,
            ]),
            Ok("df09cc9f-a463-49ea-9ff7-b7ee9cb145f4".into())
        );
    }

    #[test]
    fn formats_dos_and_ntfs_serials_conventionally() {
        assert_eq!(fat_serial(0xdc98_bd27), Ok("DC98-BD27".into()));
        assert_eq!(
            ntfs_serial(0x0123_4567_89ab_cdef),
            Ok("0123456789ABCDEF".into())
        );
    }
}
