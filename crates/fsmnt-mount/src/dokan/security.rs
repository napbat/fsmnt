//! The parts of a security descriptor of Windows.
//!
//! A filesystem gives and takes the self-relative form: a header with the offsets of the
//! owner, the group and the two access lists. The bytes can come from a damaged image, so
//! each offset is checked.

use dokan::{SecurityDescriptorRef, SecurityInformation};
use windows_sys::Win32::Security::{GetSecurityDescriptorControl, GetSecurityDescriptorLength};

const REVISION: u8 = 1;
const HEADER: usize = 20;
const CONTROL: usize = 2;
const SELF_RELATIVE: u16 = 0x8000;
const PROTECTED_DACL: u16 = 0x1000;
const PROTECTED_SACL: u16 = 0x2000;

/// One part: what a request calls it, where the header has its offset, and its control bits.
struct Part {
    wanted: SecurityInformation,
    offset: usize,
    control: u16,
    is_list: bool,
}

const PARTS: [Part; 4] = [
    Part {
        wanted: SecurityInformation::OWNER,
        offset: 4,
        control: 0x0001,
        is_list: false,
    },
    Part {
        wanted: SecurityInformation::GROUP,
        offset: 8,
        control: 0x0002,
        is_list: false,
    },
    Part {
        wanted: SecurityInformation::SACL,
        offset: 12,
        control: 0x0a30 | PROTECTED_SACL,
        is_list: true,
    },
    Part {
        wanted: SecurityInformation::DACL,
        offset: 16,
        control: 0x050c | PROTECTED_DACL,
        is_list: true,
    },
];

/// Returns a descriptor with only the parts of `wanted`, or `None` if the bytes are no
/// descriptor.
pub(super) fn select(descriptor: &[u8], wanted: SecurityInformation) -> Option<Vec<u8>> {
    let control = u16_at(descriptor, CONTROL)?;
    if descriptor.first() != Some(&REVISION) || control & SELF_RELATIVE == 0 {
        return None;
    }
    let mut result = vec![0; HEADER];
    result[0] = REVISION;
    let mut kept = SELF_RELATIVE;
    for part in PARTS.iter().filter(|part| wanted.contains(part.wanted)) {
        kept |= control & part.control;
        let field = descriptor.get(part.offset..)?.first_chunk()?;
        let start = usize::try_from(u32::from_le_bytes(*field)).ok()?;
        if start == 0 {
            continue;
        }
        let length = if part.is_list {
            u16_at(descriptor, start.checked_add(2)?)?.into()
        } else {
            // An identifier has eight bytes, and four for each of its numbers.
            8 + 4 * usize::from(*descriptor.get(start.checked_add(1)?)?)
        };
        let bytes = descriptor.get(start..start.checked_add(length)?)?;
        let position = u32::try_from(result.len()).ok()?;
        result[part.offset..part.offset + 4].copy_from_slice(&position.to_le_bytes());
        result.extend_from_slice(bytes);
        // Each part starts at a multiple of four.
        result.resize(result.len().next_multiple_of(4), 0);
    }
    result[CONTROL..CONTROL + 2].copy_from_slice(&kept.to_le_bytes());
    Some(result)
}

/// Returns what a request changes, or `None` if the bytes are no descriptor.
pub(super) fn change(descriptor: &[u8], parts: SecurityInformation) -> Option<Vec<u8>> {
    let mut result = select(descriptor, parts)?;
    let mut control = u16_at(&result, CONTROL)?;
    // A request can name the protection apart from the descriptor.
    for (part, bit, is_set) in [
        (SecurityInformation::PROTECTED_DACL, PROTECTED_DACL, true),
        (SecurityInformation::UNPROTECTED_DACL, PROTECTED_DACL, false),
        (SecurityInformation::PROTECTED_SACL, PROTECTED_SACL, true),
        (SecurityInformation::UNPROTECTED_SACL, PROTECTED_SACL, false),
    ] {
        if parts.contains(part) {
            control = if is_set {
                control | bit
            } else {
                control & !bit
            };
        }
    }
    result[CONTROL..CONTROL + 2].copy_from_slice(&control.to_le_bytes());
    Some(result)
}

/// Copies the descriptor of a new object.
#[expect(unsafe_code, reason = "the descriptor of a request is a raw pointer")]
pub(super) fn of_request(descriptor: SecurityDescriptorRef<'_>) -> Option<Vec<u8>> {
    let pointer = descriptor.as_ptr().cast_mut();
    let (mut control, mut revision) = (0, 0);
    // SAFETY: The pointer is valid during the request, and Windows made the descriptor.
    // Both results are valid for writes.
    let result =
        unsafe { GetSecurityDescriptorControl(pointer, &raw mut control, &raw mut revision) };
    // Dokany copies the descriptor from the driver, which only has this form.
    if result == 0 || control & SELF_RELATIVE == 0 {
        return None;
    }
    // SAFETY: The same as above. In this form, the descriptor is one range of bytes.
    let bytes = unsafe {
        let length = GetSecurityDescriptorLength(pointer);
        std::slice::from_raw_parts(pointer.cast::<u8>(), usize::try_from(length).ok()?)
    };
    Some(bytes.to_vec())
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*bytes.get(offset..)?.first_chunk()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A descriptor with an owner, a group and a list that lets everybody read.
    fn descriptor() -> Vec<u8> {
        let everybody = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let mut bytes = vec![1, 0, 0x04, 0x90];
        bytes.extend([20, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 44, 0, 0, 0]);
        bytes.extend(everybody);
        bytes.extend([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
        bytes.extend([2, 0, 28, 0, 1, 0, 0, 0, 0, 0, 20, 0, 0x89, 0, 0x12, 0]);
        bytes.extend(everybody);
        bytes
    }

    #[test]
    fn a_program_gets_only_the_parts_that_it_asks_for() {
        let all = SecurityInformation::OWNER | SecurityInformation::GROUP;
        let all = all | SecurityInformation::DACL;
        let whole = descriptor();
        assert_eq!(select(&whole, all).as_deref(), Some(&*whole));

        let group = select(&whole, SecurityInformation::GROUP).expect("a descriptor");
        assert_eq!(group[..HEADER], {
            let mut header = [0; HEADER];
            (header[0], header[3], header[8]) = (1, 0x80, 20);
            header
        });
        assert_eq!(group[HEADER..], whole[32..44]);

        // A list that is not there stays away, and is no empty list.
        let list = select(&group, SecurityInformation::DACL).expect("a descriptor");
        assert_eq!((list.len(), u16_at(&list, CONTROL)), (HEADER, Some(0x8000)));
    }

    #[test]
    fn a_request_can_change_the_protection() {
        let parts = SecurityInformation::DACL | SecurityInformation::UNPROTECTED_DACL;
        let changed = change(&descriptor(), parts).expect("a descriptor");
        assert_eq!(u16_at(&changed, CONTROL), Some(0x8004));
        let parts = SecurityInformation::DACL | SecurityInformation::PROTECTED_DACL;
        let changed = change(&changed, parts).expect("a descriptor");
        assert_eq!(u16_at(&changed, CONTROL), Some(0x9004));
    }

    #[test]
    fn damage_is_no_descriptor() {
        let all = SecurityInformation::all();
        let whole = descriptor();
        for length in 0..whole.len() {
            assert_eq!(select(&whole[..length], all), None, "{length}");
        }
        for offset in [4, 8, 12, 16] {
            let mut damaged = whole.clone();
            damaged[offset..offset + 4].fill(0xff);
            assert_eq!(select(&damaged, all), None);
        }
    }
}
