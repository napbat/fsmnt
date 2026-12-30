//! The rule for what the server hands out.

/// The prefix of a device name in the Win32 namespace.
const DEVICE_PREFIX: &str = r"\\.\";

/// The name of a physical drive, without its number.
const PHYSICAL_DRIVE: &str = "PhysicalDrive";

/// The start of a volume GUID path.
const VOLUME_PREFIX: &str = r"\\?\Volume{";

/// The length of each group of hexadecimal digits in a GUID.
const GUID_GROUPS: [usize; 5] = [8, 4, 4, 4, 12];

/// Return whether `path` names a whole storage device.
///
/// This accepts the forms that `fsmnt-device-windows` opens:
/// `\\.\PhysicalDriveN`, `\\.\C:` and `\\?\Volume{GUID}`. A longer path, also
/// one with only a `\` at the end, names a file or directory on the device.
pub(super) fn is_storage_device(path: &str) -> bool {
    if let Some(guid) = strip_prefix(path, VOLUME_PREFIX) {
        return guid.strip_suffix('}').is_some_and(is_guid);
    }
    let Some(device) = path.strip_prefix(DEVICE_PREFIX) else {
        return false;
    };
    if let Some(number) = strip_prefix(device, PHYSICAL_DRIVE) {
        return !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    }
    matches!(device.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic())
}

/// Remove `prefix` from `text`. Windows ignores the case of these names.
fn strip_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let (start, rest) = text.split_at_checked(prefix.len())?;
    start.eq_ignore_ascii_case(prefix).then_some(rest)
}

fn is_guid(text: &str) -> bool {
    text.split('-').map(str::len).eq(GUID_GROUPS)
        && text.bytes().all(|b| b == b'-' || b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests;
