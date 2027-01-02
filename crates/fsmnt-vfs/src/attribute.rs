//! The data of a file beside its content.

/// An extended attribute of a file, without its value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttributeEntry<'a> {
    /// The name. [`VolumeInfo::attribute_names`](crate::VolumeInfo::attribute_names) tells
    /// which form it has.
    pub name: &'a [u8],
    /// The length of the value in bytes.
    pub size: u64,
}

/// Whether the write of an extended attribute can make one or replace one.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AttributeWrite {
    /// Both.
    #[default]
    CreateOrReplace,
    /// It makes a new one (`XATTR_CREATE`).
    Create,
    /// It replaces one that exists (`XATTR_REPLACE`).
    Replace,
}

/// A named stream of a file. The content of the file itself has no name, and is no
/// entry of this type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct StreamEntry<'a> {
    /// The name, without the colons and the type of NTFS: `Zone.Identifier`.
    pub name: &'a str,
    /// The length of the stream in bytes.
    pub size: u64,
}

impl<'a> StreamEntry<'a> {
    /// Makes an entry.
    #[must_use]
    pub const fn new(name: &'a str, size: u64) -> Self {
        Self { name, size }
    }
}
