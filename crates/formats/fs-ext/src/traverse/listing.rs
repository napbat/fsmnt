//! Listings that start at a position, in the order of the hashes as Linux has it.

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::ops::{ControlFlow, Range};

use fsmnt_parser_core::iter::FsTryIterator;
use fsmnt_parser_core::memory::{OutOfMemory, try_push};

use super::{DirIterCrypto, ExtDirectory, RawDirIterVariant, extract_dirhash_trailer};
use crate::casefold::casefold_for_hash;
use crate::directory::parse_next_entry;
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::hash::{DxHash, dx_hash};
use crate::htree::{parse_dx_root_header, probe, read_dir_block, read_leaf_block};
use crate::inode::{ExtInode, InodeFlags};
use crate::io::{Read, Seek};

/// The low bits of a position, which count the names whose hashes are equal.
const ORDINAL_BITS: u32 = 7;
/// The bits below the major hash.
const MINOR_BITS: u32 = 31;

/// A name that a listing gives. It borrows the memory of the listing.
#[derive(Clone, Copy, Debug)]
pub struct ExtListedName<'b> {
    name: &'b [u8],
    inode_number: u32,
    file_type: u8,
    next: u64,
}

impl<'b> ExtListedName<'b> {
    /// Returns the name. Without the key of an encrypted directory, it has the form that
    /// Linux shows then.
    #[must_use]
    pub const fn name(&self) -> &'b [u8] {
        self.name
    }

    /// Returns the inode number of the file.
    #[must_use]
    pub const fn inode_number(&self) -> u32 {
        self.inode_number
    }

    /// Returns the `EXT4_FT_*` value of the entry, or zero if the volume has none.
    #[must_use]
    pub const fn file_type(&self) -> u8 {
        self.file_type
    }

    /// Returns the position after this name.
    #[must_use]
    pub const fn next(&self) -> u64 {
        self.next
    }
}

fn extend(bytes: &mut Vec<u8>, more: &[u8]) -> Result<(), OutOfMemory> {
    bytes.try_reserve(more.len())?;
    bytes.extend_from_slice(more);
    Ok(())
}

/// How a directory gets the hashes of its names.
struct Hasher<'e> {
    ext: &'e Ext,
    version: u8,
    folds_case: bool,
    crypto: DirIterCrypto,
}

impl Hasher<'_> {
    /// Returns the place of a name in the order of the hashes, for the first name with it.
    fn place(&self, name: &[u8], stored: [u32; 2]) -> Result<u64> {
        let (major, minor) = if self.crypto.hash_in_dirent {
            (stored[0], stored[1])
        } else {
            let folded = if self.folds_case {
                casefold_for_hash(name)?
            } else {
                None
            };
            let name = folded.unwrap_or(Cow::Borrowed(name));
            let hash = dx_hash(&name, self.version, self.ext.hash_seed());
            let DxHash { major, minor } = hash.unwrap_or(DxHash { major: 0, minor: 0 });
            (major, minor)
        };
        // The lowest bit of a major hash is not a part of it.
        Ok(u64::from(major >> 1) << MINOR_BITS | u64::from(minor >> 8) << ORDINAL_BITS)
    }

    /// Writes the name for the caller to `output`.
    fn show(&self, name: &[u8], stored: [u32; 2], output: &mut Vec<u8>) -> Result<()> {
        match &self.crypto.filenames_cipher {
            Some(cipher) => cipher.decrypt_name_into(name, output)?,
            #[cfg(feature = "fscrypt")]
            None if self.crypto.is_encrypted => {
                *output = crate::fscrypt::encode_nokey_name(stored, name)?;
            }
            None => {
                let _ = stored;
                output.clear();
                extend(output, name)?;
            }
        }
        Ok(())
    }
}

/// An entry that waits for its turn.
struct Waiting {
    place: u64,
    name: Range<usize>,
    inode_number: u32,
    file_type: u8,
    stored: [u32; 2],
}

/// The names of one or more blocks.
#[derive(Default)]
struct Names {
    bytes: Vec<u8>,
    entries: Vec<Waiting>,
}

impl Names {
    fn add(
        &mut self,
        hasher: &Hasher<'_>,
        name: &[u8],
        (inode_number, file_type): (u32, u8),
        stored: [u32; 2],
    ) -> Result<()> {
        let place = hasher.place(name, stored)?;
        let start = self.bytes.len();
        extend(&mut self.bytes, name)?;
        let entry = Waiting {
            place,
            name: start..self.bytes.len(),
            inode_number,
            file_type,
            stored,
        };
        Ok(try_push(&mut self.entries, entry)?)
    }

    fn add_block(&mut self, hasher: &Hasher<'_>, directory: u32, block: &[u8]) -> Result<()> {
        let has_type = hasher.ext.has_filetype();
        let mut offset = 0;
        while let Some(info) = parse_next_entry(block, offset, has_type, directory)? {
            offset = info.next_offset;
            let (start, end) = (info.name_start, info.name_end);
            let stored = if hasher.crypto.hash_in_dirent {
                extract_dirhash_trailer(block, start, end, offset, directory)?
            } else {
                [0, 0]
            };
            let file = (info.inode, info.file_type);
            self.add(hasher, &block[start..end], file, stored)?;
        }
        Ok(())
    }

    /// Gives the names from the position `from` on, and forgets all.
    fn give<R>(
        &mut self,
        r: &mut R,
        hasher: &Hasher<'_>,
        directory: u32,
        from: u64,
        visit: &mut impl FnMut(&mut R, ExtListedName<'_>) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>> {
        let bytes = &self.bytes;
        self.entries.sort_unstable_by(|first, second| {
            let names = || bytes[first.name.clone()].cmp(&bytes[second.name.clone()]);
            first.place.cmp(&second.place).then_with(names)
        });
        let mut shown = Vec::new();
        let (mut last, mut count) = (None, 0);
        for entry in &self.entries {
            count = if last == Some(entry.place) {
                count + 1
            } else {
                0
            };
            last = Some(entry.place);
            if count >> ORDINAL_BITS != 0 {
                // Nobody gets there by accident.
                return Err(ExtError::InvalidDirectoryEntry {
                    inode: directory,
                    offset: 0,
                });
            }
            let position = entry.place + count;
            if position < from {
                continue;
            }
            hasher.show(&bytes[entry.name.clone()], entry.stored, &mut shown)?;
            let flow = visit(
                r,
                ExtListedName {
                    name: &shown,
                    inode_number: entry.inode_number,
                    file_type: entry.file_type,
                    next: position + 1,
                },
            );
            if flow.is_break() {
                return Ok(flow);
            }
        }
        self.bytes.clear();
        self.entries.clear();
        Ok(ControlFlow::Continue(()))
    }
}

/// The ways to list a directory.
enum Order {
    /// The names of an index, whose first block is here.
    Index(Vec<u8>, u8),
    /// The names of a small directory, which gets an index when it grows.
    Hash,
    /// The places on the disk.
    Place,
}

impl ExtDirectory<'_> {
    /// Lists the names from a position, without `.` and `..`, until `visit` breaks. The
    /// first position is zero, and each name has the one after it. `visit` also gets the
    /// source, for the inode of the name.
    ///
    /// On a volume with the feature `dir_index`, a position comes from the hash of the
    /// name, so other names can come and go, and the directory can get an index. On other
    /// volumes it is the place of the entry, which also never moves. The listing reads the
    /// blocks with one hash at a time.
    ///
    /// # Errors
    ///
    /// Returns an error if the inode is not a directory or is damaged, if the source fails,
    /// or if an allocation fails.
    pub fn list_from<R: Read + Seek>(
        &mut self,
        r: &mut R,
        from: u64,
        mut visit: impl FnMut(&mut R, ExtListedName<'_>) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>> {
        let (inode, crypto) = match self.resolve_default_access(r) {
            Err(ExtError::MissingFscryptKey { .. }) => self.resolve_raw_access(r)?,
            access => access?,
        };
        let order = self.order(r, &inode, crypto.hash_in_dirent)?;
        let hasher = Hasher {
            ext: self.ext,
            version: match order {
                Order::Index(_, version) => version,
                _ => self.ext.dx_hash_version(self.ext.default_hash_version),
            },
            folds_case: inode.flags().contains(InodeFlags::CASEFOLD_FL),
            crypto,
        };
        let mut names = Names::default();
        let directory = self.inode_number;
        match order {
            Order::Place => self.list_places(r, &hasher, from, &mut visit),
            Order::Hash => {
                let mut entries = self.raw_entries(r)?;
                while let Some(entry) = entries.try_next(r)? {
                    let file = (entry.inode_number, entry.file_type);
                    names.add(&hasher, entry.name, file, entry.dirhash)?;
                }
                names.give(r, &hasher, directory, from, &mut visit)
            }
            Order::Index(root, _) => {
                let hash = u32::try_from(from >> MINOR_BITS).unwrap_or(u32::MAX) << 1;
                let mut path = probe(self.ext, r, &inode, root, hash)?;
                loop {
                    let block = read_leaf_block(self.ext, r, &inode, path.leaf)?;
                    names.add_block(&hasher, directory, &block)?;
                    let next = path.advance(self.ext, r, &inode)?;
                    // The names with one hash can be in several blocks.
                    if next.is_some_and(|hash| hash & 1 != 0) {
                        continue;
                    }
                    let flow = names.give(r, &hasher, directory, from, &mut visit)?;
                    if flow.is_break() || next.is_none() {
                        return Ok(flow);
                    }
                }
            }
        }
    }

    /// Chooses the order as `is_dx_dir` of Linux does.
    fn order<R: Read + Seek>(
        &self,
        r: &mut R,
        inode: &ExtInode<'_>,
        has_stored_hashes: bool,
    ) -> Result<Order> {
        let ext = self.ext;
        let flags = inode.flags();
        // Without the tables of Unicode, the hash of some names is not known.
        let is_hashable = has_stored_hashes
            || !flags.contains(InodeFlags::CASEFOLD_FL)
            || cfg!(feature = "unicode-casefold");
        if !ext.has_dir_index() || !is_hashable {
            return Ok(Order::Place);
        }
        let is_known =
            |version| has_stored_hashes || dx_hash(b"", version, ext.hash_seed()).is_some();
        if flags.contains(InodeFlags::INDEX_FL) && !flags.contains(InodeFlags::INLINE_DATA_FL) {
            let root = read_dir_block(ext, r, inode, 0)?;
            let max_depth = if ext.has_largedir() { 3 } else { 2 };
            // A lookup also does without an index that it does not understand.
            let header = match parse_dx_root_header(&root, self.inode_number, max_depth) {
                Ok(header) => header,
                Err(ExtError::OutOfMemory) => return Err(ExtError::OutOfMemory),
                Err(_) => return Ok(Order::Place),
            };
            let version = ext.dx_hash_version(header.hash_version);
            return Ok(if is_known(version) {
                Order::Index(root, version)
            } else {
                Order::Place
            });
        }
        let is_small = flags.contains(InodeFlags::INLINE_DATA_FL)
            || inode.size() <= u64::from(ext.block_size());
        let version = ext.dx_hash_version(ext.default_hash_version);
        Ok(if is_small && is_known(version) {
            Order::Hash
        } else {
            Order::Place
        })
    }

    fn list_places<R: Read + Seek>(
        &mut self,
        r: &mut R,
        hasher: &Hasher<'_>,
        from: u64,
        visit: &mut impl FnMut(&mut R, ExtListedName<'_>) -> ControlFlow<()>,
    ) -> Result<ControlFlow<()>> {
        let mut entries = self.raw_entries(r)?;
        if let RawDirIterVariant::Block(blocks) = &mut entries.variant {
            let block_size = u64::from(self.ext.block_size());
            blocks.stream_pos = from / block_size * block_size;
        }
        let mut shown = Vec::new();
        while let Some(entry) = entries.try_next(r)? {
            if entry.offset < from {
                continue;
            }
            hasher.show(entry.name, entry.dirhash, &mut shown)?;
            let flow = visit(
                r,
                ExtListedName {
                    name: &shown,
                    inode_number: entry.inode_number,
                    file_type: entry.file_type,
                    next: entry.offset + 1,
                },
            );
            if flow.is_break() {
                return Ok(flow);
            }
        }
        Ok(ControlFlow::Continue(()))
    }
}
