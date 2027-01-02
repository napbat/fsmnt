//! Open files that many threads can read at the same time.

use alloc::boxed::Box;
#[cfg(any(feature = "fscrypt", feature = "verity"))]
use alloc::vec::Vec;

#[cfg(feature = "fscrypt")]
use fsmnt_parser_core::memory::try_box;
#[cfg(any(feature = "fscrypt", feature = "verity"))]
use fsmnt_parser_core::memory::{Spare, try_zeroed};
#[cfg(any(feature = "fscrypt", feature = "verity"))]
use once_cell::race::OnceBox;

use crate::deleted::{Run, read_runs};
#[cfg(any(feature = "fscrypt", feature = "verity"))]
use crate::error::ExtError;
use crate::error::Result;
use crate::ext::Ext;
use crate::file::Mapping;
use crate::io::{Read, Seek};

/// A file-data handle detached from the inode that described it.
///
/// The handle owns the parts of the inode that lead to the data. Two threads
/// can read from it at the same time. No lock is held during a read: the
/// buffers that a read needs belong to that read, and a later one takes them
/// again.
pub struct ExtPositionedFile {
    backing: PositionedBacking,
    size: u64,
}

impl core::fmt::Debug for ExtPositionedFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ExtPositionedFile")
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

enum PositionedBacking {
    /// The places of a deleted file, whose inode does not lead to them any more.
    Runs(Box<[Run]>),
    /// Standard block-backed file (extent tree or indirect map).
    Mapped(Mapping),
    /// fscrypt-encrypted block-backed file. The first read makes the cipher.
    #[cfg(feature = "fscrypt")]
    Encrypted {
        mapping: Mapping,
        cipher: OnceBox<crate::fscrypt::ContentCipher>,
        /// Buffers of one block.
        scratch: Spare<Vec<u8>>,
    },
    /// fs-verity-protected block-backed file. The first read makes the
    /// verifier. Each data block is verified against the Merkle tree; a
    /// mismatch fails the read closed with
    /// [`ExtError::VerityHashMismatch`].
    #[cfg(feature = "verity")]
    Verity {
        mapping: Mapping,
        verifier: OnceBox<crate::verity::VerityVerifier>,
        scratch: Spare<VerityScratch>,
    },
    /// Inline file that fits entirely in `i_block` (up to 60 bytes).
    InlineShort { data: [u8; 60], len: usize },
    /// Inline file that overflows `i_block` into `system.data` xattr.
    InlineOverflow {
        i_block: [u8; 60],
        overflow: Box<[u8]>,
    },
}

/// What a read of a verified file needs for itself.
#[cfg(feature = "verity")]
struct VerityScratch {
    block: Vec<u8>,
    tree: crate::verity::TreeCache,
}

/// Merkle-tree blocks are in the blocks of the inode after its data.
#[cfg(feature = "verity")]
struct VerityTreeReader<'a, R> {
    ext: &'a Ext,
    fs: &'a mut R,
    mapping: &'a Mapping,
}

#[cfg(feature = "verity")]
impl<R: Read + Seek> crate::verity::TreeBlockReader for VerityTreeReader<'_, R> {
    fn read_exact_at(&mut self, offset: u64, out: &mut [u8]) -> Result<()> {
        self.mapping.read_exact_at(self.ext, self.fs, offset, out)
    }
}

impl ExtPositionedFile {
    const fn new(backing: PositionedBacking, size: u64) -> Self {
        Self { backing, size }
    }

    pub(crate) const fn mapped(mapping: Mapping, size: u64) -> Self {
        Self::new(PositionedBacking::Mapped(mapping), size)
    }

    #[cfg(feature = "fscrypt")]
    pub(crate) const fn encrypted(mapping: Mapping, size: u64) -> Self {
        let backing = PositionedBacking::Encrypted {
            mapping,
            cipher: OnceBox::new(),
            scratch: Spare::new(),
        };
        Self::new(backing, size)
    }

    #[cfg(feature = "verity")]
    pub(crate) const fn verity(mapping: Mapping, size: u64) -> Self {
        let backing = PositionedBacking::Verity {
            mapping,
            verifier: OnceBox::new(),
            scratch: Spare::new(),
        };
        Self::new(backing, size)
    }

    pub(crate) fn inline_short(data: [u8; 60], size: u64) -> Self {
        let len = usize::try_from(size).map_or(data.len(), |size| size.min(data.len()));
        Self::new(PositionedBacking::InlineShort { data, len }, size)
    }

    pub(crate) const fn inline_overflow(i_block: [u8; 60], overflow: Box<[u8]>, size: u64) -> Self {
        Self::new(
            PositionedBacking::InlineOverflow { i_block, overflow },
            size,
        )
    }

    /// A file with known places. The bytes between the runs are zeros.
    pub(crate) const fn runs(runs: Box<[Run]>, size: u64) -> Self {
        Self::new(PositionedBacking::Runs(runs), size)
    }

    /// The parts that lead to the blocks, or `None` for an inline file.
    pub(super) const fn mapping(&self) -> Option<&Mapping> {
        match &self.backing {
            PositionedBacking::Mapped(mapping) => Some(mapping),
            #[cfg(feature = "fscrypt")]
            PositionedBacking::Encrypted { mapping, .. } => Some(mapping),
            #[cfg(feature = "verity")]
            PositionedBacking::Verity { mapping, .. } => Some(mapping),
            PositionedBacking::InlineShort { .. }
            | PositionedBacking::InlineOverflow { .. }
            | PositionedBacking::Runs(_) => None,
        }
    }

    /// Returns the logical file size in bytes.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.size
    }

    /// Returns whether the file contains no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Makes the cipher of an encrypted file.
    #[cfg(feature = "fscrypt")]
    pub(super) fn check_key<T: Read + Seek>(&self, ext: &Ext, fs: &mut T) -> Result<()> {
        if let PositionedBacking::Encrypted {
            mapping, cipher, ..
        } = &self.backing
        {
            content_cipher(cipher, ext, fs, mapping.inode_number)?;
        }
        Ok(())
    }

    /// Reads bytes at `offset` using `ext` and its underlying source.
    ///
    /// `ext` must be the same filesystem handle from which the original
    /// [`ExtFile`](crate::ExtFile) was opened. The result is smaller than the
    /// buffer only at the end of the file.
    ///
    /// # Errors
    ///
    /// Returns an error if block mapping, source I/O, decryption, or verity
    /// validation fails, or if there is no memory for a block.
    pub fn read_at<T: Read + Seek>(
        &self,
        ext: &Ext,
        fs: &mut T,
        offset: u64,
        buffer: &mut [u8],
    ) -> Result<usize> {
        let left = self.size.saturating_sub(offset);
        let count = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        if count == 0 {
            return Ok(0);
        }
        let buffer = &mut buffer[..count];
        match &self.backing {
            PositionedBacking::Mapped(mapping) => {
                mapping.read_exact_at(ext, fs, offset, buffer)?;
                Ok(count)
            }
            PositionedBacking::Runs(runs) => {
                read_runs(runs, ext.block_size, fs, offset, buffer)?;
                Ok(count)
            }
            #[cfg(feature = "fscrypt")]
            PositionedBacking::Encrypted {
                mapping,
                cipher,
                scratch,
            } => {
                let cipher = content_cipher(cipher, ext, fs, mapping.inode_number)?;
                let mut block = match scratch.take() {
                    Some(block) => block,
                    None => try_zeroed(ext.block_size as usize)?,
                };
                let result = decrypt(ext, fs, mapping, cipher, &mut block, offset, buffer);
                scratch.put(block);
                result.map(|()| count)
            }
            #[cfg(feature = "verity")]
            PositionedBacking::Verity {
                mapping,
                verifier,
                scratch,
            } => {
                let verifier = verifier
                    .get_or_try_init(|| build_verifier(ext, fs, mapping.inode_number, self.size))?;
                let mut state = match scratch.take() {
                    Some(state) => state,
                    None => VerityScratch {
                        block: try_zeroed(verifier.block_size()?)?,
                        tree: verifier.new_cache()?,
                    },
                };
                let result = verify(ext, fs, mapping, verifier, &mut state, offset, buffer);
                scratch.put(state);
                result.map(|()| count)
            }
            PositionedBacking::InlineShort { data, len } => {
                Ok(read_inline(&data[..*len], &[], offset, buffer))
            }
            PositionedBacking::InlineOverflow { i_block, overflow } => {
                Ok(read_inline(i_block, overflow, offset, buffer))
            }
        }
    }
}

/// Copies from `offset` of two pieces, and returns the number of bytes.
fn read_inline(head: &[u8], rest: &[u8], offset: u64, buffer: &mut [u8]) -> usize {
    let Ok(offset) = usize::try_from(offset) else {
        return 0;
    };
    let mut done = 0;
    for (start, piece) in [(0, head), (head.len(), rest)] {
        let from = (offset + done).saturating_sub(start);
        let piece = piece.get(from..).unwrap_or_default();
        if offset + done < start {
            break;
        }
        let count = piece.len().min(buffer.len() - done);
        buffer[done..done + count].copy_from_slice(&piece[..count]);
        done += count;
    }
    done
}

#[cfg(feature = "fscrypt")]
fn content_cipher<'c, T: Read + Seek>(
    cipher: &'c OnceBox<crate::fscrypt::ContentCipher>,
    ext: &Ext,
    fs: &mut T,
    inode_number: u32,
) -> Result<&'c crate::fscrypt::ContentCipher> {
    cipher.get_or_try_init(|| {
        let cipher = crate::fscrypt::build_cipher_for_inode(ext, fs, inode_number, |source| {
            let inode = ext.inode(source, inode_number)?;
            inode
                .xattr(source, "encryption.c")?
                .ok_or(ExtError::InvalidFscryptPolicy {
                    inode: inode_number,
                    reason: "ENCRYPT_FL set but encryption.c xattr missing",
                })
        })?;
        Ok(try_box(cipher)?)
    })
}

/// Reads and decrypts. `block` has the size of a block.
#[cfg(feature = "fscrypt")]
fn decrypt<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    mapping: &Mapping,
    cipher: &crate::fscrypt::ContentCipher,
    block: &mut [u8],
    offset: u64,
    mut buffer: &mut [u8],
) -> Result<()> {
    let block_size = u64::from(ext.block_size);
    let mut number = offset / block_size;
    let mut start = usize::try_from(offset % block_size)
        .map_err(|_| ExtError::BlockOutOfRange { block: number })?;
    while !buffer.is_empty() {
        let logical =
            u32::try_from(number).map_err(|_| ExtError::BlockOutOfRange { block: number })?;
        let length = (block.len() - start).min(buffer.len());
        let (part, rest) = buffer.split_at_mut(length);
        // A hole has no encrypted zeros, so it must not go through the cipher.
        if let Some((place, _)) = mapping.place(ext, fs, logical)? {
            fs.seek(crate::io::SeekFrom::Start(place))?;
            fs.read_exact(block)?;
            cipher.decrypt_block(block, u128::from(logical))?;
            part.copy_from_slice(&block[start..start + length]);
        } else {
            part.fill(0);
        }
        buffer = rest;
        start = 0;
        number += 1;
    }
    Ok(())
}

/// Makes the [`VerityVerifier`](crate::verity::VerityVerifier) of an inode from
/// the descriptor on the disk.
#[cfg(feature = "verity")]
fn build_verifier<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    inode_number: u32,
    size: u64,
) -> Result<Box<crate::verity::VerityVerifier>> {
    let inode = ext.inode(fs, inode_number)?;
    let descriptor = inode
        .verity_descriptor(fs)?
        .ok_or(ExtError::InvalidVerityDescriptor {
            inode: inode_number,
            reason: "VERITY_FL set but descriptor could not be parsed",
        })?;
    let verifier = crate::verity::VerityVerifier::new(inode_number, descriptor, size)?;
    Ok(fsmnt_parser_core::memory::try_box(verifier)?)
}

/// Reads and verifies. The kernel hashes whole blocks, with zeros after the end
/// of the file (`verify_data_block`).
#[cfg(feature = "verity")]
fn verify<T: Read + Seek>(
    ext: &Ext,
    fs: &mut T,
    mapping: &Mapping,
    verifier: &crate::verity::VerityVerifier,
    VerityScratch { block, tree }: &mut VerityScratch,
    offset: u64,
    mut buffer: &mut [u8],
) -> Result<()> {
    let block_size = block.len() as u64;
    let mut position = offset - offset % block_size;
    let mut start =
        usize::try_from(offset % block_size).map_err(|_| ExtError::BlockOutOfRange {
            block: offset / block_size,
        })?;
    while !buffer.is_empty() {
        mapping.read_exact_at(ext, fs, position, block)?;
        let mut reader = VerityTreeReader { ext, fs, mapping };
        verifier.verify_data_block(tree, &mut reader, position, block)?;
        let length = (block.len() - start).min(buffer.len());
        let (part, rest) = buffer.split_at_mut(length);
        part.copy_from_slice(&block[start..start + length]);
        buffer = rest;
        start = 0;
        position += block_size;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fsmnt_testkit::Cursor;

    #[test]
    fn inline_positioned_reads_have_no_shared_cursor() {
        let mut bytes = [0_u8; 60];
        bytes[..11].copy_from_slice(b"hello world");
        let file = ExtPositionedFile::inline_short(bytes, 11);
        let mut source = Cursor::new(Vec::<u8>::new());
        let ext = Ext::dummy_for_test();
        let mut output = [0_u8; 5];

        assert_eq!(file.read_at(ext, &mut source, 6, &mut output).unwrap(), 5);
        assert_eq!(&output, b"world");
        assert_eq!(file.read_at(ext, &mut source, 0, &mut output).unwrap(), 5);
        assert_eq!(&output, b"hello");
        assert_eq!(file.read_at(ext, &mut source, 11, &mut output).unwrap(), 0);
    }

    #[test]
    fn an_inline_read_goes_over_both_pieces() {
        let mut buffer = [0; 4];
        assert_eq!(read_inline(b"abc", b"defg", 1, &mut buffer), 4);
        assert_eq!(&buffer, b"bcde");
        assert_eq!(read_inline(b"abc", b"defg", 5, &mut buffer), 2);
        assert_eq!(&buffer[..2], b"fg");
        assert_eq!(read_inline(b"abc", b"defg", 7, &mut buffer), 0);
    }

    #[test]
    fn an_open_volume_and_an_open_file_go_to_other_threads() {
        fn shared<T: Send + Sync>() {}
        shared::<Ext>();
        shared::<ExtPositionedFile>();
        shared::<crate::JournalReplay>();
        shared::<crate::OrphanReplay>();
    }
}
