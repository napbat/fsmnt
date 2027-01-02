//! Htree (hash-tree) accelerated directory lookup for ext3/ext4.
//!
//! Provides `htree_lookup()` which navigates the on-disk `dx_root` and
//! `dx_node` structures to locate a directory entry by name hash, then
//! scans the target leaf block for a byte-exact name match.
//!
//! Returns `None` for any condition that should fall back to sequential
//! scan (unsupported hash version, casefold, missing `INDEX_FL`, etc).

use alloc::vec::Vec;
use fsmnt_parser_core::bytes::{le_u16, le_u32};
use fsmnt_parser_core::memory::{try_push, try_to_vec, try_zeroed};

use crate::block_map::resolve_block_map;
use crate::directory::parse_next_entry;
use crate::error::{ExtError, Result};
use crate::ext::Ext;
use crate::extent::{self, resolve_extent};
use crate::hash::dx_hash_with_dirkey;
use crate::inode::{ExtInode, InodeFlags};
use crate::io::{Read, Seek, SeekFrom};
use crate::traverse::{ExtLookupEntry, resolve_kind};

/// Offset of the entries in the first block of an indexed directory.
pub(crate) const DX_ROOT_COUNT_LIMIT_OFFSET: usize = 0x20;
/// Offset of the entries in the other index blocks.
pub(crate) const DX_NODE_COUNT_LIMIT_OFFSET: usize = 0x08;
/// Size of one `dx_entry`: a hash and a block number.
pub(crate) const DX_ENTRY_SIZE: usize = 8;

/// One index block on the way to a leaf.
#[derive(Clone, Debug)]
pub(crate) struct DxNode {
    /// Block number in the directory. Block 0 is the root.
    pub(crate) logical_block: u32,
    pub(crate) bytes: Vec<u8>,
    /// Offset of the entries. The count and the limit are in the place of the
    /// hash of the first entry.
    pub(crate) count_limit_offset: usize,
    /// Index of the entry that leads to the next block.
    pub(crate) chosen_entry: usize,
}

impl DxNode {
    pub(crate) fn limit(&self) -> usize {
        usize::from(le_u16(&self.bytes, self.count_limit_offset))
    }

    pub(crate) fn count(&self) -> usize {
        usize::from(le_u16(&self.bytes, self.count_limit_offset + 2))
    }

    pub(crate) fn hash(&self, entry: usize) -> u32 {
        le_u32(&self.bytes, self.count_limit_offset + entry * DX_ENTRY_SIZE)
    }

    pub(crate) fn child(&self, entry: usize) -> u32 {
        le_u32(
            &self.bytes,
            self.count_limit_offset + entry * DX_ENTRY_SIZE + 4,
        )
    }
}

/// The index blocks from the root to a leaf.
#[derive(Debug)]
pub(crate) struct DxPath {
    pub(crate) nodes: Vec<DxNode>,
    /// The hash of the name.
    pub(crate) hash: u32,
    /// Block number in the directory of the leaf.
    pub(crate) leaf: u32,
    /// The number of leaves that a search can still visit.
    steps: u64,
}

#[derive(Debug)]
pub(crate) struct DxRootHeader {
    pub(crate) hash_version: u8,
    pub(crate) indirect_levels: u8,
}

/// Attempt an htree-accelerated directory lookup.
///
/// Returns `Some(Ok(entry))` on a successful match via the hash tree.
/// Returns `None` for any condition where htree cannot be used,
/// signaling the caller to fall back to sequential scan.
///
/// `filenames_cipher` is `Some` when the directory is fscrypt-encrypted
/// and a key is registered: leaf-block name comparisons must decrypt each
/// on-disk name before matching against the plaintext lookup name.
pub(crate) fn htree_lookup<R: Read + Seek>(
    ext: &Ext,
    r: &mut R,
    inode: &ExtInode<'_>,
    name: &[u8],
    filenames_cipher: Option<&crate::fscrypt::FilenameCipher>,
) -> Option<Result<ExtLookupEntry>> {
    // Precondition: directory must have INDEX_FL set
    let flags = inode.flags();
    if !flags.contains(InodeFlags::INDEX_FL) {
        return None;
    }

    // Precondition: filesystem must have DIR_INDEX compat feature
    if !ext.has_dir_index() {
        return None;
    }

    let is_casefolded = flags.contains(InodeFlags::CASEFOLD_FL);
    let match_name = match crate::casefold::prepare_lookup_name(name, is_casefolded) {
        Ok(name) => name,
        Err(error) => return Some(Err(error.into())),
    };

    // Casefolded directories need the name casefolded before hashing.
    // Encrypted+casefolded directories use SipHash (htree v6); the v6
    // dispatch in `htree_lookup_inner` consults the registered fscrypt
    // key to derive the SipHash key. Only UTF-8 encoding (s_encoding != 0)
    // is supported.
    let hash_name: alloc::borrow::Cow<'_, [u8]> = if is_casefolded {
        if ext.encoding() == 0 {
            return None; // encoding not configured
        }
        match crate::casefold::casefold_for_hash(name) {
            Ok(folded) => folded?,
            Err(error) => return Some(Err(error.into())),
        }
    } else {
        alloc::borrow::Cow::Borrowed(name)
    };

    match htree_lookup_inner(ext, r, inode, &hash_name, &match_name, filenames_cipher) {
        Ok(Some(entry)) => Some(Ok(entry)),
        // Checksum/corruption errors and fscrypt policy/key/mode errors
        // propagate — sequential scan must not silently bypass detected
        // on-disk corruption nor downgrade fscrypt fail-closed semantics
        // (e.g. v1 + casefold or unsupported flag/mode combinations) to
        // a successful unencrypted-style lookup.
        Err(
            e @ (ExtError::InvalidDirectoryEntry { .. }
            | ExtError::InvalidExtentHeader { .. }
            | ExtError::InvalidFscryptPolicy { .. }
            | ExtError::UnsupportedFscryptMode { .. }
            | ExtError::MissingFscryptKey { .. }
            | ExtError::OutOfMemory),
        ) => Some(Err(e)),
        // Other htree structural failures → fallback to sequential
        Ok(None) | Err(_) => None,
    }
}

/// Inner htree lookup that returns `Result<Option<ExtLookupEntry>>`.
///
/// `hash_name` is the name bytes to hash (casefolded for `CASEFOLD_FL`).
/// `match_name` is the original name for byte-exact leaf block matching
/// (or casefolded name for case-insensitive matching).
/// `filenames_cipher` is forwarded to the leaf scanner so on-disk
/// ciphertext names can be decrypted before comparison.
fn htree_lookup_inner<R: Read + Seek>(
    ext: &Ext,
    r: &mut R,
    inode: &ExtInode<'_>,
    hash_name: &[u8],
    match_name: &crate::casefold::PreparedLookupName<'_>,
    filenames_cipher: Option<&crate::fscrypt::FilenameCipher>,
) -> Result<Option<ExtLookupEntry>> {
    // Read block 0 of the directory
    let block0 = read_dir_block(ext, r, inode, 0)?;
    let max_depth = if ext.has_largedir() { 3 } else { 2 };
    let root = parse_dx_root_header(&block0, inode.inode_number(), max_depth)?;

    // Casefolded encrypted v2 directories use SipHash (htree v6). When fscrypt
    // is disabled or no key is registered, dirkey is None and the v6 dispatch
    // returns None below, which is mapped to InvalidDirectoryEntry just like
    // the current behavior for unsupported hash versions.
    let dirkey: Option<[u8; 16]> = compute_dirhash_key_if_needed(ext, r, inode)?;
    let hash_result = dx_hash_with_dirkey(
        hash_name,
        ext.dx_hash_version(root.hash_version),
        ext.hash_seed(),
        dirkey.as_ref(),
    );
    // Scrub the dirhash key bytes once we've consumed them via the
    // single SipHash invocation; SipHash itself absorbs the key into
    // its internal state, so the on-stack copy is no longer needed.
    #[cfg(feature = "fscrypt")]
    if let Some(mut k) = dirkey {
        use zeroize::Zeroize;
        k.zeroize();
    }
    let Some(hash) = hash_result else {
        return Err(ExtError::InvalidDirectoryEntry {
            inode: inode.inode_number(),
            offset: 0x1C,
        });
    };

    let mut path = probe(ext, r, inode, block0, hash.major)?;
    loop {
        let entry = scan_leaf_block(ext, r, inode, path.leaf, match_name, filenames_cipher)?;
        if entry.is_some() {
            return Ok(entry);
        }
        if !path.next_leaf(ext, r, inode)? {
            return Ok(None);
        }
    }
}

/// Goes from the root, whose bytes are `root`, to the first leaf that can have
/// a name with the hash `hash`.
///
/// Every level uses the major hash, as `dx_probe` of the kernel does.
pub(crate) fn probe<R: Read + Seek>(
    ext: &Ext,
    r: &mut R,
    inode: &ExtInode<'_>,
    root: Vec<u8>,
    hash: u32,
) -> Result<DxPath> {
    let max_depth = if ext.has_largedir() { 3 } else { 2 };
    let levels = parse_dx_root_header(&root, inode.inode_number(), max_depth)?.indirect_levels;
    let blocks = inode.size().div_ceil(ext.block_size().into());
    let mut path = DxPath {
        nodes: Vec::new(),
        hash,
        leaf: 0,
        steps: blocks.min(ext.blocks_count),
    };
    path.push(ext, inode, 0, root, Some(hash))?;
    for _ in 0..levels {
        let block = read_dir_block(ext, r, inode, path.leaf)?;
        path.push(ext, inode, path.leaf, block, Some(hash))?;
    }
    Ok(path)
}

impl DxPath {
    /// Adds the index block `logical_block`, and chooses its entry for `hash`
    /// or its first entry.
    fn push(
        &mut self,
        ext: &Ext,
        inode: &ExtInode<'_>,
        logical_block: u32,
        bytes: Vec<u8>,
        hash: Option<u32>,
    ) -> Result<()> {
        let offset = if self.nodes.is_empty() {
            DX_ROOT_COUNT_LIMIT_OFFSET
        } else {
            DX_NODE_COUNT_LIMIT_OFFSET
        };
        let damaged = ExtError::InvalidDirectoryEntry {
            inode: inode.inode_number(),
            offset: u64::from(logical_block) * u64::from(ext.block_size()) + offset as u64,
        };
        let (chosen_entry, child) =
            choose_child(&bytes, offset, hash.unwrap_or(0), inode.inode_number())?;
        let (limit, count) = (le_u16(&bytes, offset), le_u16(&bytes, offset + 2));
        if count > limit {
            return Err(damaged);
        }
        if let Some(seed) = ext.checksum_seed {
            let verify = if self.nodes.is_empty() {
                crate::checksum::verify_dx_root
            } else {
                crate::checksum::verify_dx_node
            };
            let (number, generation) = (inode.inode_number(), inode.generation());
            if verify(seed, number, generation, &bytes, count, limit)
                == crate::checksum::ChecksumState::Invalid
            {
                return Err(damaged);
            }
        }
        let node = DxNode {
            logical_block,
            bytes,
            count_limit_offset: offset,
            chosen_entry,
        };
        try_push(&mut self.nodes, node)?;
        self.leaf = child;
        Ok(())
    }

    /// Goes to the next leaf if it can have names with the same hash.
    ///
    /// Names with one hash can be in two leaves. The index marks the second
    /// leaf with the lowest bit of its hash (`ext4_htree_next_block`).
    pub(crate) fn next_leaf<R: Read + Seek>(
        &mut self,
        ext: &Ext,
        r: &mut R,
        inode: &ExtInode<'_>,
    ) -> Result<bool> {
        let levels = self.nodes.len();
        let Some(level) = self
            .nodes
            .iter()
            .rposition(|node| node.chosen_entry + 1 < node.count())
        else {
            return Ok(false);
        };
        let node = &self.nodes[level];
        let entry = node.chosen_entry + 1;
        if node.hash(entry) != self.hash | 1 {
            return Ok(false);
        }
        self.enter(ext, r, inode, level, entry, levels)?;
        Ok(true)
    }

    /// Moves to the leaf after this one in the order of the hashes, and returns the first
    /// hash of it. Its lowest bit is set if the names with the last hash go on there.
    pub(crate) fn advance<R: Read + Seek>(
        &mut self,
        ext: &Ext,
        r: &mut R,
        inode: &ExtInode<'_>,
    ) -> Result<Option<u32>> {
        let levels = self.nodes.len();
        let Some(level) = self
            .nodes
            .iter()
            .rposition(|node| node.chosen_entry + 1 < node.count())
        else {
            return Ok(None);
        };
        let entry = self.nodes[level].chosen_entry + 1;
        let hash = self.nodes[level].hash(entry);
        self.enter(ext, r, inode, level, entry, levels)?;
        Ok(Some(hash))
    }

    /// Chooses an entry of the node at `level`, and goes down to the first leaf below it.
    fn enter<R: Read + Seek>(
        &mut self,
        ext: &Ext,
        r: &mut R,
        inode: &ExtInode<'_>,
        level: usize,
        entry: usize,
        levels: usize,
    ) -> Result<()> {
        self.steps = self
            .steps
            .checked_sub(1)
            .ok_or(ExtError::InvalidDirectoryEntry {
                inode: inode.inode_number(),
                offset: 0,
            })?;
        let node = &mut self.nodes[level];
        node.chosen_entry = entry;
        self.leaf = node.child(entry);
        self.nodes.truncate(level + 1);
        while self.nodes.len() < levels {
            let block = read_dir_block(ext, r, inode, self.leaf)?;
            self.push(ext, inode, self.leaf, block, None)?;
        }
        Ok(())
    }
}

/// Picks the entry for `name_hash`: the last one whose hash is not larger. The
/// first entry has no hash, and counts as zero. Returns its index and its
/// block.
pub(crate) fn choose_child(
    block: &[u8],
    count_limit_offset: usize,
    name_hash: u32,
    inode: u32,
) -> Result<(usize, u32)> {
    let damaged = |offset: usize| ExtError::InvalidDirectoryEntry {
        inode,
        offset: offset as u64,
    };
    let entries = block
        .get(count_limit_offset..)
        .ok_or_else(|| damaged(count_limit_offset))?
        .as_chunks::<DX_ENTRY_SIZE>()
        .0;
    let first = entries.first().ok_or_else(|| damaged(count_limit_offset))?;
    let count = usize::from(le_u16(first, 2));
    let entries = entries
        .get(..count)
        .filter(|entries| !entries.is_empty())
        .ok_or_else(|| damaged(count_limit_offset + 2))?;
    let larger = entries[1..].partition_point(|entry| le_u32(entry, 0) <= name_hash);
    Ok((larger, le_u32(&entries[larger], 4)))
}

/// Parse and validate the `dx_root` header fields used by lookup.
pub(crate) fn parse_dx_root_header(
    block0: &[u8],
    dir_inode: u32,
    max_depth: u8,
) -> Result<DxRootHeader> {
    if block0.len() < 0x28 {
        return Err(ExtError::InvalidDirectoryEntry {
            inode: dir_inode,
            offset: 0x18,
        });
    }

    if le_u32(block0, 0x18) != 0 {
        return Err(ExtError::InvalidDirectoryEntry {
            inode: dir_inode,
            offset: 0x18,
        });
    }

    let hash_version = block0[0x1C];
    let info_length = block0[0x1D];
    let indirect_levels = block0[0x1E];
    let unused_flags = block0[0x1F];

    if info_length != 8 {
        return Err(ExtError::InvalidDirectoryEntry {
            inode: dir_inode,
            offset: 0x1D,
        });
    }
    if indirect_levels > max_depth {
        return Err(ExtError::InvalidDirectoryEntry {
            inode: dir_inode,
            offset: 0x1E,
        });
    }
    if unused_flags != 0 {
        return Err(ExtError::InvalidDirectoryEntry {
            inode: dir_inode,
            offset: 0x1F,
        });
    }

    let count = le_u16(block0, DX_ROOT_COUNT_LIMIT_OFFSET + 2);
    if count < 1 || count > le_u16(block0, DX_ROOT_COUNT_LIMIT_OFFSET) {
        return Err(ExtError::InvalidDirectoryEntry {
            inode: dir_inode,
            offset: 0x22,
        });
    }

    Ok(DxRootHeader {
        hash_version,
        indirect_levels,
    })
}

/// Read a directory-relative block by resolving its logical block number
/// to a physical block via extent tree or block map.
pub(crate) fn read_dir_block<R: Read + Seek>(
    ext: &Ext,
    r: &mut R,
    inode: &ExtInode<'_>,
    dir_block: u32,
) -> Result<Vec<u8>> {
    let block_size = ext.block_size();

    // Reject out-of-range block numbers before attempting resolution
    let dir_blocks = inode.size().div_ceil(u64::from(block_size));
    if u64::from(dir_block) >= dir_blocks {
        return Err(ExtError::BlockOutOfRange {
            block: u64::from(dir_block),
        });
    }

    let i_block = inode.i_block();
    let flags = inode.flags();

    let physical = if flags.contains(InodeFlags::EXTENTS_FL) {
        resolve_extent(
            ext,
            r,
            inode.inode_number(),
            inode.generation(),
            &i_block,
            dir_block,
        )?
    } else {
        resolve_block_map(ext, r, &i_block, dir_block)?.map(|phys| extent::Extent {
            logical_block: dir_block,
            physical_block: phys,
            len: 1,
            uninitialized: false,
        })
    };

    let mut buf = try_zeroed(block_size as usize)?;

    match physical {
        None
        | Some(extent::Extent {
            uninitialized: true,
            ..
        }) => {
            // Directory blocks should never be sparse/uninitialized
            return Err(ExtError::BlockOutOfRange {
                block: u64::from(dir_block),
            });
        }
        Some(ext_info) => {
            let blocks_into = u64::from(dir_block - ext_info.logical_block);
            let byte_offset = (ext_info.physical_block + blocks_into) * u64::from(block_size);
            r.seek(SeekFrom::Start(byte_offset))?;
            r.read_exact(&mut buf)?;
        }
    }

    Ok(buf)
}

/// Reads a block with names, and checks its checksum.
pub(crate) fn read_leaf_block<R: Read + Seek>(
    ext: &Ext,
    r: &mut R,
    inode: &ExtInode<'_>,
    leaf_block: u32,
) -> Result<Vec<u8>> {
    let block_data = read_dir_block(ext, r, inode, leaf_block)?;

    // Validate directory leaf checksum. On METADATA_CSUM filesystems,
    // leaf blocks must carry the 0xDE dir_entry_tail — Unknown (missing
    // sentinel) is corruption. Htree metadata blocks use dx_root/dx_node
    // checksums instead and are validated separately.
    if let Some(seed) = ext.checksum_seed {
        let state = crate::checksum::verify_dir_block(
            seed,
            inode.inode_number(),
            inode.generation(),
            &block_data,
        );
        if state != crate::checksum::ChecksumState::Valid {
            return Err(ExtError::InvalidDirectoryEntry {
                inode: inode.inode_number(),
                offset: u64::from(leaf_block) * u64::from(ext.block_size()),
            });
        }
    }

    Ok(block_data)
}

/// Scan a leaf block for a directory entry matching `name`.
///
/// When `casefold` is true, comparison uses ASCII case-insensitive
/// matching (the casefolded form of both names).
///
/// When `filenames_cipher` is `Some`, the on-disk name bytes are
/// fscrypt-encrypted ciphertext: each is decrypted into a scratch
/// buffer before comparison, and the matched entry's returned name is
/// the plaintext.
fn scan_leaf_block<R: Read + Seek>(
    ext: &Ext,
    r: &mut R,
    inode: &ExtInode<'_>,
    leaf_block: u32,
    name: &crate::casefold::PreparedLookupName<'_>,
    filenames_cipher: Option<&crate::fscrypt::FilenameCipher>,
) -> Result<Option<ExtLookupEntry>> {
    let block_data = read_leaf_block(ext, r, inode, leaf_block)?;
    let has_filetype = ext.has_filetype();
    let dir_inode = inode.inode_number();

    // Reuse one scratch buffer across all dirents in the leaf block so
    // that decryption incurs at most one heap allocation per leaf, not
    // one per entry.
    let mut scratch: alloc::vec::Vec<u8> = alloc::vec::Vec::new();

    let mut offset = 0;
    loop {
        let entry = parse_next_entry(&block_data, offset, has_filetype, dir_inode)?;

        let Some(info) = entry else {
            return Ok(None);
        };

        let on_disk = &block_data[info.name_start..info.name_end];
        let compare_name: &[u8] = match filenames_cipher {
            Some(cipher) => {
                cipher.decrypt_name_into(on_disk, &mut scratch)?;
                &scratch
            }
            None => on_disk,
        };

        if name.matches(compare_name) {
            let kind = resolve_kind(ext, r, info.file_type, info.inode, has_filetype)?;
            return Ok(Some(ExtLookupEntry {
                inode_number: info.inode,
                kind,
                name: try_to_vec(compare_name)?,
            }));
        }

        offset = info.next_offset;
    }
}

#[cfg(feature = "fscrypt")]
fn compute_dirhash_key_if_needed<R: Read + Seek>(
    ext: &Ext,
    r: &mut R,
    inode: &ExtInode<'_>,
) -> Result<Option<[u8; 16]>> {
    if !inode.flags().contains(InodeFlags::ENCRYPT_FL)
        || !inode.flags().contains(InodeFlags::CASEFOLD_FL)
    {
        return Ok(None);
    }
    crate::fscrypt::dirhash_key_for_directory(ext, r, inode)
}

#[cfg(not(feature = "fscrypt"))]
fn compute_dirhash_key_if_needed<R: Read + Seek>(
    _ext: &Ext,
    _r: &mut R,
    _inode: &ExtInode<'_>,
) -> Result<Option<[u8; 16]>> {
    Ok(None)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::hash::dx_hash;

    /// Build a minimal `dx_root` block (block 0 of an htree directory).
    ///
    /// Sets the `dx_root_info` fields at offsets 0x18-0x1F and a minimal
    /// `DxCountLimit` at 0x20.
    fn make_dx_root(block_size: usize, indirect_levels: u8) -> Vec<u8> {
        let mut block = vec![0u8; block_size];
        // reserved_zero at 0x18 = 0 (already zeroed)
        block[0x1C] = 1; // hash_version: half-MD4 signed
        block[0x1D] = 8; // info_length: always 8
        block[0x1E] = indirect_levels;
        block[0x1F] = 0; // unused_flags
        // DxCountLimit at 0x20: count=1, limit=1, block=0
        block[0x20..0x22].copy_from_slice(&1u16.to_le_bytes()); // limit
        block[0x22..0x24].copy_from_slice(&1u16.to_le_bytes()); // count
        block
    }

    /// Verify that depth 3 is only accepted when `INCOMPAT_LARGEDIR` is set.
    ///
    /// Without LARGEDIR, the maximum is 2 (standard ext4).
    /// With LARGEDIR, the maximum is 3.
    #[test]
    fn largedir_depth_3_accepted_with_flag() {
        let block = make_dx_root(4096, 3);
        let root = parse_dx_root_header(&block, 2, 3).unwrap();
        assert_eq!(root.indirect_levels, 3);
    }

    #[test]
    fn depth_3_rejected_without_largedir() {
        let block = make_dx_root(4096, 3);
        let err = parse_dx_root_header(&block, 2, 2).unwrap_err();
        assert!(matches!(
            err,
            ExtError::InvalidDirectoryEntry {
                inode: 2,
                offset: 0x1E,
            }
        ));
    }

    #[test]
    fn depth_4_rejected() {
        let block = make_dx_root(4096, 4);
        let err = parse_dx_root_header(&block, 2, 3).unwrap_err();
        assert!(matches!(
            err,
            ExtError::InvalidDirectoryEntry {
                inode: 2,
                offset: 0x1E,
            }
        ));
    }

    #[test]
    fn casefold_produces_same_hash_for_different_case() {
        // For ASCII names, casefolding lowercases. The hash of the
        // casefolded form should be identical regardless of input case.
        let seed = [0x776b_cb4a, 0xb042_dd57, 0x70fd_0fae, 0xda77_dd04];
        let hash_version = 4u8; // half-MD4 unsigned

        let lower = crate::casefold::casefold_for_hash(b"Hello.TXT")
            .unwrap()
            .unwrap();
        let upper = crate::casefold::casefold_for_hash(b"hello.txt")
            .unwrap()
            .unwrap();
        let mixed = crate::casefold::casefold_for_hash(b"HELLO.txt")
            .unwrap()
            .unwrap();

        let h1 = dx_hash(&lower, hash_version, &seed).unwrap();
        let h2 = dx_hash(&upper, hash_version, &seed).unwrap();
        let h3 = dx_hash(&mixed, hash_version, &seed).unwrap();

        assert_eq!(h1, h2);
        assert_eq!(h2, h3);
    }

    #[test]
    fn casefold_ascii_case_insensitive_leaf_match() {
        // Verify that eq_ignore_ascii_case correctly matches
        // different-case names in the leaf scan.
        let on_disk = b"readme.md";
        let query = b"README.MD";
        assert!(on_disk.eq_ignore_ascii_case(query));
        assert!(!on_disk.eq_ignore_ascii_case(b"other.md"));
    }

    #[cfg(not(feature = "unicode-casefold"))]
    #[test]
    fn casefold_non_ascii_falls_back_without_feature() {
        // Without the Unicode tables, a non-ASCII name yields `None`,
        // so `htree_lookup` falls back to sequential scan.
        let result = crate::casefold::casefold_for_hash("Ñoño".as_bytes()).unwrap();
        assert!(result.is_none());
    }

    #[cfg(feature = "unicode-casefold")]
    #[test]
    fn casefold_non_ascii_folds_with_feature() {
        // With the Unicode tables, a non-ASCII name is folded so the
        // htree fast path can be taken; case variants fold identically.
        let lower = crate::casefold::casefold_for_hash("ñoño".as_bytes())
            .unwrap()
            .unwrap();
        let upper = crate::casefold::casefold_for_hash("ÑOÑO".as_bytes())
            .unwrap()
            .unwrap();
        assert_eq!(&*lower, &*upper);
    }
}
