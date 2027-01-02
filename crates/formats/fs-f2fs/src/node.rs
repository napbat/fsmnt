//! Node blocks, and the way from a block of a file to its address.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::memory::try_zeroed;

use crate::checkpoint::{NAT_ENTRY_SIZE, NodeAddress};
use crate::inode::{F2fsInode, FOOTER_SIZE, child_node, node_numbers};
use crate::io::ReadAt;
use crate::volume::F2fs;
use crate::{F2fsError, Result};

/// The address of a hole.
pub(crate) const HOLE: u32 = 0;
/// The address of a block that has a place but no content yet.
pub(crate) const RESERVED: u32 = u32::MAX;
/// The address at the start of a compressed cluster.
pub(crate) const COMPRESSED: u32 = u32::MAX - 1;
/// The position of the node with extended attributes.
pub(crate) const XATTR_POSITION: u32 = u32::MAX >> 3;

/// The end of a node block, which says what the block is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Footer {
    pub(crate) node: u32,
    pub(crate) inode: u32,
    flag: u32,
    pub(crate) version: u64,
    /// The address of the node block that was written next.
    pub(crate) next: u32,
}

impl Footer {
    pub(crate) fn parse(block: &[u8]) -> Self {
        let footer = &block[block.len() - FOOTER_SIZE..];
        Self {
            node: le_u32(footer, 0),
            inode: le_u32(footer, 4),
            flag: le_u32(footer, 8),
            version: fsmnt_parser_core::bytes::le_u64(footer, 12),
            next: le_u32(footer, 20),
        }
    }

    /// The position of the node in the tree of its inode. Zero is the inode.
    pub(crate) const fn position(&self) -> u32 {
        self.flag >> 3
    }

    /// Whether `fsync` of the inode ends with this block.
    pub(crate) const fn is_synced(&self) -> bool {
        self.flag & 2 != 0
    }

    /// Whether the name of the file can also be new.
    pub(crate) const fn has_new_name(&self) -> bool {
        self.flag & 4 != 0
    }
}

/// A block that a request read last.
#[derive(Default)]
pub(crate) struct CachedBlock {
    /// Zero if the bytes are not valid.
    address: u32,
    bytes: Vec<u8>,
}

impl CachedBlock {
    pub(crate) fn read<R: ReadAt>(&mut self, volume: &F2fs<R>, address: u32) -> Result<&[u8]> {
        if self.address != address || address == 0 {
            if self.bytes.is_empty() {
                self.bytes = try_zeroed(volume.superblock().block_bytes())?;
            }
            self.address = 0;
            volume.devices.read(address, 0, &mut self.bytes)?;
            self.address = address;
        }
        Ok(&self.bytes)
    }
}

/// The blocks on the way to an address: one of the NAT, and one for each level.
#[derive(Default)]
pub(crate) struct NodeCache {
    nat: CachedBlock,
    levels: [CachedBlock; 3],
}

impl NodeCache {
    /// The block of the NAT.
    pub(crate) const fn nat(&mut self) -> &mut CachedBlock {
        &mut self.nat
    }
}

/// A block address as a node has it, in little-endian order.
pub(crate) type Address = [u8; 4];

/// The addresses of blocks that follow each other in a file.
pub(crate) enum Addresses<'c> {
    /// As many blocks as this are holes.
    Hole(u64),
    /// The addresses in the order of the file.
    Blocks(&'c [Address]),
}

/// The nodes between an inode and an address.
struct Path {
    /// The node numbers in the inode that this path starts with.
    child: usize,
    /// The index in each indirect node.
    indexes: [usize; 2],
    /// The position of each node, with the direct node last.
    positions: [u32; 3],
    /// The number of nodes.
    depth: usize,
    /// The index of the address in the direct node.
    offset: u64,
}

impl Path {
    /// Finds the way to the address `block`, which counts from the first one that
    /// is not in the inode. `per_node` is the number of addresses of a direct node,
    /// and `fan_out` the number of nodes below an indirect node.
    fn new(mut block: u64, per_node: u64, fan_out: u64) -> Option<Self> {
        let offset = block % per_node;
        block /= per_node;
        let path = |child, indexes: [u64; 2], positions: [u64; 3], depth| {
            Some(Self {
                child,
                indexes: indexes.map(|index| usize::try_from(index).unwrap_or(usize::MAX)),
                // A block has at most 2^14 numbers, so a position has 29 bits.
                positions: positions.map(|at| u32::try_from(at).unwrap_or(u32::MAX)),
                depth,
                offset,
            })
        };
        if block < 2 {
            let child = usize::from(block == 1);
            return path(child, [0; 2], [1 + block, 0, 0], 1);
        }
        block -= 2;
        if block < 2 * fan_out {
            let (tree, index) = (block / fan_out, block % fan_out);
            let position = 3 + tree * (fan_out + 1);
            let child = 2 + usize::from(tree == 1);
            return path(child, [index, 0], [position, position + 1 + index, 0], 2);
        }
        block -= 2 * fan_out;
        let (outer, inner) = (block / fan_out, block % fan_out);
        if outer >= fan_out {
            return None;
        }
        let root = 5 + 2 * fan_out;
        let position = root + 1 + outer * (fan_out + 1);
        let positions = [root, position, position + 1 + inner];
        path(4, [outer, inner], positions, 3)
    }

    /// The number of blocks of the file below the node at `level`, from the block
    /// of the path to the end of the node.
    fn rest(&self, level: usize, per_node: u64, fan_out: u64) -> u64 {
        let mut nodes = 1;
        let mut before = 0;
        for index in &self.indexes[level..self.depth - 1] {
            nodes *= fan_out;
            before = before * fan_out + *index as u64;
        }
        (nodes - before) * per_node - self.offset
    }
}

/// Returns the first block of the file whose address is in the direct node at
/// `position`, counted from the first one that is not in the inode, in nodes.
pub(crate) fn direct_node_index(position: u32, fan_out: u64) -> Option<u64> {
    let position = u64::from(position);
    let root = 5 + 2 * fan_out;
    // Each indirect node before a direct node has a position too.
    let indirect = match position {
        0 | 3 => return None,
        1 | 2 => 0,
        _ if position < root => 1 + (position - 3) / (fan_out + 1),
        _ if position == root => return None,
        _ => 4 + (position - root - 1) / (fan_out + 1),
    };
    let index = position - 1 - indirect;
    let path = Path::new(index, 1, fan_out)?;
    (u64::from(path.positions[path.depth - 1]) == position).then_some(index)
}

impl<R: ReadAt> F2fs<R> {
    /// Finds a node in the NAT.
    pub(crate) fn node_address(&self, node: u32, nat: &mut CachedBlock) -> Result<NodeAddress> {
        if let Some(address) = self.checkpoint().journaled_node(node) {
            return Ok(address);
        }
        let per_block = self.superblock().block_size() / 9;
        let block = self
            .checkpoint()
            .nat_block(self.superblock(), node / per_block)
            .ok_or(F2fsError::NoSuchNode { node })?;
        let entries = nat.read(self, block)?;
        let start = (node % per_block) as usize * NAT_ENTRY_SIZE;
        Ok(NodeAddress::parse(&entries[start..start + NAT_ENTRY_SIZE]))
    }

    /// Returns the address of a node of `inode`. Zero means that there is none.
    fn node_block(
        &self,
        inode: u32,
        node: u32,
        position: u32,
        nat: &mut CachedBlock,
    ) -> Result<u32> {
        if let Some(block) = self.recovered.node(inode, position) {
            return Ok(block);
        }
        let address = self.node_address(node, nat)?;
        // A file after the checkpoint can have nodes that only Linux knew.
        if address.block == RESERVED {
            return Ok(HOLE);
        }
        Ok(address.block)
    }

    /// Checks that `block` is the node at `position` of the tree of `inode`.
    fn check_node(
        &self,
        bytes: &[u8],
        block: u32,
        (inode, node, position): (u32, u32, u32),
    ) -> Result<()> {
        let footer = Footer::parse(bytes);
        // A recovered node block can have a number that the inode does not know.
        let is_recovered = self.recovered.node(inode, position) == Some(block);
        if footer.inode != inode
            || footer.position() != position
            || (footer.node != node && !is_recovered)
        {
            return Err(F2fsError::InconsistentNode { node, block });
        }
        Ok(())
    }

    pub(crate) fn check_main_block(&self, block: u32) -> Result<()> {
        if self.superblock().is_main_block(block) {
            return Ok(());
        }
        Err(F2fsError::InvalidBlockAddress { block })
    }

    /// Reads the block of an inode into `block`, and its metadata.
    pub(crate) fn read_inode(
        &self,
        number: u32,
        nat: &mut CachedBlock,
        block: &mut [u8],
    ) -> Result<F2fsInode> {
        let address = self.node_block(number, number, 0, nat)?;
        if address == HOLE || number <= 2 {
            return Err(F2fsError::NoSuchNode { node: number });
        }
        self.check_main_block(address)?;
        self.devices.read(address, 0, block)?;
        self.parse_inode(number, address, block)
    }

    /// Checks and parses the block of an inode.
    pub(crate) fn parse_inode(&self, number: u32, address: u32, block: &[u8]) -> Result<F2fsInode> {
        self.check_node(block, address, (number, number, 0))?;
        let mut inode = F2fsInode::parse(number, block, self.superblock())?;
        if let Some(size) = self.recovered.size(number) {
            inode.size = inode.size.max(size);
        }
        Ok(inode)
    }

    /// Reads the node with the extended attributes of an inode into `block`.
    /// Returns `false` if it does not exist.
    pub(crate) fn read_xattr_node(
        &self,
        inode: &F2fsInode,
        nat: &mut CachedBlock,
        block: &mut [u8],
    ) -> Result<bool> {
        let node = inode.xattr_node;
        if node == 0 {
            return Ok(false);
        }
        let address = self.node_block(inode.number(), node, XATTR_POSITION, nat)?;
        if address == HOLE {
            return Err(F2fsError::NoSuchNode { node });
        }
        self.check_main_block(address)?;
        self.devices.read(address, 0, block)?;
        self.check_node(block, address, (inode.number(), node, XATTR_POSITION))?;
        Ok(true)
    }

    /// Finds the addresses from the block `index` of a file to the end of the node
    /// that has them. `block` is the block of the inode.
    pub(crate) fn addresses<'c>(
        &self,
        inode: &F2fsInode,
        block: &'c [u8],
        index: u64,
        cache: &'c mut NodeCache,
    ) -> Result<Addresses<'c>> {
        let block_size = block.len();
        let in_inode = inode.inode_addresses(block_size);
        let per_node = inode.node_addresses(block_size);
        let fan_out = node_numbers(block_size) as u64;
        let slice = |bytes: &'c [u8], from: u64, count: u64| {
            // Both numbers are at most the number of addresses in a block.
            let position = |at| usize::try_from(at).unwrap_or(usize::MAX);
            Addresses::Blocks(&bytes.as_chunks().0[position(from)..position(count)])
        };
        if index < in_inode {
            let addresses = &block[inode.address_range(block_size)];
            return Ok(slice(addresses, index, in_inode));
        }
        let too_large = F2fsError::InvalidInode {
            inode: inode.number(),
            reason: "it has more blocks than its nodes can address",
        };
        let path = Path::new(index - in_inode, per_node, fan_out).ok_or(too_large)?;
        let direct = path.depth - 1;
        let mut node = child_node(block, path.child);
        if node == 0 {
            return Ok(Addresses::Hole(path.rest(0, per_node, fan_out)));
        }
        let NodeCache { nat, levels } = cache;
        let recovered = self.recovered.node(inode.number(), path.positions[direct]);
        if let Some(address) = recovered {
            let bytes = levels[2].read(self, address)?;
            let position = path.positions[direct];
            self.check_node(bytes, address, (inode.number(), node, position))?;
            return Ok(slice(bytes, path.offset, per_node));
        }
        let mut cached = levels.iter_mut();
        for level in 0..path.depth {
            let position = path.positions[level];
            let address = if node == 0 {
                HOLE
            } else {
                self.node_block(inode.number(), node, position, nat)?
            };
            if address == HOLE {
                if self.recovered.has_inode(inode.number()) {
                    // `fsync` does not write the nodes above a direct node, so the next
                    // direct node can exist.
                    return Ok(Addresses::Hole(per_node - path.offset));
                }
                if node != 0 {
                    return Err(F2fsError::NoSuchNode { node });
                }
                return Ok(Addresses::Hole(path.rest(level, per_node, fan_out)));
            }
            self.check_main_block(address)?;
            let Some(cached) = cached.next() else {
                break;
            };
            let bytes = cached.read(self, address)?;
            self.check_node(bytes, address, (inode.number(), node, position))?;
            if level == direct {
                return Ok(slice(bytes, path.offset, per_node));
            }
            node = le_u32(bytes, 4 * path.indexes[level]);
        }
        Err(F2fsError::NoSuchNode { node })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAN_OUT: u64 = 1018;

    #[test]
    fn the_positions_follow_the_order_of_the_tree() {
        let last = |index| {
            let path = Path::new(index, 1, FAN_OUT).expect("the tree has the block");
            path.positions[path.depth - 1]
        };
        assert_eq!([last(0), last(1), last(2), last(3)], [1, 2, 4, 5]);
        assert_eq!(last(2 + 1018), 5 + 1018);
        assert_eq!(last(2 + 2 * 1018), 7 + 2 * 1018);
        assert_eq!(last(2 + 3 * 1018), 8 + 3 * 1018);
        assert!(Path::new(2 + 1018 * 1020, 1, FAN_OUT).is_none());
    }

    #[test]
    fn a_direct_node_knows_its_first_block() {
        for index in (0..5000).chain(1_030_000..1_030_500) {
            let path = Path::new(index, 1, FAN_OUT).expect("the tree has the block");
            let position = path.positions[path.depth - 1];
            assert_eq!(
                direct_node_index(position, FAN_OUT),
                Some(index),
                "{position}"
            );
        }
        for position in [0, 3, 4 + 1018, 5 + 2 * 1018, 6 + 2 * 1018, XATTR_POSITION] {
            assert_eq!(direct_node_index(position, FAN_OUT), None, "{position}");
        }
    }

    #[test]
    fn a_missing_node_is_a_hole_to_its_end() {
        let path = Path::new(2 * 1018 + 5, 1018, FAN_OUT).expect("the tree has the block");
        assert_eq!(path.rest(0, 1018, FAN_OUT), 1018 * 1018 - 5);
        assert_eq!(path.rest(1, 1018, FAN_OUT), 1018 - 5);
    }
}
