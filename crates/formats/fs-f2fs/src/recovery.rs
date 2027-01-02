//! The node blocks that `fsync` wrote after the last checkpoint.
//!
//! Each node block after the checkpoint has the version of the checkpoint and the
//! address of the next one, so they form a chain. The blocks of an inode are valid
//! up to the last one with the mark of `fsync`. See `fs/f2fs/recovery.c` of Linux.

use alloc::vec::Vec;

use fsmnt_parser_core::bytes::le_u32;
use fsmnt_parser_core::memory::{try_push, try_to_vec, try_zeroed};

use crate::inode::{F2fsFileType, last_name, last_name_hash, node_numbers};
use crate::io::ReadAt;
use crate::node::{CachedBlock, Footer, HOLE, direct_node_index};
use crate::volume::F2fs;
use crate::{F2fsError, F2fsInode, Result};

/// What was newer than the last checkpoint when the volume was opened.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct F2fsRecovery {
    /// The files with recovered data or metadata.
    pub inodes: u32,
    /// The recovered names.
    pub names: u32,
    /// The files and names that `fsync` wrote, but that are damaged.
    pub damaged: u32,
}

/// A recovered node of an inode.
struct Node {
    inode: u32,
    position: u32,
    block: u32,
}

/// A name from a recovered inode.
pub(crate) struct Name {
    pub(crate) directory: u32,
    /// The name as a directory block has it.
    pub(crate) bytes: Vec<u8>,
    /// The hash, if the inode has it.
    pub(crate) hash: Option<u32>,
    pub(crate) inode: u32,
    pub(crate) file_type: F2fsFileType,
    /// The place of the inode in the chain.
    order: u32,
}

/// The changes after the checkpoint.
#[derive(Default)]
pub(crate) struct Recovered {
    /// By inode and position.
    nodes: Vec<Node>,
    /// The sizes that the inodes themselves do not have yet, by inode.
    sizes: Vec<(u32, u64)>,
    /// By directory and name. Each name is there one time.
    names: Vec<Name>,
    pub(crate) summary: F2fsRecovery,
}

impl Recovered {
    /// Returns the newer block of a node.
    pub(crate) fn node(&self, inode: u32, position: u32) -> Option<u32> {
        let index = self
            .nodes
            .binary_search_by_key(&(inode, position), |node| (node.inode, node.position))
            .ok()?;
        Some(self.nodes[index].block)
    }

    pub(crate) fn has_inode(&self, inode: u32) -> bool {
        let start = self.nodes.partition_point(|node| node.inode < inode);
        self.nodes
            .get(start)
            .is_some_and(|node| node.inode == inode)
    }

    /// Returns the inodes that were written after the checkpoint, and their blocks.
    pub(crate) fn inodes(&self) -> impl Iterator<Item = (u32, u32)> {
        let inodes = self.nodes.iter().filter(|node| node.position == 0);
        inodes.map(|node| (node.inode, node.block))
    }

    pub(crate) fn size(&self, inode: u32) -> Option<u64> {
        let index = self
            .sizes
            .binary_search_by_key(&inode, |(number, _)| *number);
        index.ok().map(|index| self.sizes[index].1)
    }

    /// Returns the newer names of a directory.
    pub(crate) fn names(&self, directory: u32) -> &[Name] {
        let start = self
            .names
            .partition_point(|name| name.directory < directory);
        let names = &self.names[start..];
        &names[..names.partition_point(|name| name.directory == directory)]
    }

    /// Returns whether `names`, which are the ones of one directory, have `name`.
    pub(crate) fn has_name(names: &[Name], name: &[u8]) -> bool {
        let find = names.binary_search_by(|other| other.bytes.as_slice().cmp(name));
        find.is_ok()
    }

    pub(crate) fn all_names(&self) -> &[Name] {
        &self.names
    }
}

/// A block of the chain.
struct Link {
    inode: u32,
    /// The place in the chain.
    order: u32,
    position: u32,
    block: u32,
    is_synced: bool,
    has_new_name: bool,
}

/// Reads the chain of node blocks after the checkpoint.
fn read_chain<R: ReadAt>(volume: &F2fs<R>) -> Result<Vec<Link>> {
    let mut links = Vec::new();
    let mut bytes = try_zeroed(volume.superblock().block_bytes())?;
    let mut block = volume.checkpoint().next_warm_node();
    // The algorithm of Brent finds a damaged chain that goes in a circle.
    let (mut anchor, mut steps, mut limit) = (block, 0_u32, 1_u32);
    while volume.superblock().is_main_block(block) {
        match volume.devices.read(block, 0, &mut bytes) {
            Err(error) if !error.is_damage() => return Err(error),
            Err(_) => break,
            Ok(()) => {}
        }
        let footer = Footer::parse(&bytes);
        if !volume.checkpoint().is_newer_node(footer.version) {
            break;
        }
        let order = u32::try_from(links.len()).map_err(|_| F2fsError::OutOfMemory)?;
        let link = Link {
            inode: footer.inode,
            order,
            position: footer.position(),
            block,
            is_synced: footer.is_synced(),
            has_new_name: footer.has_new_name(),
        };
        try_push(&mut links, link)?;
        block = footer.next;
        if block == anchor {
            // Linux does not recover anything then.
            return Ok(Vec::new());
        }
        steps += 1;
        if steps == limit {
            (anchor, steps, limit) = (block, 0, limit.saturating_mul(2));
        }
    }
    Ok(links)
}

impl<R: ReadAt> F2fs<R> {
    /// Finds and applies the changes after the checkpoint.
    #[inline(never)]
    pub(crate) fn roll_forward(&mut self) -> Result<()> {
        if !self.checkpoint().can_roll_forward() {
            return Ok(());
        }
        let mut links = read_chain(self)?;
        links.sort_unstable_by_key(|link| (link.inode, link.order));
        for links in links.chunk_by(|left, right| left.inode == right.inode) {
            let Some(end) = links.iter().rposition(|link| link.is_synced) else {
                continue;
            };
            let result = self.recover_inode(&links[..=end]);
            self.count(result, |summary| &mut summary.inodes)?;
        }
        self.recovered.names.sort_unstable_by(|left, right| {
            let names = (left.directory, &left.bytes).cmp(&(right.directory, &right.bytes));
            names.then(left.order.cmp(&right.order))
        });
        self.drop_lost_names()
    }

    /// Drops the names whose directory does not exist. A directory can be new too, so
    /// this comes after all inodes.
    fn drop_lost_names(&mut self) -> Result<()> {
        let mut nat = CachedBlock::default();
        let mut block = try_zeroed(self.superblock().block_bytes())?;
        let mut kept: Vec<Name> = Vec::new();
        let mut last = None;
        for name in core::mem::take(&mut self.recovered.names) {
            let exists = match last {
                Some((directory, exists)) if directory == name.directory => exists,
                _ => match self.read_inode(name.directory, &mut nat, &mut block) {
                    Ok(inode) => inode.file_type() == F2fsFileType::Directory,
                    Err(error) if error.is_damage() => false,
                    Err(error) => return Err(error),
                },
            };
            last = Some((name.directory, exists));
            if !exists {
                self.recovered.summary.names -= 1;
                self.recovered.summary.damaged += 1;
                continue;
            }
            match kept.last_mut() {
                // The file with the name was deleted, and another one has the name now.
                Some(old) if old.directory == name.directory && old.bytes == name.bytes => {
                    *old = name;
                    self.recovered.summary.names -= 1;
                }
                _ => try_push(&mut kept, name)?,
            }
        }
        self.recovered.names = kept;
        Ok(())
    }

    /// Counts a success in `field`, or a damaged object.
    fn count(
        &mut self,
        result: Result<bool>,
        field: impl FnOnce(&mut F2fsRecovery) -> &mut u32,
    ) -> Result<()> {
        match result {
            Ok(false) => {}
            Ok(true) => *field(&mut self.recovered.summary) += 1,
            Err(error) if error.is_damage() => self.recovered.summary.damaged += 1,
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Applies the blocks of one inode. Returns `false` if it does not exist.
    fn recover_inode(&mut self, links: &[Link]) -> Result<bool> {
        let number = links[0].inode;
        let mut nat = CachedBlock::default();
        let is_new = self.node_address(number, &mut nat)?.block == HOLE;
        let named = links
            .iter()
            .rfind(|link| link.position == 0 && link.is_synced && link.has_new_name);
        if is_new && named.is_none() {
            return Ok(false);
        }

        // The last block of each position is the valid one. The links of one inode
        // come together, so the nodes stay in their order.
        let start = self.recovered.nodes.len();
        for link in links {
            let node = Node {
                inode: number,
                position: link.position,
                block: link.block,
            };
            let index = self.recovered.nodes[start..]
                .binary_search_by_key(&link.position, |node| node.position);
            match index {
                Ok(index) => self.recovered.nodes[start + index] = node,
                Err(index) => {
                    self.recovered.nodes.try_reserve(1)?;
                    self.recovered.nodes.insert(start + index, node);
                }
            }
        }
        let result = self.recover_metadata(number, links, named, &mut nat);
        if result.is_err() {
            self.recovered.nodes.truncate(start);
        }
        result.map(|()| true)
    }

    /// Finds the size and the name of an inode whose nodes are recovered.
    fn recover_metadata(
        &mut self,
        number: u32,
        links: &[Link],
        named: Option<&Link>,
        nat: &mut CachedBlock,
    ) -> Result<()> {
        let mut block = try_zeroed(self.superblock().block_bytes())?;
        let inode = self.read_inode(number, nat, &mut block)?;
        if !inode.keeps_size() {
            let size = self.size_after(&inode, links, &mut block)?;
            if size > inode.size() {
                try_push(&mut self.recovered.sizes, (number, size))?;
            }
        }
        if let Some(link) = named {
            self.devices.read(link.block, 0, &mut block)?;
            let result = self.recover_name(number, link.order, &block);
            self.count(result, |summary| &mut summary.names)?;
        }
        Ok(())
    }

    /// Returns the size of an inode with the direct nodes after it. Linux does not
    /// write an inode again if only its size changed to a whole number of blocks.
    fn size_after(&self, inode: &F2fsInode, links: &[Link], block: &mut [u8]) -> Result<u64> {
        let after = links
            .iter()
            .rposition(|link| link.position == 0)
            .map_or(0, |index| index + 1);
        let block_size = block.len();
        let fan_out = node_numbers(block_size) as u64;
        let per_node = inode.node_addresses(block_size);
        let mut size = inode.size();
        for link in &links[after..] {
            let Some(index) = direct_node_index(link.position, fan_out) else {
                continue;
            };
            self.devices.read(link.block, 0, block)?;
            let addresses = block.as_chunks().0.iter().zip(0..per_node);
            let last = addresses
                .filter(|(address, _)| u32::from_le_bytes(**address) != HOLE)
                .last();
            if let Some((_, last)) = last {
                let first = inode.inode_addresses(block_size) + index * per_node;
                let start = (first + last) * block_size as u64;
                if size <= start {
                    size = start + block_size as u64;
                }
            }
        }
        Ok(size)
    }

    /// Recovers the name in the block of an inode.
    fn recover_name(&mut self, number: u32, order: u32, inode: &[u8]) -> Result<bool> {
        let directory = le_u32(inode, 84);
        let invalid = |reason| F2fsError::InvalidInode {
            inode: number,
            reason,
        };
        let name = last_name(inode).ok_or(invalid("its name has no valid length"))?;
        let name = Name {
            directory,
            bytes: try_to_vec(name)?,
            hash: last_name_hash(inode),
            inode: number,
            file_type: F2fsFileType::from_mode(fsmnt_parser_core::bytes::le_u16(inode, 0)),
            order,
        };
        try_push(&mut self.recovered.names, name)?;
        Ok(true)
    }
}
