//! Finds the place of a device that has no superblock.

use fsmnt_parser_core::memory::try_zeroed;

use crate::checkpoint::{NAT_ENTRY_SIZE, NodeAddress};
use crate::io::ReadAt;
use crate::node::Footer;
use crate::superblock::MAX_DEVICES;
use crate::volume::F2fs;
use crate::{F2fsSuperblock, Result};

/// The node blocks to compare on each device.
const SAMPLES: u32 = 16;
/// The blocks of the node address table to search for them.
const MAX_TABLE_BLOCKS: u32 = 4096;

/// What the node blocks of a device say about the candidate.
#[derive(Clone, Copy, Default)]
struct Score {
    compared: u32,
    matching: u32,
}

impl<R: ReadAt> F2fs<R> {
    /// Finds which device of a volume a source is. `first` is the device with the
    /// superblock.
    ///
    /// Only the first device has a superblock. The other ones have nothing that names
    /// the volume, so this function looks for node blocks of the volume at the
    /// addresses that the first device has for them. It returns the position in
    /// [`F2fsSuperblock::devices`], or `None` if the source does not belong to the
    /// volume, or if the device has no node block yet.
    ///
    /// The checksum of an inode includes the UUID of the volume. Without the feature
    /// for these checksums, a device of another volume with the same layout and the
    /// same files looks the same.
    ///
    /// # Errors
    ///
    /// Returns an error if the first device has no valid superblock or checkpoint, if
    /// it cannot be read, or if an allocation fails.
    pub fn find_device(first: R, candidate: &(impl ReadAt + ?Sized)) -> Result<Option<usize>> {
        let (superblock, copy) = F2fsSuperblock::read(&first)?;
        if superblock.devices().len() < 2 {
            return Ok(None);
        }
        let volume = Self::at_checkpoint(first, superblock, copy)?;
        let scores = volume.compare_nodes(candidate)?;
        Ok(scores
            .iter()
            .position(|score| score.matching * 2 > score.compared))
    }

    /// Opens the checkpoint with only the first device.
    fn at_checkpoint(first: R, superblock: F2fsSuperblock, copy: usize) -> Result<Self> {
        let mut readers = alloc::vec::Vec::new();
        fsmnt_parser_core::memory::try_push(&mut readers, Some(first))?;
        Self::without_recovery(readers, superblock, copy)
    }

    fn compare_nodes(&self, candidate: &(impl ReadAt + ?Sized)) -> Result<[Score; MAX_DEVICES]> {
        let checkpoint = self.checkpoint();
        let block_size = self.superblock().block_bytes();
        let per_block = self.superblock().block_size() / 9;
        let size = candidate.size().unwrap_or(u64::MAX);
        let mut node = try_zeroed(block_size)?;
        let mut table = try_zeroed(block_size)?;
        let mut scores = [Score::default(); MAX_DEVICES];

        let mut compare = |number: u32, address: NodeAddress| {
            let Some((device, range)) = self.devices.place(address.block) else {
                return;
            };
            let length = (range.end - range.start) << self.superblock().log_block_size();
            let score = &mut scores[device];
            if device == 0 || score.compared == SAMPLES || size < length {
                return;
            }
            score.compared += 1;
            let offset =
                (u64::from(address.block) - range.start) << self.superblock().log_block_size();
            if candidate.read_exact_at(offset, &mut node).is_err() {
                return;
            }
            let footer = Footer::parse(&node);
            let is_node = footer.node == number && footer.inode == address.inode;
            // An inode can have a checksum.
            let is_valid =
                address.inode != number || self.parse_inode(number, address.block, &node).is_ok();
            score.matching += u32::from(is_node && is_valid);
        };
        for (number, address) in checkpoint.nat_journal() {
            compare(*number, *address);
        }
        for index in 0..checkpoint.nat_blocks().min(MAX_TABLE_BLOCKS) {
            let Some(block) = checkpoint.nat_block(self.superblock(), index) else {
                continue;
            };
            self.devices.read(block, 0, &mut table)?;
            let entries = table.as_chunks::<NAT_ENTRY_SIZE>().0;
            for (number, entry) in (index * per_block..).zip(entries) {
                if checkpoint.journaled_node(number).is_none() {
                    compare(number, NodeAddress::parse(entry));
                }
            }
        }
        Ok(scores)
    }
}
