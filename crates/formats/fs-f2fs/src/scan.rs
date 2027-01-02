//! Reads all inodes and names of a volume in the order of the disk.

use alloc::vec::Vec;

use fsmnt_parser_core::memory::{try_push, try_zeroed};

use crate::checkpoint::{NAT_ENTRY_SIZE, NodeAddress};
use crate::directory::{NameView, RawEntry, for_each_raw, recovered_entry};
use crate::inode::F2fsFileType;
use crate::io::{Progress, ReadAt};
use crate::node::{Addresses, HOLE, RESERVED};
use crate::recovery::{Name, Recovered};
use crate::volume::{F2fs, Scratch};
use crate::{F2fsError, F2fsInode, Result};

/// One read of the scan has at most this many bytes.
const BATCH_SIZE: usize = 256 * 1024;
/// To read a few blocks that nobody needs is faster than another read.
const MAX_GAP: u32 = 8;
/// The blocks of the NAT that the scan sorts together.
const NAT_CHUNK: u32 = 1024;

/// What [`F2fs::scan`] finds.
#[derive(Clone, Copy, Debug)]
pub enum F2fsRecord<'s> {
    /// A file.
    Inode(F2fsInode),
    /// A name in a directory.
    Name {
        /// The inode number of the directory.
        directory: u32,
        /// The name, as [`F2fs::read_dir`] gives it.
        name: &'s [u8],
        /// The inode number of the file.
        inode: u32,
        /// The kind of the file.
        file_type: F2fsFileType,
        /// Whether the name is encrypted and its key is not registered.
        is_encoded: bool,
    },
}

/// A directory whose names are in blocks of their own.
struct Directory {
    number: u32,
    policy: Option<linux_fscrypt::FscryptPolicy>,
}

/// The state of a scan.
struct Scan<'s, R, V> {
    volume: &'s F2fs<R>,
    progress: &'s mut dyn Progress,
    visit: V,
    /// The blocks that are done.
    done: u64,
    /// The objects that are damaged or that could not be read.
    unreadable: u64,
    buffer: Vec<u8>,
    directories: Vec<Directory>,
    /// The blocks of the directories, each with the index of its directory.
    directory_blocks: Vec<(u32, u32)>,
}

impl<R: ReadAt> F2fs<R> {
    /// Calls `visit` with each inode and each name of the volume.
    ///
    /// A lookup of each file needs several blocks for each. The scan reads the node
    /// address table, and then the inodes and the directories in the order of their
    /// blocks. All inodes come before the first name of a directory that does not fit
    /// in its inode. An inode can have no name: it was deleted while a program had it
    /// open, or its directory is damaged.
    ///
    /// `progress` gets the number of blocks that are done, and 0 because the total is
    /// not known. It returns `false` to cancel.
    ///
    /// Returns the number of objects that are damaged or that could not be read.
    ///
    /// # Errors
    ///
    /// Returns [`F2fsError::Cancelled`] if `progress` cancels, or an error if an
    /// allocation fails.
    pub fn scan(
        &self,
        progress: &mut dyn Progress,
        visit: impl FnMut(F2fsRecord<'_>),
    ) -> Result<u64> {
        let block_size = self.superblock().block_bytes();
        let mut scan = Scan {
            volume: self,
            progress,
            visit,
            done: 0,
            unreadable: 0,
            buffer: try_zeroed(BATCH_SIZE.max(block_size))?,
            directories: Vec::new(),
            directory_blocks: Vec::new(),
        };
        let mut inodes = scan.find_inodes()?;
        inodes.sort_unstable();
        scan.read_inodes(&inodes)?;
        drop(inodes);
        scan.read_directories()?;
        scan.show_recovered_names()?;
        Ok(scan.unreadable)
    }
}

impl<R: ReadAt, V: FnMut(F2fsRecord<'_>)> Scan<'_, R, V> {
    /// Counts an error that only says that the volume is damaged.
    fn unless_damaged<T>(&mut self, result: Result<T>) -> Result<Option<T>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.is_damage() => {
                self.unreadable += 1;
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Reads the blocks of `items`, which are in order, and calls `action` with each
    /// one and its value.
    fn for_each_block(
        &mut self,
        items: &[(u32, u32)],
        mut action: impl FnMut(&mut Self, (u32, u32), &[u8]) -> Result<()>,
    ) -> Result<()> {
        let block_size = self.volume.superblock().block_bytes();
        let batch = u32::try_from(self.buffer.len() / block_size).unwrap_or(1);
        let mut buffer = core::mem::take(&mut self.buffer);
        let mut rest = items;
        while let [(first, _), ..] = rest {
            if !self.progress.report(self.done, 0) {
                return Err(F2fsError::Cancelled);
            }
            let mut count = 1;
            while let Some((next, _)) = rest.get(count)
                && next - first < batch
                && next - rest[count - 1].0 <= MAX_GAP
            {
                count += 1;
            }
            let (items, after) = rest.split_at(count);
            rest = after;
            self.done += count as u64;

            let offset = |block: u32| (block - first) as usize * block_size;
            let length = offset(items[count - 1].0) + block_size;
            let read = self.volume.devices.read(*first, 0, &mut buffer[..length]);
            let is_complete = read.is_ok();
            for item in items {
                let block = &mut buffer[offset(item.0)..][..block_size];
                if !is_complete {
                    let read = self.volume.devices.read(item.0, 0, block);
                    if self.unless_damaged(read)?.is_none() {
                        continue;
                    }
                }
                let result = action(self, *item, block);
                self.unless_damaged(result)?;
            }
        }
        self.buffer = buffer;
        Ok(())
    }

    /// Finds the block of each inode, with the inode number.
    fn find_inodes(&mut self) -> Result<Vec<(u32, u32)>> {
        let volume = self.volume;
        let checkpoint = volume.checkpoint();
        let available = volume.devices.blocks();
        let per_block = volume.superblock().block_size() / 9;
        let mut inodes = Vec::new();
        let mut add = |number: u32, address: NodeAddress| -> Result<()> {
            if address.inode != number
                || number < crate::F2FS_ROOT_INODE
                || matches!(address.block, HOLE | RESERVED)
            {
                return Ok(());
            }
            volume.check_main_block(address.block)?;
            try_push(&mut inodes, (address.block, number))?;
            Ok(())
        };

        let blocks = checkpoint.nat_blocks();
        let mut chunk = Vec::new();
        for start in (0..blocks).step_by(NAT_CHUNK as usize) {
            chunk.clear();
            for index in start..start.saturating_add(NAT_CHUNK).min(blocks) {
                match checkpoint.nat_block(volume.superblock(), index) {
                    Some(block) if u64::from(block) < available => {
                        try_push(&mut chunk, (block, index))?;
                    }
                    _ => self.unreadable += 1,
                }
            }
            chunk.sort_unstable();
            self.for_each_block(&chunk, |scan, (_, index), block| {
                let entries = block.as_chunks::<NAT_ENTRY_SIZE>().0;
                for (number, entry) in (index.saturating_mul(per_block)..).zip(entries) {
                    let address = NodeAddress::parse(entry);
                    if address.inode != number
                        || checkpoint.journaled_node(number).is_some()
                        || volume.recovered.node(number, 0).is_some()
                    {
                        continue;
                    }
                    let result = add(number, address);
                    scan.unless_damaged(result)?;
                }
                Ok(())
            })?;
        }
        for (number, address) in checkpoint.nat_journal() {
            if volume.recovered.node(*number, 0).is_none() {
                let result = add(*number, *address);
                self.unless_damaged(result)?;
            }
        }
        for (inode, block) in volume.recovered.inodes() {
            let result = add(inode, NodeAddress { inode, block });
            self.unless_damaged(result)?;
        }
        Ok(inodes)
    }

    /// Shows each inode, and finds the blocks of the directories.
    fn read_inodes(&mut self, inodes: &[(u32, u32)]) -> Result<()> {
        let block_size = self.volume.superblock().block_bytes();
        let mut scratch = Scratch {
            inode: try_zeroed(block_size)?,
            block: try_zeroed(block_size)?,
            ..Scratch::default()
        };
        self.for_each_block(inodes, |scan, (address, number), block| {
            let inode = scan.volume.parse_inode(number, address, block)?;
            (scan.visit)(F2fsRecord::Inode(inode));
            if inode.file_type() != F2fsFileType::Directory {
                return Ok(());
            }
            scratch.inode.copy_from_slice(block);
            if inode.has_inline_entries() {
                let mut view = scan.volume.name_view(&inode, &mut scratch)?;
                let area = &block[inode.inline_data(block_size)];
                return scan.show_names(number, &mut view, area);
            }
            scan.add_directory(&inode, &mut scratch)
        })
    }

    /// Keeps the blocks of a directory for later.
    fn add_directory(&mut self, inode: &F2fsInode, scratch: &mut Scratch) -> Result<()> {
        let index = u32::try_from(self.directories.len()).map_err(|_| F2fsError::OutOfMemory)?;
        let directory = Directory {
            number: inode.number(),
            policy: if inode.is_encrypted() {
                Some(self.volume.policy(inode, scratch)?)
            } else {
                None
            },
        };
        try_push(&mut self.directories, directory)?;

        let limit = self.volume.block_limit();
        let blocks = inode
            .size()
            .div_ceil(u64::from(self.volume.superblock().block_size()));
        let mut next = 0;
        while next < blocks {
            let nodes = &mut scratch.nodes;
            let addresses = match self.volume.addresses(inode, &scratch.inode, next, nodes)? {
                Addresses::Hole(length) => {
                    next = next.saturating_add(length);
                    continue;
                }
                Addresses::Blocks(addresses) => addresses,
            };
            for address in addresses {
                if next == blocks {
                    break;
                }
                next += 1;
                let address = u32::from_le_bytes(*address);
                if matches!(address, HOLE | RESERVED) {
                    continue;
                }
                self.volume.check_main_block(address)?;
                if self.directory_blocks.len() as u64 >= limit {
                    return Err(F2fsError::InvalidInode {
                        inode: inode.number(),
                        reason: "the directories have more blocks than the volume",
                    });
                }
                try_push(&mut self.directory_blocks, (address, index))?;
            }
        }
        Ok(())
    }

    /// Shows the names in the blocks of all directories.
    fn read_directories(&mut self) -> Result<()> {
        let mut blocks = core::mem::take(&mut self.directory_blocks);
        blocks.sort_unstable();
        // The names of one directory are usually near each other.
        let mut last = None;
        self.for_each_block(&blocks, |scan, (_, index), block| {
            let number = scan.directories[index as usize].number;
            if last
                .as_ref()
                .is_none_or(|(view_index, _)| *view_index != index)
            {
                last = Some((index, scan.view_of(index)?));
            }
            match &mut last {
                Some((_, view)) => scan.show_names(number, view, block),
                None => Ok(()),
            }
        })
    }

    fn view_of(&self, index: u32) -> Result<NameView> {
        let directory = &self.directories[index as usize];
        match &directory.policy {
            Some(policy) => self.volume.view_for_policy(policy, directory.number),
            None => Ok(NameView::Plain),
        }
    }

    /// Shows the names of a part of a directory.
    fn show_names(&mut self, directory: u32, view: &mut NameView, area: &[u8]) -> Result<()> {
        let newer = self.volume.recovered.names(directory);
        for_each_raw(directory, area, |entry| {
            if !Recovered::has_name(newer, entry.name) {
                self.show(directory, view, entry)?;
            }
            Ok(true)
        })?;
        Ok(())
    }

    fn show(&mut self, directory: u32, view: &mut NameView, entry: RawEntry<'_>) -> Result<()> {
        let shown = view.show(entry)?;
        (self.visit)(F2fsRecord::Name {
            directory,
            name: shown.name,
            inode: shown.inode,
            file_type: shown.file_type,
            is_encoded: shown.is_encoded,
        });
        Ok(())
    }

    /// Shows the names that `fsync` wrote after the checkpoint.
    fn show_recovered_names(&mut self) -> Result<()> {
        let names = self.volume.recovered.all_names();
        for names in names.chunk_by(|left: &Name, right| left.directory == right.directory) {
            let directory = names[0].directory;
            let view = self.volume.with_inode(directory, |inode, scratch| {
                self.volume.name_view(&inode, scratch)
            });
            let Some(mut view) = self.unless_damaged(view)? else {
                continue;
            };
            for name in names {
                let result = self.show(directory, &mut view, recovered_entry(name));
                self.unless_damaged(result)?;
            }
        }
        Ok(())
    }
}
