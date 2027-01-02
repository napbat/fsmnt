//! All files of an F2FS volume from one pass over its inodes and directories.

use alloc::vec::Vec;

use fs_f2fs::{F2FS_ROOT_INODE, F2fs, F2fsFileType, F2fsRecord};
use fsmnt_parser_core::io::ReadAt;
use fsmnt_parser_core::memory::{OutOfMemory, try_format, try_push};
use fsmnt_vfs::{FsEntryFlags, FsError, FsResult, FsTree, FsTreeBuilder, Progress, TreeMetadata};

use super::{metadata_of, metadata_of_type};
use crate::adapter::{AtPath, add_to_tree, link_flags, tree_metadata};

/// The identifier of the root. Each file has its inode number.
const ROOT: u64 = F2FS_ROOT_INODE as u64;
/// The parent of an entry that no directory has. No inode has this number.
const NOWHERE: u64 = u64::MAX;

struct Inode {
    number: u32,
    metadata: TreeMetadata,
    is_named: bool,
}

/// A name whose bytes are in [`Names::bytes`].
struct Name {
    directory: u32,
    inode: u32,
    file_type: F2fsFileType,
    /// The end of the bytes. They start at the end of the name before.
    end: usize,
}

#[derive(Default)]
struct Names {
    entries: Vec<Name>,
    bytes: Vec<u8>,
}

/// Reads all files of the volume.
///
/// # Errors
///
/// Returns an error if `progress` cancels or if an allocation fails. Damage counts in
/// [`FsTree::unreadable`].
pub(super) fn read<R: ReadAt>(volume: &F2fs<R>, progress: &mut dyn Progress) -> FsResult<FsTree> {
    let mut inodes = Vec::new();
    let mut names = Names::default();
    let mut memory = Ok(());
    let unreadable = volume.scan(progress, |record| {
        if memory.is_ok() {
            memory = add_record(&mut inodes, &mut names, record);
        }
    });
    memory?;
    let unreadable = unreadable.at("/")?;
    inodes.sort_unstable_by_key(|inode| inode.number);

    let mut builder = FsTreeBuilder::new(ROOT);
    builder.add_unreadable(unreadable);
    let mut start = 0;
    for name in &names.entries {
        let bytes = &names.bytes[start..name.end];
        start = name.end;
        let found = inodes.binary_search_by_key(&name.inode, |inode| inode.number);
        let metadata = if let Ok(index) = found {
            let inode = &mut inodes[index];
            let mut metadata = inode.metadata;
            if !metadata.is_dir {
                metadata.flags.set(FsEntryFlags::HARD_LINK, inode.is_named);
            }
            inode.is_named = true;
            metadata
        } else {
            builder.add_unreadable(1);
            let metadata = metadata_of_type(name.file_type);
            let flags = link_flags(metadata.is_symlink);
            tree_metadata(u64::from(name.inode), &metadata, flags)
        };
        let parent = u64::from(name.directory);
        add_to_tree(&mut builder, u64::from(name.inode), parent, bytes, metadata)?;
    }
    add_nameless(&mut builder, &inodes, volume.superblock().quota_inodes())?;
    builder.finish()
}

fn add_record(
    inodes: &mut Vec<Inode>,
    names: &mut Names,
    record: F2fsRecord<'_>,
) -> Result<(), OutOfMemory> {
    match record {
        F2fsRecord::Inode(inode) => {
            let metadata = metadata_of(&inode);
            let flags = link_flags(metadata.is_symlink);
            let inode = Inode {
                number: inode.number(),
                metadata: tree_metadata(u64::from(inode.number()), &metadata, flags),
                is_named: false,
            };
            try_push(inodes, inode)
        }
        F2fsRecord::Name {
            directory,
            name,
            inode,
            file_type,
            ..
        } => {
            names.bytes.try_reserve(name.len())?;
            names.bytes.extend_from_slice(name);
            let end = names.bytes.len();
            let name = Name {
                directory,
                inode,
                file_type,
                end,
            };
            try_push(&mut names.entries, name)
        }
    }
}

/// Adds the files that no directory has a name for.
fn add_nameless(
    builder: &mut FsTreeBuilder,
    inodes: &[Inode],
    quota_inodes: [u32; 3],
) -> Result<(), FsError> {
    for inode in inodes {
        if inode.is_named || inode.number == F2FS_ROOT_INODE {
            continue;
        }
        let mut metadata = inode.metadata;
        let id = u64::from(inode.number);
        if quota_inodes.contains(&inode.number) {
            metadata.flags.insert(FsEntryFlags::SYSTEM_FILE);
            let name = try_format(format_args!("<quota {id}>"))?;
            builder.add(id, ROOT, &name, metadata);
        } else {
            let name = try_format(format_args!("inode-{id}"))?;
            builder.add(id, NOWHERE, &name, metadata);
        }
    }
    Ok(())
}
