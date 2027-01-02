//! Behavior with a small stack and without memory.

use fsmnt_parser_core::io::{self, Cursor};
use fsmnt_parser_core::iter::{FsTryIterator, FsTryIteratorType};
use fsmnt_parser_core::partition::{GptError, read_gpt_header, read_gpt_partitions};
use fsmnt_parser_core::traverse::{EntryKind, FsDirEntry, FsDirectory, FsId, FsIdSet, walk_dir};
use fsmnt_parser_core::{ErrorKind, ParserError, io_error_kind};
use fsmnt_testkit::{FailingAllocator, fail_each_allocation, is_out_of_memory, stack_depth};

#[global_allocator]
static ALLOCATOR: FailingAllocator = FailingAllocator;

type Reader = Cursor<[u8; 0]>;

#[derive(Debug)]
struct Error(io::Error);

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self(error)
    }
}

impl ParserError for Error {
    fn io_kind(&self) -> Option<ErrorKind> {
        Some(io_error_kind(&self.0))
    }

    fn byte_offset(&self) -> Option<u64> {
        None
    }
}

/// A directory whose only entry is a directory. The chain ends after `below`
/// levels.
struct Chain {
    below: u64,
    has_ids: bool,
}

struct Entries(Option<Chain>);

struct Entry(Chain);

impl FsDirectory<Reader> for Chain {
    type Error = Error;
    type EntryIter = Entries;

    fn entries(&mut self, _: &mut Reader) -> Result<Entries, Error> {
        Ok(Entries(self.below.checked_sub(1).map(|below| Chain {
            below,
            has_ids: self.has_ids,
        })))
    }
}

impl FsTryIteratorType for Entries {
    type Error = Error;
    type Item<'a> = Entry;
}

impl FsTryIterator<Reader> for Entries {
    fn try_next(&mut self, _: &mut Reader) -> Result<Option<Entry>, Error> {
        Ok(self.0.take().map(Entry))
    }
}

impl FsDirEntry<Reader> for Entry {
    type Error = Error;
    type Dir = Chain;

    fn kind(&self) -> EntryKind {
        EntryKind::Directory
    }

    fn name_bytes(&self) -> &[u8] {
        b"directory"
    }

    fn id(&self) -> Option<FsId> {
        self.0.has_ids.then_some(FsId(self.0.below))
    }

    fn open_dir(&self, _: &mut Reader) -> Result<Option<Chain>, Error> {
        Ok(Some(Chain { ..self.0 }))
    }
}

/// Returns the number of entries.
fn walk(mut root: Chain) -> Result<usize, Error> {
    let mut count = 0;
    walk_dir(
        &mut Cursor::new([]),
        &mut root,
        &mut FsIdSet::new(),
        &mut |_| count += 1,
    )?;
    Ok(count)
}

#[test]
fn the_depth_of_a_tree_does_not_change_the_stack() {
    let measure = |below| {
        let (count, depth) = stack_depth(move || {
            walk(Chain {
                below,
                has_ids: true,
            })
        });
        assert_eq!(u64::try_from(count.expect("walk")), Ok(below));
        depth
    };
    let (flat, deep) = (measure(2), measure(4000));
    assert!(deep < flat + 4096, "{flat} and {deep} bytes");
}

#[test]
fn a_cycle_without_identifiers_ends() {
    let count = walk(Chain {
        below: u64::MAX,
        has_ids: false,
    });
    assert_eq!(count.expect("walk"), 4096);
}

#[test]
fn a_walk_without_memory_is_an_error() {
    let count = fail_each_allocation(
        || Chain {
            below: 40,
            has_ids: true,
        },
        walk,
        |error| error.io_kind() == Some(ErrorKind::OutOfMemory),
    );
    assert!(count > 2, "{count}");
}

#[test]
fn a_partition_table_without_memory_is_an_error() {
    let mut disk = vec![0_u8; 512 * 34];
    disk[512..520].copy_from_slice(b"EFI PART");
    disk[512 + 72] = 2;
    disk[512 + 80] = 128;
    disk[512 + 84] = 128;
    disk[1024..].fill(1);
    fail_each_allocation(
        || (),
        |()| {
            let header = read_gpt_header(&disk, 512)?;
            let partitions = read_gpt_partitions(&disk, &header, 512)?;
            assert_eq!(partitions.len(), 128);
            Ok::<_, GptError>(())
        },
        |error| matches!(error, GptError::Io(error) if is_out_of_memory(error)),
    );
}
