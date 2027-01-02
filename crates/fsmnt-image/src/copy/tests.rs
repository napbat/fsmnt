use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use fsmnt_parser_core::io::{NoProgress, ReadAt, WriteAt};
use sha2::{Digest as _, Sha256};

use super::{BLOCK, CopyError, copy_media, to_u64};

const SECTOR: usize = 512;

/// Fails each read that touches a bad sector, as a drive does.
struct Drive {
    media: Vec<u8>,
    bad: Vec<u64>,
    reads: AtomicUsize,
}

impl ReadAt for Drive {
    fn read_at(&self, start: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        let end = start + to_u64(buffer.len());
        let sector = to_u64(SECTOR);
        if self
            .bad
            .iter()
            .any(|bad| bad * sector < end && (bad + 1) * sector > start)
        {
            return Err(io::Error::other("bad sector"));
        }
        self.media.read_at(start, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.media.size()
    }
}

/// Memory that counts the bytes that it gets.
struct Target {
    media: Mutex<Vec<u8>>,
    written: AtomicUsize,
}

impl Target {
    fn new(length: usize) -> Self {
        Self {
            media: Mutex::new(vec![0; length]),
            written: AtomicUsize::new(0),
        }
    }
}

impl ReadAt for Target {
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        self.media.lock().expect("media").read_at(offset, buffer)
    }

    fn size(&self) -> io::Result<u64> {
        self.media.lock().expect("media").size()
    }
}

impl WriteAt for Target {
    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<usize> {
        self.written.fetch_add(data.len(), Ordering::Relaxed);
        let start = usize::try_from(offset).expect("offset");
        self.media.lock().expect("media")[start..start + data.len()].copy_from_slice(data);
        Ok(data.len())
    }

    fn flush(&self) -> io::Result<()> {
        Ok(())
    }
}

/// Two whole blocks with zeros in the second one, and a part of a block that
/// does not end at a sector.
fn media() -> Vec<u8> {
    let mut media: Vec<u8> = (0..2 * BLOCK + 3 * SECTOR + 100)
        .map(|index| (index / 7 % 253).to_le_bytes()[0])
        .collect();
    media[BLOCK..2 * BLOCK].fill(0);
    media
}

fn drive(bad: &[u64]) -> Drive {
    Drive {
        media: media(),
        bad: bad.to_vec(),
        reads: AtomicUsize::new(0),
    }
}

#[test]
fn a_bad_sector_costs_only_itself() {
    let sector = to_u64(SECTOR);
    let last = to_u64(2 * BLOCK / SECTOR) + 3;
    let bad = [5, 6, 900, last];
    let source = drive(&bad);
    let mut expected = media();
    for index in bad {
        let start = usize::try_from(index * sector).expect("offset");
        let end = (start + SECTOR).min(expected.len());
        expected[start..end].fill(0);
    }
    let length = to_u64(expected.len());

    let copy = Target::new(expected.len());
    let report = copy_media(&source, length, 512, Some(&copy), false, &mut NoProgress)
        .expect("a bad sector is no error");
    assert!(copy.media.into_inner().expect("media") == expected);
    assert_eq!(
        report.unreadable,
        [
            5 * sector..7 * sector,
            900 * sector..901 * sector,
            last * sector..length
        ]
    );
    assert_eq!(report.unreadable_bytes(), 3 * sector + 100);
    assert_eq!(report.sha256[..], Sha256::digest(&expected)[..]);
    // Each bad place costs about two reads for each halving of a block.
    let reads = source.reads.into_inner();
    assert!(reads < 120, "{reads} reads");
}

#[test]
fn zeros_are_not_written_if_the_target_has_them() {
    let media = media();
    let target = Target::new(media.len());
    copy_media(
        &drive(&[]),
        to_u64(media.len()),
        512,
        Some(&target),
        true,
        &mut NoProgress,
    )
    .expect("copy");
    assert!(target.media.into_inner().expect("media") == media);
    assert_eq!(target.written.into_inner(), media.len() - BLOCK);
}

#[test]
fn the_caller_sees_the_progress_and_can_cancel() {
    let length = to_u64(media().len());
    let mut reports = Vec::new();
    let mut progress = |done: u64, total: u64| {
        assert_eq!(total, length);
        reports.push(done);
        done == 0
    };
    let result = copy_media(&drive(&[]), length, 512, None, false, &mut progress);
    assert!(matches!(result, Err(CopyError::Cancelled)), "{result:?}");
    assert_eq!(reports, [0, to_u64(BLOCK)]);
}
