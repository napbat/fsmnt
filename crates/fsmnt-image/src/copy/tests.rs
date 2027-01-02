use std::io::{self, Cursor, Read, Seek, SeekFrom};

use nostdio::NoProgress;
use sha2::{Digest as _, Sha256};

use super::{BLOCK, CopyError, copy_media, to_u64};

const SECTOR: usize = 512;

/// Fails each read that touches a bad sector, as a drive does.
struct Drive {
    media: Cursor<Vec<u8>>,
    bad: Vec<u64>,
    reads: usize,
}

impl Read for Drive {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        let start = self.media.position();
        let end = start + to_u64(buffer.len());
        let sector = to_u64(SECTOR);
        if self
            .bad
            .iter()
            .any(|bad| bad * sector < end && (bad + 1) * sector > start)
        {
            return Err(io::Error::other("bad sector"));
        }
        self.media.read(buffer)
    }
}

impl Seek for Drive {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.media.seek(position)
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
        media: Cursor::new(media()),
        bad: bad.to_vec(),
        reads: 0,
    }
}

#[test]
fn a_bad_sector_costs_only_itself() {
    let sector = to_u64(SECTOR);
    let last = to_u64(2 * BLOCK / SECTOR) + 3;
    let bad = [5, 6, 900, last];
    let mut source = drive(&bad);
    let mut expected = media();
    for index in bad {
        let start = usize::try_from(index * sector).expect("offset");
        let end = (start + SECTOR).min(expected.len());
        expected[start..end].fill(0);
    }
    let length = to_u64(expected.len());

    let mut copy = Cursor::new(Vec::new());
    let report = copy_media(&mut source, length, 512, &mut copy, false, &mut NoProgress)
        .expect("a bad sector is no error");
    assert!(copy.into_inner() == expected);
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
    assert!(source.reads < 120, "{} reads", source.reads);
}

#[test]
fn zeros_are_not_written_if_the_target_has_them() {
    struct Target {
        media: Cursor<Vec<u8>>,
        written: usize,
    }
    impl io::Write for Target {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.written += buffer.len();
            self.media.write(buffer)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Seek for Target {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.media.seek(position)
        }
    }
    let media = media();
    let mut target = Target {
        media: Cursor::new(vec![0; media.len()]),
        written: 0,
    };
    copy_media(
        &mut drive(&[]),
        to_u64(media.len()),
        512,
        &mut target,
        true,
        &mut NoProgress,
    )
    .expect("copy");
    assert!(target.media.into_inner() == media);
    assert_eq!(target.written, media.len() - BLOCK);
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
    let result = copy_media(
        &mut drive(&[]),
        length,
        512,
        &mut Cursor::new(Vec::new()),
        false,
        &mut progress,
    );
    assert!(matches!(result, Err(CopyError::Cancelled)), "{result:?}");
    assert_eq!(reports, [0, to_u64(BLOCK)]);
}
