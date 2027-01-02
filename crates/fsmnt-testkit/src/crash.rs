//! A drive that stops at any point, and that loses writes.

use fsmnt_parser_core::io::{ErrorKind, Read, Result, Seek, SeekFrom, Write};

use crate::{Cursor, Random};

/// A drive in memory that records its writes, and can fail one of them.
///
/// [`for_each_crash`](Self::for_each_crash) gives what can be on the drive after the
/// system stopped. A real drive keeps writes in its cache until a flush, and
/// stores them in any order.
#[derive(Debug)]
pub struct CrashDrive {
    inner: Cursor<Vec<u8>>,
    start: Vec<u8>,
    /// The bytes that the drive writes together.
    sector: usize,
    /// The writes between two flushes.
    groups: Vec<Vec<(usize, Vec<u8>)>>,
    fail_at: Option<usize>,
    count: usize,
}

impl CrashDrive {
    /// Makes a drive with the bytes of `image`.
    #[must_use]
    pub fn new(image: Vec<u8>) -> Self {
        Self {
            inner: Cursor::new(image.clone()),
            start: image,
            sector: 512,
            groups: vec![Vec::new()],
            fail_at: None,
            count: 0,
        }
    }

    /// Changes the number of bytes that the drive writes together. It is 512 at first.
    #[must_use]
    pub fn with_sector_size(mut self, size: usize) -> Self {
        self.sector = size;
        self
    }

    /// Makes the write with this index fail. The next ones are successful again.
    #[must_use]
    pub fn with_failure(mut self, index: usize) -> Self {
        self.fail_at = Some(index);
        self
    }

    /// Returns the number of writes, with the one that failed.
    #[must_use]
    pub fn write_count(&self) -> usize {
        self.count
    }

    /// Returns the number of flushes.
    #[must_use]
    pub fn flush_count(&self) -> usize {
        self.groups.len() - 1
    }

    /// Returns the bytes that a reader gets now.
    #[must_use]
    pub fn image(&self) -> &[u8] {
        self.inner.get_ref()
    }

    /// Calls `check` with what the drive can have after a stop, and with the number of
    /// flushes before it: after each write, and with `samples` random choices of the
    /// sectors that reached the drive since each flush.
    ///
    /// # Panics
    ///
    /// Panics if `check` does.
    pub fn for_each_crash(&self, samples: usize, mut check: impl FnMut(&[u8], usize)) {
        let mut random = Random::new(7);
        let mut image = self.start.clone();
        check(&image, 0);
        for (flushes, group) in self.groups.iter().enumerate() {
            let before = image.clone();
            for (place, data) in group {
                image[*place..place + data.len()].copy_from_slice(data);
                check(&image, flushes);
            }
            if group.is_empty() {
                continue;
            }
            for sample in 0..samples {
                let mut image = before.clone();
                // Some stops lose almost nothing, and some almost all.
                let share = 1 + sample % 9;
                for (place, data) in group {
                    let mut rest = &data[..];
                    let mut place = *place;
                    while !rest.is_empty() {
                        let length = (self.sector - place % self.sector).min(rest.len());
                        if random.below(10) < share {
                            image[place..place + length].copy_from_slice(&rest[..length]);
                        }
                        place += length;
                        rest = &rest[length..];
                    }
                }
                check(&image, flushes);
            }
        }
    }
}

impl Read for CrashDrive {
    fn read(&mut self, buffer: &mut [u8]) -> Result<usize> {
        self.inner.read(buffer)
    }
}

impl Seek for CrashDrive {
    fn seek(&mut self, position: SeekFrom) -> Result<u64> {
        self.inner.seek(position)
    }
}

impl Write for CrashDrive {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.count += 1;
        if self.fail_at == Some(self.count - 1) {
            return Err(ErrorKind::InvalidData.into());
        }
        let place = usize::try_from(self.inner.position()).map_err(|_| ErrorKind::InvalidInput)?;
        let count = self.inner.write(data)?;
        if let Some(group) = self.groups.last_mut() {
            group.push((place, data[..count].to_vec()));
        }
        Ok(count)
    }

    fn flush(&mut self) -> Result<()> {
        self.groups.push(Vec::new());
        Ok(())
    }
}
