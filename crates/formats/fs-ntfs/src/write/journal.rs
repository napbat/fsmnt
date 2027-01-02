//! The change journal, `$Extend\\$UsnJrnl`.
//!
//! If the volume has an active journal, each change adds the records that
//! Windows would add. So a program that reads the journal misses no change.

use fsmnt_parser_core::memory::try_zeroed;

use super::attribute::{Body, SPARSE, kind};
use super::bytes::{long, put, short, u16_at, u64_at, wide};
use super::directory::best_name;
use super::index::key_name;
use super::inode::Inode;
use super::runs::{Run, Runs};
use super::volume::{Disk, Volume};
use crate::error::{NtfsError, Result};
use crate::io::{Read, Seek};
use crate::usn_journal::UsnReason;

const RECORDS: &[u8] = b"$\0J\0";
const SETTINGS: &[u8] = b"$\0M\0a\0x\0";
/// A record is never in two pages.
const PAGE: u64 = 4096;
const NAME_OFFSET: usize = 60;
const MAJOR_VERSION: u16 = 2;

impl Volume {
    /// Checks that the journal has the form that the writer knows.
    pub(super) fn check_journal<T: Read + Seek>(&self, fs: &mut T, number: u64) -> Result<()> {
        let unknown = || NtfsError::NotWritable {
            reason: "the form of its change journal is unknown",
        };
        let inode = self.load_inode(fs, number)?;
        let settings = inode
            .find(kind::DATA, SETTINGS)
            .and_then(|data| data.value());
        let records = inode.find(kind::DATA, RECORDS).ok_or_else(unknown)?;
        if settings.is_none_or(|settings| settings.len() != 32) {
            return Err(unknown());
        }
        // The last page tells the version of the newest records.
        let size = records.size();
        if size % PAGE >= 8 {
            let mut header = [0; 8];
            self.read_value(fs, records, size / PAGE * PAGE, &mut header)?;
            let version = u16_at(&header, 4);
            if header != [0; 8] && version != Some(MAJOR_VERSION) {
                return Err(unknown());
            }
        }
        Ok(())
    }

    /// Adds a record about a change of `inode`, and puts its number into the
    /// standard information. The caller stores `inode`.
    pub(super) fn log<T: Disk>(
        &mut self,
        fs: &mut T,
        inode: &mut Inode,
        reason: UsnReason,
        time: u64,
    ) -> Result<()> {
        let Some(key) = best_name(inode) else {
            return Ok(());
        };
        let key = fsmnt_parser_core::memory::try_to_vec(key)?;
        self.log_name(fs, inode, &key, reason, time)
    }

    /// The same for the name in `key`, which the file can lose now.
    pub(super) fn log_name<T: Disk>(
        &mut self,
        fs: &mut T,
        inode: &mut Inode,
        key: &[u8],
        reason: UsnReason,
        time: u64,
    ) -> Result<()> {
        let Some(number) = self.services.journal else {
            return Ok(());
        };
        let name = key_name(key);
        let length = (NAME_OFFSET + name.len()).next_multiple_of(8);
        let mut record = try_zeroed(length)?;
        let information = inode.value(kind::STANDARD_INFORMATION).unwrap_or(&[]);
        put(&mut record, 0, &long(length).to_le_bytes());
        put(&mut record, 4, &MAJOR_VERSION.to_le_bytes());
        put(&mut record, 8, &inode.reference().to_le_bytes());
        put(&mut record, 16, &key[..8]);
        put(&mut record, 32, &time.to_le_bytes());
        put(&mut record, 40, &reason.bits().to_le_bytes());
        put(&mut record, 48, information.get(52..56).unwrap_or(&[0; 4]));
        put(&mut record, 52, information.get(32..36).unwrap_or(&[0; 4]));
        if inode.is_directory() {
            record[52] |= 0x10;
        }
        put(&mut record, 56, &short(name.len()).to_le_bytes());
        put(&mut record, 58, &short(NAME_OFFSET).to_le_bytes());
        put(&mut record, NAME_OFFSET, name);

        let mut journal = self.load_inode(fs, number)?;
        let usn = self.append_record(fs, &mut journal, &mut record)?;
        self.store_inode(fs, &mut journal)?;
        let information = inode.value_mut(kind::STANDARD_INFORMATION, &[]);
        if let Some(information) = information.filter(|value| value.len() >= 72) {
            put(information, 64, &usn.to_le_bytes());
        }
        Ok(())
    }

    /// Writes a record at the end of the stream, and returns its number.
    fn append_record<T: Disk>(
        &mut self,
        fs: &mut T,
        journal: &mut Inode,
        record: &mut [u8],
    ) -> Result<u64> {
        let settings = journal
            .find(kind::DATA, SETTINGS)
            .and_then(|data| data.value());
        let limit = settings.and_then(|settings| {
            let (size, step) = (u64_at(settings, 0)?, u64_at(settings, 8)?);
            Some((size, size.checked_add(step)?))
        });
        let damaged = journal.damaged("it has no stream for the change records");
        let Some(attribute) = journal.find_mut(kind::DATA, RECORDS) else {
            return Err(damaged);
        };
        // A new journal is empty, and its value can be in the record.
        self.make_mapped(fs, attribute, true)?;
        let is_sparse = attribute.flags & SPARSE != 0;
        let Body::Mapped(mapped) = &mut attribute.body else {
            return Err(damaged);
        };
        let old_end = mapped.size;
        let mut start = old_end.next_multiple_of(8);
        if start % PAGE + wide(record.len()) > PAGE {
            start = start.next_multiple_of(PAGE);
        }
        put(record, 24, &start.to_le_bytes());
        let end = start + wide(record.len());
        let count = end
            .div_ceil(self.cluster_size)
            .next_multiple_of(mapped.unit_clusters());
        let missing = count.saturating_sub(mapped.runs.length());
        self.allocate(fs, &mut mapped.runs, missing)?;
        // The stream does not reach these bytes yet.
        let gap = mapped.initialized.min(old_end);
        mapped.runs.clear(fs, self.cluster_size, gap, start - gap)?;
        mapped.runs.write(fs, self.cluster_size, start, record)?;
        mapped.size = end;
        mapped.initialized = end;

        // The oldest records go, as on Windows.
        let allocated = mapped.runs.allocated() * self.cluster_size;
        if let Some((size, _)) = limit.filter(|(_, limit)| is_sparse && allocated > *limit) {
            let excess = (allocated - size) / self.cluster_size;
            let unit = mapped.unit_clusters().max(PAGE.div_ceil(self.cluster_size));
            let holes: u64 = mapped.runs.length() - mapped.runs.allocated();
            let cut = (holes + excess) / unit * unit;
            if cut > holes && cut * self.cluster_size < start {
                self.release(&mapped.runs.first(cut)?)?;
                let mut hole = Runs::default();
                hole.push(Run::hole(cut))?;
                mapped.runs = mapped.runs.with(0, &hole)?;
            }
        }
        Ok(start)
    }
}
